"""Ensayo restringido y efímero de PROD-1. Sin opción anónima ni acceso a Nova."""

import argparse
import base64
import hashlib
import http.client
import io
import json
import os
import re
import secrets
import subprocess
import sys
import tempfile
import time
import zipfile
from contextlib import ExitStack
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlsplit

import boto3
from botocore.config import Config
from botocore.exceptions import ClientError

import validate_local as qa
from guest_policy import expected_permissions
from guest_rehearsal import launch, resources, verify_network
from local_tools import ROOT, run_tool
from perimeter_stack import package
from perimeter_stop import GuestOrigin, grants, next_step, verify_link
from preview_aws import clean_assets, outputs, versions
from release_qa import verify_free_plan
from restricted_stack import build, EDGE_LIMIT, NO_CACHE
from security_policy import require, statement

sys.path.insert(0, str(ROOT))
from guest_aws.perimeter import quota


def archives(root):
    adapter = io.BytesIO(package(root))
    with zipfile.ZipFile(adapter, "a") as z:
        path = "guest_aws/perimeter/witness.py"
        z.writestr(zipfile.ZipInfo(path), (root / path).read_text("utf8").encode())
    result = {"Admission": adapter.getvalue()}
    for name in ("Worker", "Rules"):
        base = root / "guest_aws/.aws-sam/build" / name
        output = io.BytesIO()
        with zipfile.ZipFile(output, "w") as z:
            for item in sorted(base.rglob("*")):
                if item.is_file():
                    rel = item.relative_to(base).as_posix()
                    require(
                        item.resolve() == item
                        and (rel == "engine.py" if name == "Worker" else rel.startswith("python/")),
                        "Contenido imprevisto",
                    )
                    z.writestr(zipfile.ZipInfo(rel), item.read_bytes(), compress_type=zipfile.ZIP_DEFLATED)
        result[name] = output.getvalue()
    return result


def upload(s3, bucket, prefix, blobs, cleanup):
    require(
        s3.get_bucket_versioning(Bucket=bucket).get("Status") == "Enabled"
        and all(s3.get_public_access_block(Bucket=bucket)["PublicAccessBlockConfiguration"].values())
        and not versions(s3, bucket, prefix),
        "Artefactos no aislados",
    )
    cleanup.callback(clean_assets, s3, bucket, prefix)
    codes = {}
    for k, blob in blobs.items():
        digest = base64.b64encode(hashlib.sha256(blob).digest()).decode()
        key = prefix + k + ".zip"
        obj = s3.put_object(
            Bucket=bucket,
            Key=key,
            Body=blob,
            IfNoneMatch="*",
            ServerSideEncryption="AES256",
            ChecksumSHA256=digest,
        )
        require(obj.get("VersionId") and obj.get("ChecksumSHA256") == digest, "Carga incompleta")
        codes[k] = {"S3Bucket": bucket, "S3Key": key, "S3ObjectVersion": obj["VersionId"]}
    return codes


def website(s3, bucket, dist, cleanup):
    require(
        all(s3.get_public_access_block(Bucket=bucket)["PublicAccessBlockConfiguration"].values())
        and not s3.get_bucket_policy_status(Bucket=bucket)["PolicyStatus"]["IsPublic"]
        and not s3.list_objects_v2(Bucket=bucket)["KeyCount"],
        "Bucket de ensayo inesperado",
    )
    files = [p for p in dist.rglob("*") if p.is_file()]
    require(
        '<meta name="preflight-mode" content="guest">' in (dist / "index.html").read_text("utf8"),
        "Modo incorrecto",
    )
    types = {
        ".html": "text/html",
        ".js": "text/javascript",
        ".css": "text/css",
        ".svg": "image/svg+xml",
        ".woff": "font/woff",
        ".woff2": "font/woff2",
    }
    keys = []

    def empty():
        if keys:
            result = s3.delete_objects(Bucket=bucket, Delete={"Objects": [{"Key": k} for k in keys]})
            require(
                not result.get("Errors") and not s3.list_objects_v2(Bucket=bucket)["KeyCount"],
                "Web pendiente",
            )
            print("Web retirada", len(keys), flush=True)

    cleanup.callback(empty)
    for path in files:
        key = path.relative_to(dist).as_posix()
        require(
            path.resolve() == path
            and re.fullmatch(r"(?:index\.html|plane\.svg|assets/[\w.-]+\.(?:woff2?|css|js))", key),
            "Archivo no esperado",
        )
        keys.append(key)
        s3.put_object(
            Bucket=bucket,
            Key=key,
            Body=path.read_bytes(),
            ContentType=types[path.suffix],
            CacheControl="no-store",
            ServerSideEncryption="AES256",
            IfNoneMatch="*",
        )
    print(
        "Web de invitados", len(keys), "archivos", sum(p.stat().st_size for p in files), "bytes", flush=True
    )


def provision(cf, name, doc, zone, end, cleanup):
    utc = datetime.fromtimestamp(end, timezone.utc).isoformat()
    print("Ensayo restringido", name, "cierre UTC", utc, flush=True)
    stack = launch(
        cf,
        cleanup,
        name,
        TemplateBody=json.dumps(doc),
        Capabilities=["CAPABILITY_IAM"],
        OnFailure="DELETE",
        TimeoutInMinutes=14,
        Parameters=[{"ParameterKey": "GuestZone", "ParameterValue": zone}],
        Tags=[
            {"Key": "Purpose", "Value": "GuestRehearsal"},
            {"Key": "ExpiresUTC", "Value": utc},
            {"Key": "Audience", "Value": "Jury" if "ExpireEdgeStop" in doc["Resources"] else "Trial"},
        ],
    )
    deadline = min(end - 420, time.time() + 900)
    while time.time() < deadline:
        state = cf.describe_stacks(StackName=stack)["Stacks"][0]["StackStatus"]
        if state == "CREATE_COMPLETE":
            ids = {r["LogicalResourceId"]: r["PhysicalResourceId"] for r in resources(cf, stack)}
            require(
                set(ids) == set(doc["Resources"])
                and ids["Daily"].startswith(name + "-Daily-")
                and ids["Site"].startswith(name + "-site-")
                and ids["Viewer"].endswith(":function/" + name)
                and all(
                    ids[k].startswith(name + "-")
                    for k in ("Admission", "Client", "Worker", "Breaker", "EdgeStop")
                ),
                "Inventario inesperado",
            )
            print("Creación OK", len(ids), flush=True)
            return ids
        if state != "CREATE_IN_PROGRESS":
            for item in cf.describe_stack_events(StackName=stack)["StackEvents"]:
                if item["ResourceStatus"] == "CREATE_FAILED":
                    reason = item.get("ResourceStatusReason", "")
                    safe = re.sub(r"[a-zA-Z0-9/=+_.:-]{16,}", "...", reason)
                    print("Fallo", item["LogicalResourceId"], safe[:230], flush=True)
            raise RuntimeError("Falló el aprovisionamiento")
        time.sleep(6)
    raise RuntimeError("Tiempo insuficiente para el ensayo")


def inspect(s, ids, zone, name, blobs, viewer):
    verify_network(s, ids, zone)
    fn = s.client("lambda")
    cdn = s.client("cloudfront")
    installed = cdn.get_function(Name=name, Stage="LIVE")["FunctionCode"].read(10241).decode("utf8")
    require(installed.replace("\r\n", "\n") == viewer, "Código de visor inesperado")
    snap = cdn.get_distribution(Id=ids["Edge"])
    dist = snap["Distribution"]
    url = fn.get_function_url_config(FunctionName=ids["Admission"])
    origin = GuestOrigin(dist["ARN"], url["FunctionArn"], ids["Signing"], url["FunctionUrl"])
    verify_link(origin, snap)
    cfg = dist["DistributionConfig"]
    require(
        url["AuthType"] == "AWS_IAM"
        and not url.get("Cors")
        and dist["Status"] == "Deployed"
        and cfg["Enabled"]
        and cfg["Comment"] == name
        and len(grants(origin, fn.get_policy(FunctionName=origin.function_arn))) == 2
        and re.fullmatch(r"[a-z0-9]+\.cloudfront\.net", dist["DomainName"])
        and not cfg["Logging"]["Enabled"],
        "Firma o acceso inesperado",
    )
    require(cfg["CacheBehaviors"]["Quantity"] == 1 and cfg["Origins"]["Quantity"] == 2, "Rutas adicionales")
    for path in [cfg["DefaultCacheBehavior"], *cfg["CacheBehaviors"]["Items"]]:
        hooks = path["FunctionAssociations"]
        require(
            hooks["Quantity"] == 1
            and hooks["Items"][0]["EventType"] == "viewer-request"
            and hooks["Items"][0]["FunctionARN"].endswith("/" + name)
            and path["CachePolicyId"] == NO_CACHE
            and path["ResponseHeadersPolicyId"] == ids["Headers"]
            and path["ViewerProtocolPolicy"] == "https-only",
            "Filtro de ensayo",
        )
    for key in ("Signing", "StaticSigning"):
        control = cdn.get_origin_access_control(Id=ids[key])["OriginAccessControl"][
            "OriginAccessControlConfig"
        ]
        require(control["SigningBehavior"] == "always" and control["SigningProtocol"] == "sigv4", "Falta OAC")
    configs = {
        k: fn.get_function_configuration(FunctionName=ids[k])
        for k in ("Admission", "Worker", "Client", "EdgeStop", "Breaker")
    }
    for key, config in configs.items():
        require(
            config["State"] == "Active" and config["Environment"]["Variables"]["ENABLE_BEDROCK"] == "false",
            "Estado o IA",
        )
        if key in blobs:
            require(
                config["CodeSha256"] == base64.b64encode(hashlib.sha256(blobs[key]).digest()).decode(),
                "Código distinto",
            )
    worker = configs["Worker"]
    require(
        worker["VpcConfig"]["SubnetIds"] == [ids["Subnet"]]
        and worker["VpcConfig"]["SecurityGroupIds"] == [ids["Closed"]]
        and worker["Layers"][0]["CodeSize"] == len(blobs["Rules"])
        and configs["Client"]["Environment"]["Variables"]["TARGET"] == dist["DomainName"],
        "Red o destino",
    )
    table = s.client("dynamodb").describe_table(TableName=ids["Daily"])["Table"]
    require(
        table["OnDemandThroughput"] == {"MaxReadRequestUnits": 5, "MaxWriteRequestUnits": 20}, "Capacidad"
    )
    iam = s.client("iam")
    key_limit = {"ForAllValues:StringEquals": {"dynamodb:LeadingKeys": ["daily"]}}
    expected = {
        "ClientRole": [],
        "WorkerRole": expected_permissions("", worker["FunctionArn"], s.region_name, "")["WorkerRole"],
        "AdmissionRole": [
            statement(["dynamodb:GetItem", "dynamodb:UpdateItem"], table["TableArn"], Condition=key_limit),
            statement("lambda:InvokeFunction", worker["FunctionArn"]),
        ],
        "EdgeRole": [statement(["cloudfront:GetDistribution", "cloudfront:UpdateDistribution"], dist["ARN"])],
        "BreakerRole": [statement("lambda:PutFunctionConcurrency", origin.function_arn)],
        "StopRole": [statement("dynamodb:UpdateItem", table["TableArn"], Condition=key_limit)],
    }
    for key, rights in expected.items():
        role = ids[key]
        managed = iam.list_attached_role_policies(RoleName=role)
        inline = iam.list_role_policies(RoleName=role)
        require(
            not managed["AttachedPolicies"]
            and not managed["IsTruncated"]
            and not inline["IsTruncated"]
            and len(inline["PolicyNames"]) == bool(rights),
            "Permiso adicional " + key,
        )
        if rights:
            policy = iam.get_role_policy(RoleName=role, PolicyName=inline["PolicyNames"][0])["PolicyDocument"]
            require(policy["Statement"] == rights, "Permisos " + key)
    alarms = s.client("cloudwatch").describe_alarms(AlarmNames=[ids["Traffic"], ids["Alarm"]])["MetricAlarms"]
    require(
        len(alarms) == 2
        and all(
            a["ActionsEnabled"]
            and a["AlarmActions"]
            == [configs["EdgeStop" if a["MetricName"] == "Requests" else "Breaker"]["FunctionArn"]]
            for a in alarms
        ),
        "Alarma de corte",
    )
    print("Identidades, permisos mínimos, red, alarmas y código verificados", flush=True)
    return origin, dist["DomainName"]


def fetch(host, proof=None, body=None):
    conn = http.client.HTTPSConnection(host, timeout=26)
    headers = {"X-Preflight-Trial": proof} if proof else {}
    try:
        if body is not None:
            headers.update(
                {
                    "X-Amz-Content-Sha256": hashlib.sha256(body).hexdigest(),
                    "Content-Type": "application/json",
                    "X-Preflight": "audit",
                    "Origin": "https://" + host,
                    "Sec-Fetch-Site": "same-origin",
                }
            )
            conn.request("POST", "/guest/audit", body, headers)
        else:
            conn.request("GET", "/", headers=headers)
        res = conn.getresponse()
        return res.status, res.read(524289)
    finally:
        conn.close()


def close(s, origin, host, proof):
    fn = s.client("lambda")
    cdn = s.client("cloudfront")
    expected = [
        "put_function_concurrency",
        "update_distribution",
        "remove_permission",
        "delete_function_url_config",
    ]

    def maybe(call):
        try:
            return call(FunctionName=origin.function_arn)
        except fn.exceptions.ResourceNotFoundException:
            return None

    for _ in range(95):
        state = cdn.get_distribution(Id=origin.distribution_arn.split("/")[-1])
        step, params = next_step(
            origin,
            distribution=state,
            url=maybe(fn.get_function_url_config),
            policy=maybe(fn.get_policy),
            concurrency=fn.get_function_concurrency(FunctionName=origin.function_arn).get(
                "ReservedConcurrentExecutions"
            ),
        )
        if step == "verify_inaccessible":
            for body in (None, b"{}"):
                try:
                    status = fetch(host, proof, body)[0]
                    require(status in (403, 404, 410, 503), "Queda acceso externo")
                    print("Cierre externo", status, flush=True)
                except OSError:
                    print("Dominio sin respuesta tras el cierre", flush=True)
            print("Propagación completa, permisos y URL retirados", flush=True)
            return
        if step == "wait_for_propagation":
            time.sleep(6)
        else:
            require(step in expected, "Operación no permitida")
            getattr(cdn if step == "update_distribution" else fn, step)(**params)
            print("Cierre", step, flush=True)
    raise RuntimeError("Cierre no confirmado")


def client(fn, ids, proof, probe):
    result = fn.invoke(
        FunctionName=ids["Client"],
        InvocationType="RequestResponse",
        Payload=json.dumps({"proof": proof, "probe": probe}).encode(),
    )
    require("FunctionError" not in result, "Cliente remoto")
    return json.loads(result["Payload"].read(2048))


def activate(s, ids, origin, host, proof):
    fn = s.client("lambda", config=Config(retries={"total_max_attempts": 1}))
    for path in (None, b"{}"):
        status = fetch(host, None, path)[0]
        require(status == 403, "Acceso sin clave inesperado " + str(status))
    status = fetch(urlsplit(origin.url).hostname, None, b"{}")[0]
    require(status == 403, "Origen sin IAM")
    print("Web y POST sin autorización bloqueados. Acceso directo denegado.", flush=True)
    status, raw = fetch(host, proof, b"{}")
    if status != 200:
        print("Testigo local", status, "firma" if b"Signature" in raw else "rechazo", flush=True)
        raise RuntimeError("Sin testigo IAM")
    first = json.loads(raw)
    second = client(fn, ids, proof, True)
    require(isinstance(second, dict), "Segundo testigo sin respuesta IAM")
    different = first.pop("session") != second.pop("session")
    print(
        "OAC",
        first["kind"],
        second["kind"],
        "sesiones distintas",
        different,
        "huella del cuerpo",
        first["digest"],
        "coincidencia",
        second == first,
        flush=True,
    )
    require(
        first == second
        and first["iam"]
        and first["distribution"] == ids["Edge"]
        and first["digest"]
        and first["kind"] in ("role-id", "role", "service")
        and re.fullmatch("[a-f0-9]{64}", first["identity"] or ""),
        "Identidad OAC no comprobable",
    )
    db = s.client("dynamodb")
    table = ids["Daily"]
    db.put_item(TableName=table, Item=quota.initial_state(), ConditionExpression="attribute_not_exists(id)")
    cfg = fn.get_function_configuration(FunctionName=origin.function_arn)
    env = cfg["Environment"]["Variables"]
    require(
        env["ARMED"] == "false"
        and env["ENABLE_BEDROCK"] == "false"
        and env["DAILY_TABLE"] == table
        and env["WORKER"].endswith(":" + ids["Worker"]),
        "Variables inesperadas",
    )
    fn.update_function_configuration(
        FunctionName=origin.function_arn,
        RevisionId=cfg["RevisionId"],
        Handler="guest_aws.perimeter.entry.handler",
        Environment={
            "Variables": {
                **env,
                "ARMED": "true",
                "DISTRIBUTION_ID": ids["Edge"],
                "OAC_IDENTITY_SHA256": first["identity"],
            }
        },
    )
    fn.get_waiter("function_updated_v2").wait(FunctionName=origin.function_arn)
    require(fetch(host, proof, b"{}")[0] == 403, "Admisión abierta antes de habilitar la cuota")
    db.update_item(
        TableName=table,
        Key=quota.KEY,
        UpdateExpression="SET #on=:yes",
        ConditionExpression="#on=:off AND #rev=:zero",
        ExpressionAttributeNames={"#on": "enabled", "#rev": "revision"},
        ExpressionAttributeValues={":yes": {"BOOL": True}, ":off": {"BOOL": False}, ":zero": {"N": "0"}},
    )


def audit(s, ids, host, proof, folder):
    env = qa.environment(folder)
    browser = run_tool(
        "node",
        ["tests/browser/guest.mjs", "https://" + host, "--restricted"],
        env=env,
        input=proof.encode(),
        timeout=150,
        check=False,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    print(
        "Chrome",
        re.findall(rb"guest-status (\d+)", browser.stdout),
        re.findall(rb"guest.mjs:(\d+)", browser.stderr)[:2],
        flush=True,
    )
    require(browser.returncode == 0, "Navegador restringido")
    body = json.dumps({"iac_type": "terraform", "code": 'resource "aws_s3_bucket" "fixture" {}'}).encode()
    for expected in (200, 429):
        time.sleep(1.2)
        require(fetch(host, proof, body)[0] == expected, "Cuota del equipo")
    time.sleep(1.2)
    fn = s.client("lambda", config=Config(retries={"total_max_attempts": 1}))
    require(client(fn, ids, proof, False) == 200, "Segundo origen")
    row = s.client("dynamodb").get_item(TableName=ids["Daily"], Key=quota.KEY, ConsistentRead=True)["Item"]
    recent = json.loads(row["record"]["S"])["recent"]
    require(
        row["revision"] == {"N": "7"}
        and row["lease"] == {"N": "0"}
        and len(set(recent)) == 2
        and len(recent) == 7,
        "Orígenes o saldo",
    )
    require(
        fn.get_account_settings()["AccountLimit"]["UnreservedConcurrentExecutions"] >= 10,
        "Capacidad regional",
    )
    print("Motor aislado, 6 locales, séptima 429, una remota, dos redes y capacidad regional OK", flush=True)


def edge_alarm(s, ids, host, end):
    cdn = s.client("cloudfront")
    cw = s.client("cloudwatch")
    for _ in range(EDGE_LIMIT):
        require(fetch(host)[0] == 403, "Rechazo de visor")
    print("Estímulo de visor finalizado", datetime.now(timezone.utc).isoformat(), flush=True)
    until = min(end - 30, time.time() + 440)
    while time.time() < until:
        alarm = cw.describe_alarms(AlarmNames=[ids["Traffic"]])["MetricAlarms"][0]
        cfg = cdn.get_distribution(Id=ids["Edge"])["Distribution"]["DistributionConfig"]
        if not cfg["Enabled"]:
            require(alarm["StateValue"] == "ALARM", "Origen del apagado")
            print(
                "Corte automático CloudFront",
                alarm["StateUpdatedTimestamp"].isoformat(),
                datetime.now(timezone.utc).isoformat(),
                flush=True,
            )
            return
        time.sleep(12)
    raise RuntimeError("Alarma de tráfico sin corte confirmado")


def verify_removal(s, ids, name):
    cdn = s.client("cloudfront")
    fn = s.client("lambda")

    def missing(call, error, **params):
        try:
            call(**params)
        except ClientError as exc:
            if exc.response["Error"]["Code"] in error:
                return
            raise
        raise RuntimeError("Recurso pendiente " + call.__name__)

    missing(cdn.get_distribution, {"NoSuchDistribution"}, Id=ids["Edge"])
    for stage in ("LIVE", "DEVELOPMENT"):
        missing(cdn.describe_function, {"NoSuchFunctionExists"}, Name=name, Stage=stage)
    for key in ("Signing", "StaticSigning"):
        missing(cdn.get_origin_access_control, {"NoSuchOriginAccessControl"}, Id=ids[key])
    missing(cdn.get_response_headers_policy, {"NoSuchResponseHeadersPolicy"}, Id=ids["Headers"])
    missing(cdn.get_origin_request_policy, {"NoSuchOriginRequestPolicy"}, Id=ids["Forward"])
    missing(s.client("dynamodb").describe_table, {"ResourceNotFoundException"}, TableName=ids["Daily"])
    missing(s.client("scheduler").get_schedule_group, {"ResourceNotFoundException"}, Name=ids["Timers"])
    iam = s.client("iam")
    for key in ("ClientRole", "AdmissionRole", "WorkerRole", "StopRole", "BreakerRole", "EdgeRole"):
        missing(iam.get_role, {"NoSuchEntity"}, RoleName=ids[key])
    missing(s.client("s3").head_bucket, {"404", "NoSuchBucket"}, Bucket=ids["Site"])
    missing(fn.get_function_url_config, {"ResourceNotFoundException"}, FunctionName=ids["Admission"])
    for key in ("Admission", "Client", "Worker", "Breaker", "EdgeStop"):
        missing(fn.get_function_configuration, {"ResourceNotFoundException"}, FunctionName=ids[key])
    ec2 = s.client("ec2")
    selector = [{"Name": "vpc-id", "Values": [ids["Network"]]}]
    require(
        not ec2.describe_network_interfaces(Filters=selector)["NetworkInterfaces"]
        and not ec2.describe_vpcs(Filters=selector)["Vpcs"],
        "Red pendiente",
    )
    require(not fn.list_layer_versions(LayerName=name + "-rules")["LayerVersions"], "Capa pendiente")
    require(
        not s.client("logs").describe_log_groups(logGroupNamePrefix="/aws/lambda/" + name)["logGroups"],
        "Logs pendientes",
    )
    require(
        not s.client("cloudwatch").describe_alarms(AlarmNames=[name, name + "-edge"])["MetricAlarms"],
        "Alarma pendiente",
    )
    print("Verificación posterior de CloudFront, S3, Lambda, red y alarmas OK", flush=True)


def rehearse(root, dist, folder):
    budget = os.environ.get("PREFLIGHT_QA_BUDGET")
    zone = os.environ.get("PREFLIGHT_GUEST_ZONE", "")
    s = boto3.Session()
    require(
        s.region_name == "us-east-1" and re.fullmatch("us-east-1[a-z]", zone) and budget,
        "Falta región, zona o presupuesto",
    )
    verify_free_plan(s, budget)
    cf = s.client("cloudformation")
    require(
        not any(
            i["StackName"].startswith("preflight-iac-guest-")
            for page in cf.get_paginator("describe_stacks").paginate()
            for i in page["Stacks"]
        ),
        "Ensayo pendiente",
    )
    require(
        s.client("lambda").get_account_settings()["AccountLimit"]["UnreservedConcurrentExecutions"] >= 10,
        "Capacidad regional",
    )
    s3 = s.client("s3")
    source = outputs(cf.describe_stacks(StackName="aws-sam-cli-managed-default")["Stacks"][0])["SourceBucket"]
    name = "preflight-iac-guest-" + secrets.token_hex(6)
    proof = secrets.token_hex(32)
    blobs = archives(root)
    with ExitStack() as cleanup:
        codes = upload(s3, source, name + "/", blobs, cleanup)
        end = (int(time.time()) // 60 + 23) * 60
        doc = build(root, end, hashlib.sha256(proof.encode()).hexdigest(), zone, codes)
        ids = provision(cf, name, doc, zone, end, cleanup)
        viewer = doc["Resources"]["Viewer"]["Properties"]["FunctionCode"]
        origin, host = inspect(s, ids, zone, name, blobs, viewer)
        website(s3, ids["Site"], dist, cleanup)
        cleanup.callback(close, s, origin, host, proof)
        try:
            activate(s, ids, origin, host, proof)
            audit(s, ids, host, proof, folder)
        except RuntimeError as error:
            # La prueba de tráfico rechazado es independiente del motor.
            # Solo continuar si ya se verificó que ambos accesos anónimos se deniegan.
            if str(error) not in {
                "Identidad OAC no comprobable",
                "Navegador restringido",
                "Cuota del equipo",
                "Segundo origen",
            }:
                raise
            fn = s.client("lambda")
            fn.put_function_concurrency(FunctionName=origin.function_arn, ReservedConcurrentExecutions=0)
            require(
                fn.get_function_concurrency(FunctionName=origin.function_arn).get(
                    "ReservedConcurrentExecutions"
                )
                == 0,
                "Corte incompleto",
            )
            print("Admisión cerrada. Verificar alarma por separado", str(error), flush=True)
            edge_alarm(s, ids, host, end)
            raise
        edge_alarm(s, ids, host, end)
    verify_removal(s, ids, name)
    print("PREFLIGHT_RESTRICTED_OK")


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--deploy-restricted", action="store_true", required=True)
    parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="pfg-edge-") as tmp:
        folder = Path(tmp)
        report = json.loads((qa.security.OUTPUT / qa.REPORT).read_bytes())
        qa.check_evidence(report, folder)
        root = folder / "current"
        env = qa.environment(folder)
        qa.build_sam(root, env)
        dist = folder / "dist"
        qa.execute(
            "corepack",
            ["pnpm", "build", "--mode", "guest", "--outDir", str(dist)],
            {**env, "PREFLIGHT_ISOLATED": "1"},
            ROOT / "frontend",
        )
        rehearse(root, dist, folder)


if __name__ == "__main__":
    try:
        main()
    except ClientError as exc:
        sys.exit(exc.operation_name + " " + exc.response["Error"]["Code"])
    except RuntimeError as exc:
        sys.exit(str(exc))
    except Exception as exc:
        sys.exit(type(exc).__name__)
