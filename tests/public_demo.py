"""Publicar una única demo aislada tras validar el acceso restringido."""

import argparse
import hashlib
import json
import os
import re
import secrets
import subprocess
import sys
import tempfile
import time
from contextlib import ExitStack
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlsplit

import boto3
from botocore.exceptions import ClientError

import restricted_aws as trial
import restricted_stack
import validate_local as qa
from guest_rehearsal import resources, remove
from local_tools import ROOT, run_tool
from perimeter_stack import get, role, sub
from perimeter_stop import GuestOrigin
from preview_aws import outputs, versions
from release_qa import verify_free_plan
from security_policy import require, statement

MAX_DAYS = 8
EDGE_LIMIT = 240
CALL_LIMIT = 48
DAY_LIMIT = 2000


def viewer(root, start, end, files):
    base = root / "guest_aws/perimeter"
    wrapper = (base / "public.js").read_text("utf8")
    audit = (base / "viewer.js").read_text("utf8")
    require(0 < end - start <= MAX_DAYS * 86400 and "index.html" in files, "Ventana o web")
    require(audit.count("end - 1800") == 1 and audit.count("function handler(") == 1, "Filtro cambiado")
    for key in files:
        require(
            re.fullmatch(r"index\.html|plane\.svg|assets/[\w.-]+\.(?:js|css|woff2?)", key), "Ruta inesperada"
        )
    code = wrapper.replace("__START__", str(start)).replace("__CLOSE__", str(end))
    code = code.replace("__FILES__", json.dumps(sorted("/" + f for f in files)))
    audit = audit.replace("function handler(", "function audit(").replace("__END_EPOCH__", str(end))
    code += "\n" + audit.replace("end - 1800", str(start))
    require(
        len(code.encode()) < 10000
        and "__" not in code.replace(json.dumps(sorted("/" + f for f in files)), ""),
        "Visor incompleto",
    )
    return code


def template(root, start, end, proof_hash, zone, codes):
    require(0 < end - start <= MAX_DAYS * 86400, "Ventana fuera de límites")
    doc = restricted_stack.build(root, end, proof_hash, zone, codes)
    doc["Description"] = "Time-limited PreFlight jury demo. Restricted until verified. No Bedrock."
    r = doc["Resources"]
    # La clave temporal solo sirve durante el arranque. Tras las pruebas se publica otro visor.
    r["Viewer"]["Properties"]["FunctionCode"] = restricted_stack.restricted(root, start + 1800, proof_hash)
    for logical in ("Admission", "Worker"):
        r[logical]["Properties"]["Environment"]["Variables"]["OPEN_EPOCH"] = str(start)
    r["Alarm"]["Properties"]["Threshold"] = CALL_LIMIT
    r["Traffic"]["Properties"]["Threshold"] = EDGE_LIMIT
    headers = r["Headers"]["Properties"]["ResponseHeadersPolicyConfig"]["CustomHeadersConfig"]["Items"]
    headers.append({"Header": "X-Robots-Tag", "Value": "noindex, nofollow, noarchive", "Override": True})
    # Un segundo corte cubre el tráfico sostenido que no alcanza el umbral de ráfaga.
    alarm = r["Traffic"]["Properties"]
    daily_arn = sub(
        "arn:${AWS::Partition}:cloudwatch:${AWS::Region}:${AWS::AccountId}:alarm:${AWS::StackName}-daily"
    )
    r["DailyTraffic"] = {
        **r["Traffic"],
        "DependsOn": "AllowDaily",
        "Properties": {
            **alarm,
            "Period": 86400,
            "Threshold": DAY_LIMIT,
            "AlarmName": sub("${AWS::StackName}-daily"),
        },
    }
    r["AllowDaily"] = restricted_stack.resource(
        "Lambda::Permission", **{**r["AllowAlarm"]["Properties"], "SourceArn": daily_arn}
    )
    r["EdgeStop"]["Properties"]["Environment"]["Variables"]["DAILY_ARN"] = daily_arn
    trigger = datetime.fromtimestamp((end + 59) // 60 * 60, timezone.utc).strftime("%Y-%m-%dT%H:%M:%S")
    r["Stop"]["Properties"]["ScheduleExpression"] = f"at({trigger})"
    # Dos temporizadores independientes cierran la distribución y la función.
    r["ShutdownRole"] = role(
        [statement("lambda:InvokeFunction", [get("EdgeStop"), get("Breaker")])], scheduler=True
    )
    for name in ("EdgeStop", "Breaker"):
        stop = r["Stop"]["Properties"]
        r[name]["Properties"]["Environment"]["Variables"]["END_EPOCH"] = str(end)
        r["Expire" + name] = restricted_stack.resource(
            "Scheduler::Schedule",
            **{
                **stop,
                "Target": {
                    "RoleArn": get("ShutdownRole"),
                    "Arn": get(name),
                    "RetryPolicy": {"MaximumRetryAttempts": 5, "MaximumEventAgeInSeconds": 900},
                    "Input": json.dumps({"action": "expire"}),
                },
            },
        )
    return doc


def controls(session, ids, end):
    cw = session.client("cloudwatch")
    rules = {
        "Alarm": (CALL_LIMIT, 300, "Invocations", "Breaker"),
        "Traffic": (EDGE_LIMIT, 300, "Requests", "EdgeStop"),
        "DailyTraffic": (DAY_LIMIT, 86400, "Requests", "EdgeStop"),
    }
    alarms = cw.describe_alarms(AlarmNames=[ids[k] for k in rules])["MetricAlarms"]
    require(len(alarms) == 3, "Faltan alarmas")
    for k, (limit, seconds, metric, target) in rules.items():
        a = next(item for item in alarms if item["AlarmName"] == ids[k])
        require(
            a["Threshold"] == limit
            and a["Period"] == seconds
            and a["MetricName"] == metric
            and a["ActionsEnabled"]
            and a["StateValue"] != "ALARM"
            and len(a["AlarmActions"]) == 1
            and a["AlarmActions"][0].endswith(":" + ids[target]),
            "Alarma inesperada",
        )
    trigger = datetime.fromtimestamp((end + 59) // 60 * 60, timezone.utc).strftime("%Y-%m-%dT%H:%M:%S")
    scheduler = session.client("scheduler")
    for key, target in (
        ("Stop", "dynamodb:updateItem"),
        ("ExpireEdgeStop", ids["EdgeStop"]),
        ("ExpireBreaker", ids["Breaker"]),
    ):
        item = scheduler.get_schedule(GroupName=ids["Timers"], Name=ids[key].split("/")[-1])
        require(
            item["State"] == "ENABLED"
            and item["ScheduleExpression"] == f"at({trigger})"
            and item["Target"]["Arn"].endswith(":" + target),
            "Temporizador inesperado",
        )
    print("Tres alarmas y tres cierres verificados", flush=True)


def publish(cdn, name, before, code):
    record = cdn.get_function(Name=name, Stage="DEVELOPMENT")
    require(record["FunctionCode"].read().decode().replace("\r\n", "\n") == before, "Revisión distinta")
    update = cdn.update_function(
        Name=name,
        IfMatch=record["ETag"],
        FunctionCode=code.encode(),
        FunctionConfig={"Comment": "PreFlight jury demo with expiry", "Runtime": "cloudfront-js-2.0"},
    )
    cdn.publish_function(Name=name, IfMatch=update["ETag"])
    for _ in range(65):
        time.sleep(4)
        live = cdn.get_function(Name=name, Stage="LIVE")["FunctionCode"].read().decode()
        if live == code:
            return
    raise RuntimeError("No se confirmó la publicación del visor")


def check_web(host, folder):
    for _ in range(45):
        status, raw = trial.fetch(host)
        if status == 200:
            require(b'content="guest"' in raw, "Aplicación incorrecta")
            break
        require(status == 403, "Respuesta inesperada de CloudFront")
        time.sleep(4)
    else:
        raise RuntimeError("Propagación pendiente")
    print("Acceso HTTPS anónimo OK", flush=True)
    time.sleep(6)
    check = run_tool(
        "node",
        ["tests/browser/guest.mjs", "https://" + host, "--public"],
        env=qa.environment(folder),
        timeout=150,
        check=False,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    print(
        "Chrome público",
        check.stdout.decode()[:250],
        re.findall(rb"guest.mjs:(\d+)", check.stderr)[:2],
        flush=True,
    )
    require(check.returncode == 0 and b"PUBLIC_OK" in check.stdout, "Prueba pública incompleta")


def start_demo(root, dist, folder, end):
    session = boto3.Session()
    zone = os.environ["PREFLIGHT_GUEST_ZONE"]
    require(session.region_name == "us-east-1" and re.fullmatch("us-east-1[a-z]", zone), "Zona inesperada")
    verify_free_plan(session, os.environ["PREFLIGHT_QA_BUDGET"])
    cf = session.client("cloudformation")
    s3 = session.client("s3")
    fn = session.client("lambda")
    cdn = session.client("cloudfront")
    require(
        not any(
            i["StackName"].startswith("preflight-iac-guest-")
            for page in cf.get_paginator("describe_stacks").paginate()
            for i in page["Stacks"]
        ),
        "Hay otro stack de invitados. Conservar el contador.",
    )
    require(
        fn.get_account_settings()["AccountLimit"]["UnreservedConcurrentExecutions"] >= 10,
        "Capacidad compartida",
    )
    source = outputs(cf.describe_stacks(StackName="aws-sam-cli-managed-default")["Stacks"][0])["SourceBucket"]
    name = "preflight-iac-guest-" + secrets.token_hex(6)
    proof = secrets.token_hex(32)
    blobs = trial.archives(root)
    files = [p.relative_to(dist).as_posix() for p in dist.rglob("*") if p.is_file()]
    require(
        2 < len(files) <= 16 and sum((dist / k).stat().st_size for k in files) < 2500000,
        "Presupuesto de la web",
    )
    start = int(time.time())
    require(3600 < end - start <= MAX_DAYS * 86400, "Duración inválida")
    code = viewer(root, start, end, files)
    with ExitStack() as rollback:
        with ExitStack() as staging:
            codes = trial.upload(s3, source, name + "/", blobs, staging)
            doc = template(root, start, end, hashlib.sha256(proof.encode()).hexdigest(), zone, codes)
            require(len(json.dumps(doc).encode()) < 51200, "Plantilla demasiado grande")
            probe = folder / "demo.json"
            probe.write_text(json.dumps(doc), encoding="utf8")
            qa.execute(
                "sam",
                ["validate", "--lint", "--template-file", probe],
                qa.environment(folder),
                root / "guest_aws",
            )
            ids = trial.provision(cf, name, doc, zone, end, rollback)
        require(not versions(s3, source, name + "/"), "Restos de SAM")
        restricted = doc["Resources"]["Viewer"]["Properties"]["FunctionCode"]
        origin, host = trial.inspect(session, ids, zone, name, blobs, restricted)
        controls(session, ids, end)
        trial.website(s3, ids["Site"], dist, rollback)
        rollback.callback(trial.close, session, origin, host, proof)
        trial.activate(session, ids, origin, host, proof)
        require(trial.client(fn, ids, proof, False) == 200, "Sin confirmación de la segunda red")
        fn.put_function_concurrency(FunctionName=ids["Client"], ReservedConcurrentExecutions=0)
        require(
            fn.get_function_concurrency(FunctionName=ids["Client"]).get("ReservedConcurrentExecutions") == 0,
            "Cliente abierto",
        )
        require(time.time() - start < 1500, "Ventana de preparación agotada")
        controls(session, ids, end)
        publish(cdn, name, restricted, code)
        check_web(host, folder)
        body = json.dumps({"iac_type": "terraform", "code": 'resource "aws_s3_bucket" "fixture" {}'}).encode()
        for expected in (200, 429):
            time.sleep(1.3)
            status = trial.fetch(host, None, body)[0]
            print("Admisión", status, flush=True)
            require(status == expected, "Verificar límite por red")
        require(trial.fetch(urlsplit(origin.url).hostname, None, b"{}")[0] == 403, "Origen expuesto")
        controls(session, ids, end)
        ledger = session.client("dynamodb").get_item(
            TableName=ids["Daily"], Key={"id": {"S": "daily"}}, ConsistentRead=True
        )["Item"]
        require(
            int(ledger["revision"]["N"]) >= 7
            and int(ledger["expires"]["N"]) >= end + 86400
            and ledger["lease"]["N"] == "0",
            "Contador incorrecto",
        )
        rollback.pop_all()
        print("PREFLIGHT_PUBLIC_OK", name, "https://" + host + "/", ledger["revision"]["N"], flush=True)


def retire(name):
    require(re.fullmatch("preflight-iac-guest-[0-9a-f]{12}", name), "Stack inesperado")
    session = boto3.Session()
    require(session.region_name == "us-east-1", "Región distinta")
    cf = session.client("cloudformation")
    stack = cf.describe_stacks(StackName=name)["Stacks"][0]
    tags = {x["Key"]: x["Value"] for x in stack["Tags"]}
    require(
        stack["StackName"] == name
        and tags.get("Purpose") == "GuestRehearsal"
        and tags.get("Audience") == "Jury"
        and stack["Description"].startswith("Time-limited PreFlight jury demo.")
        and datetime.now(timezone.utc) >= datetime.fromisoformat(tags["ExpiresUTC"]),
        "Stack no vencido o ajeno",
    )
    ids = {r["LogicalResourceId"]: r["PhysicalResourceId"] for r in resources(cf, stack["StackId"])}
    require(
        ids["Site"].startswith(name + "-site-")
        and ids["Admission"].startswith(name + "-Admission-")
        and "ExpireEdgeStop" in ids,
        "Recursos ajenos",
    )
    cdn = session.client("cloudfront")
    dist = cdn.get_distribution(Id=ids["Edge"])["Distribution"]
    require(dist["DistributionConfig"]["Comment"] == name, "Distribución ajena")
    fn = session.client("lambda")
    url = fn.get_function_url_config(FunctionName=ids["Admission"])
    origin = GuestOrigin(dist["ARN"], url["FunctionArn"], ids["Signing"], url["FunctionUrl"])
    trial.close(session, origin, dist["DomainName"], None)
    bucket = ids["Site"]
    s3 = session.client("s3")
    objects = s3.list_objects_v2(Bucket=bucket)
    keys = [o["Key"] for o in objects.get("Contents", [])]
    require(
        not objects["IsTruncated"]
        and len(keys) <= 16
        and all(re.fullmatch(r"index\.html|plane\.svg|assets/[\w.-]+\.(?:js|css|woff2?)", k) for k in keys),
        "Web inesperada",
    )
    if keys:
        result = s3.delete_objects(Bucket=bucket, Delete={"Objects": [{"Key": k} for k in keys]})
        require(
            not result.get("Errors") and not s3.list_objects_v2(Bucket=bucket)["KeyCount"], "Web pendiente"
        )
    remove(cf, stack["StackId"], name)
    trial.verify_removal(session, ids, name)


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    action = parser.add_mutually_exclusive_group(required=True)
    action.add_argument("--open-until-utc", help="Cierre de admisión YYYY-MM-DDTHH:MM en UTC")
    action.add_argument("--retire-expired", help="Nombre exacto del stack de la demo vencida")
    args = parser.parse_args()
    if args.retire_expired:
        return retire(args.retire_expired)
    end = (
        int(datetime.strptime(args.open_until_utc, "%Y-%m-%dT%H:%M").replace(tzinfo=timezone.utc).timestamp())
        + 20
    )
    with tempfile.TemporaryDirectory(prefix="pf-jury-") as path:
        folder = Path(path)
        report = json.loads((qa.security.OUTPUT / qa.REPORT).read_bytes())
        qa.check_evidence(report, folder)
        root = folder / "current"
        env = qa.environment(folder)
        print("Compilación aislada", flush=True)
        qa.build_sam(root, env)
        dist = folder / "dist"
        qa.execute(
            "corepack",
            ["pnpm", "build", "--mode", "guest", "--outDir", str(dist)],
            {**env, "PREFLIGHT_ISOLATED": "1"},
            ROOT / "frontend",
        )
        start_demo(root, dist, folder, end)


if __name__ == "__main__":
    try:
        main()
    except ClientError as exc:
        sys.exit(exc.operation_name + " " + exc.response["Error"]["Code"])
    except RuntimeError as exc:
        sys.exit(str(exc))
