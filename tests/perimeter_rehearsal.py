"""Ensayo privado de PROD-1. Función en DEVELOPMENT, sin publicar ni crear una URL."""

import argparse
import base64
import hashlib
import ipaddress
import json
import os
import secrets
import sys
import tempfile
import time
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack
from datetime import datetime, timezone
from pathlib import Path

import boto3
from botocore.config import Config
from botocore.exceptions import ClientError

from guest_rehearsal import launch, resources
from local_tools import ROOT
from perimeter_stack import DISTRIBUTION, IDENTITY, THRESHOLD, package, template
from preview_aws import clean_assets, outputs, versions
from release_qa import verify_free_plan
from security_policy import require, statement

sys.path.insert(0, str(ROOT))
from guest_aws.perimeter import quota


def create(s, cleanup, name, root):
    cf, s3 = s.client("cloudformation"), s.client("s3")
    bucket = outputs(cf.describe_stacks(StackName="aws-sam-cli-managed-default")["Stacks"][0])["SourceBucket"]
    prefix = name + "/"
    require(
        s3.get_bucket_versioning(Bucket=bucket).get("Status") == "Enabled"
        and all(s3.get_public_access_block(Bucket=bucket)["PublicAccessBlockConfiguration"].values())
        and not versions(s3, bucket, prefix),
        "Bucket o prefijo de ensayo no disponible",
    )
    zip_data = package(root)
    digest = base64.b64encode(hashlib.sha256(zip_data).digest()).decode()
    cleanup.callback(clean_assets, s3, bucket, prefix)
    obj = s3.put_object(
        Bucket=bucket,
        Key=prefix + "admission.zip",
        Body=zip_data,
        ChecksumSHA256=digest,
        IfNoneMatch="*",
        ServerSideEncryption="AES256",
    )
    require(obj.get("VersionId") and obj.get("ChecksumSHA256") == digest, "Carga de código incompleta")
    end = (int(time.time()) // 60 + 7) * 60
    doc = template(
        root,
        end,
        {"S3Bucket": bucket, "S3Key": prefix + "admission.zip", "S3ObjectVersion": obj["VersionId"]},
    )
    utc = datetime.fromtimestamp(end, timezone.utc).isoformat()
    print("PROD-1 privado", name, "cierre", utc, flush=True)
    stack = launch(
        cf,
        cleanup,
        name,
        TemplateBody=json.dumps(doc),
        Capabilities=["CAPABILITY_IAM"],
        OnFailure="DELETE",
        TimeoutInMinutes=4,
        Tags=[{"Key": "Purpose", "Value": "GuestRehearsal"}, {"Key": "ExpiresUTC", "Value": utc}],
    )
    while time.time() < end - 155:
        state = cf.describe_stacks(StackName=stack)["Stacks"][0]
        if state["StackStatus"] == "CREATE_COMPLETE":
            ids = {row["LogicalResourceId"]: row["PhysicalResourceId"] for row in resources(cf, stack)}
            require(
                set(ids) == set(doc["Resources"])
                and ids["Daily"].startswith(name + "-Daily-")
                and all(ids[k].startswith(name + "-") for k in ("Admission", "Breaker", "Sink"))
                and ids["Alarm"] == name,
                "Inventario inesperado",
            )
            print("Stack aislado creado", len(ids), flush=True)
            return ids, end, digest
        if state["StackStatus"] != "CREATE_IN_PROGRESS":
            for event in cf.describe_stack_events(StackName=stack)["StackEvents"]:
                if event["ResourceStatus"] == "CREATE_FAILED":
                    print("Fallo", event["LogicalResourceId"], flush=True)
            raise RuntimeError("Creación incompleta")
        time.sleep(4)
    raise RuntimeError("Tiempo insuficiente para probar y retirar")


def verify_roles(iam, ids, table_arn, functions):
    key = {"ForAllValues:StringEquals": {"dynamodb:LeadingKeys": ["daily"]}}
    expected = {
        "SinkRole": [],
        "StopRole": [statement("dynamodb:UpdateItem", table_arn, Condition=key)],
        "AdmissionRole": [
            statement(["dynamodb:GetItem", "dynamodb:UpdateItem"], table_arn, Condition=key),
            statement("lambda:InvokeFunction", functions["Sink"]),
        ],
        "BreakerRole": [statement("lambda:PutFunctionConcurrency", functions["Admission"])],
    }
    for logical, grants in expected.items():
        role = ids[logical]
        managed = iam.list_attached_role_policies(RoleName=role)
        policies = iam.list_role_policies(RoleName=role)
        require(
            not managed["AttachedPolicies"]
            and not managed.get("IsTruncated")
            and not policies.get("IsTruncated")
            and policies["PolicyNames"] == (["GuestProbe"] if grants else []),
            "Permisos adicionales en " + logical,
        )
        if grants:
            actual = iam.get_role_policy(RoleName=role, PolicyName="GuestProbe")["PolicyDocument"]
            require(actual["Statement"] == grants, "Ámbito inesperado en " + logical)


def check_scope(s, name, ids, digest):
    cdn = s.client("cloudfront")
    signing = cdn.get_origin_access_control(Id=ids["Signing"])["OriginAccessControl"][
        "OriginAccessControlConfig"
    ]
    require(
        signing["SigningBehavior"] == "always"
        and signing["SigningProtocol"] == "sigv4"
        and signing["OriginAccessControlOriginType"] == "lambda",
        "Firma de origen",
    )
    policy = cdn.get_origin_request_policy(Id=ids["Forward"])["OriginRequestPolicy"][
        "OriginRequestPolicyConfig"
    ]
    headers = policy["HeadersConfig"]
    require(
        policy["CookiesConfig"]["CookieBehavior"] == "none"
        and policy["QueryStringsConfig"]["QueryStringBehavior"] == "none"
        and headers["HeaderBehavior"] == "whitelist"
        and {h.lower() for h in headers["Headers"]["Items"]}
        == {
            "content-type",
            "x-preflight-digest",
            "x-preflight",
            "x-preflight-distribution",
            "x-preflight-viewer",
        },
        "Reenvío inesperado",
    )
    fn = s.client("lambda")
    functions = {}
    table = s.client("dynamodb").describe_table(TableName=ids["Daily"])["Table"]
    require(
        table["OnDemandThroughput"] == {"MaxReadRequestUnits": 5, "MaxWriteRequestUnits": 20},
        "Capacidad inesperada",
    )
    for key in ("Admission", "Sink", "Breaker"):
        config = fn.get_function_configuration(FunctionName=ids[key])
        functions[key] = config["FunctionArn"]
        require(
            config["State"] == "Active"
            and config["Role"].endswith("/" + ids[key + "Role"])
            and config["Environment"]["Variables"]["ENABLE_BEDROCK"] == "false"
            and not fn.list_function_url_configs(FunctionName=ids[key])["FunctionUrlConfigs"],
            "Estado o acceso Lambda",
        )
        if key == "Admission":
            require(config["CodeSha256"] == digest, "Código distinto")
    verify_roles(s.client("iam"), ids, table["TableArn"], functions)
    alarm = s.client("cloudwatch").describe_alarms(AlarmNames=[name])["MetricAlarms"][0]
    require(
        alarm["ActionsEnabled"]
        and alarm["MetricName"] == "Invocations"
        and alarm["Namespace"] == "AWS/Lambda"
        and alarm["Period"] == 300
        and alarm["Statistic"] == "Sum"
        and alarm["EvaluationPeriods"] == 1
        and not alarm.get("OKActions")
        and alarm["Threshold"] == THRESHOLD
        and alarm["Dimensions"] == [{"Name": "FunctionName", "Value": ids["Admission"]}]
        and len(alarm["AlarmActions"]) == 1
        and alarm["AlarmActions"][0].endswith(":" + ids["Breaker"]),
        "Alarma inesperada",
    )
    print("Firma, cabeceras, código, ausencia de URL, alarma y Bedrock apagado OK", flush=True)


def check_viewer(cdn, name):
    info = cdn.describe_function(Name=name, Stage="DEVELOPMENT")
    require(info["FunctionSummary"]["FunctionMetadata"]["Stage"] == "DEVELOPMENT", "Etapa de visor")
    host = "d123.cloudfront.net"
    body = "{}"
    values = {
        "host": host,
        "origin": "https://" + host,
        "sec-fetch-site": "same-origin",
        "content-type": "application/json",
        "content-length": str(len(body)),
        "x-preflight": "audit",
        "x-amz-content-sha256": hashlib.sha256(body.encode()).hexdigest(),
    }

    def run(ip, extra):
        event = {
            "version": "1.0",
            "context": {
                "distributionDomainName": host,
                "distributionId": DISTRIBUTION,
                "eventType": "viewer-request",
                "requestId": "synthetic",
            },
            "viewer": {"ip": ip},
            "request": {
                "method": "POST",
                "uri": "/guest/audit",
                "querystring": {},
                "cookies": {},
                "headers": {k: {"value": v} for k, v in {**values, **extra}.items()},
            },
        }
        result = cdn.test_function(
            Name=name, Stage="DEVELOPMENT", IfMatch=info["ETag"], EventObject=json.dumps(event).encode()
        )["TestResult"]
        require(
            not result.get("FunctionErrorMessage") and not result.get("FunctionExecutionLogs"),
            "Error del visor",
        )
        return json.loads(result["FunctionOutput"])

    for extra, expected in (
        ({"x-preflight-viewer": "192.0.2.5"}, 403),
        ({"content-length": "131073"}, 413),
        ({"origin": "https://other.invalid"}, 403),
    ):
        require(run("192.0.2.1", extra).get("response", {}).get("statusCode") == expected, "Filtro de visor")
    fixtures = []
    for ip in ("192.0.2.1", "2001:db8::1"):
        result = run(ip, {"x-forwarded-for": "192.0.2.99"})
        require("request" in result, "El visor rechazó la entrada válida")
        h = result["request"]["headers"]
        require(
            h["x-preflight-viewer"]["value"] == ip and h["x-preflight-distribution"]["value"] == DISTRIBUTION,
            "Origen inesperado",
        )
        # TestFunction no firma ni hace red. El contexto IAM se simula explícitamente aquí.
        fixtures.append(
            {
                "version": "2.0",
                "rawPath": "/guest/audit",
                "rawQueryString": "",
                "body": body,
                "isBase64Encoded": False,
                "requestContext": {"http": {"method": "POST"}, "authorizer": {"iam": {"userArn": IDENTITY}}},
                "headers": {
                    k: h[k]["value"]
                    for k in (
                        "content-type",
                        "x-preflight",
                        "x-preflight-digest",
                        "x-preflight-viewer",
                        "x-preflight-distribution",
                    )
                },
            }
        )
    print("TestFunction DEVELOPMENT · dos orígenes sintéticos y tres rechazos OK", flush=True)
    return fixtures


def compete(db, table):
    def take(ip):
        return quota.reserve(db, table, ipaddress.ip_address(ip).packed, int(time.time() * 1000))

    with ThreadPoolExecutor(max_workers=2) as pool:
        results = list(pool.map(take, ("192.0.2.3", "192.0.2.4")))
    winners = [r for r in results if r]
    require(winners == [{"N": "8"}], "Exclusión de turnos")
    quota.release(db, table, winners[0])
    print("DynamoDB · un turno entre dos aspirantes", flush=True)


def probe(s, ids, fixtures):
    db = s.client("dynamodb", config=Config(retries={"total_max_attempts": 1}))
    fn = s.client("lambda", config=Config(retries={"total_max_attempts": 1}, read_timeout=24))
    table = ids["Daily"]

    def send(event, expected):
        response = fn.invoke(
            FunctionName=ids["Admission"],
            InvocationType="RequestResponse",
            Payload=json.dumps(event).encode(),
        )
        require(not response.get("FunctionError"), "Falló la función de admisión")
        data = json.loads(response["Payload"].read())
        require(
            data["statusCode"] == expected and data["body"] == "{}",
            "Admisión inesperada " + str(data["statusCode"]),
        )

    db.put_item(TableName=table, Item=quota.initial_state(), ConditionExpression="attribute_not_exists(id)")
    a, b = fixtures
    send(a, 403)
    db.update_item(
        TableName=table,
        Key=quota.KEY,
        UpdateExpression="SET #on = :on",
        ConditionExpression="#on = :off AND #rev = :zero",
        ExpressionAttributeNames={"#on": "enabled", "#rev": "revision"},
        ExpressionAttributeValues={":on": {"BOOL": True}, ":off": {"BOOL": False}, ":zero": {"N": "0"}},
    )
    send({**a, "requestContext": {}}, 403)
    for _ in range(6):
        time.sleep(1.15)
        send(a, 422)
    time.sleep(1.15)
    send(a, 429)
    send(b, 422)
    print("Lambda privada · seis admisiones, séptima 429 y segunda red admitida", flush=True)
    time.sleep(1.2)
    compete(db, table)
    # Solo el registro privado de este ensayo. Adelantar el gasto sin ejecutar análisis.
    time.sleep(1.2)
    row = db.get_item(TableName=table, Key=quota.KEY, ConsistentRead=True)["Item"]
    record = json.loads(row["record"]["S"])
    require(len(record["times"]) == 8 and row["revision"] == {"N": "8"}, "Saldo previo")
    record["times"] = [record["times"][0] - i * 60000 for i in range(91, 0, -1)] + record["times"]
    db.update_item(
        TableName=table,
        Key=quota.KEY,
        UpdateExpression="SET #r=:record, #rev=:last",
        ConditionExpression="#rev=:prior AND #lease=:zero AND #on=:yes",
        ExpressionAttributeNames={"#r": "record", "#lease": "lease", "#on": "enabled", "#rev": "revision"},
        ExpressionAttributeValues={
            ":record": {"S": json.dumps(record, separators=(",", ":"))},
            ":last": {"N": "99"},
            ":prior": {"N": "8"},
            ":zero": {"N": "0"},
            ":yes": {"BOOL": True},
        },
    )
    send(b, 422)
    time.sleep(1.1)
    send(b, 429)
    row = db.get_item(TableName=table, Key=quota.KEY, ConsistentRead=True)["Item"]
    require(row["revision"] == {"N": "100"} and row["lease"] == {"N": "0"}, "Cupo de 24 horas")
    print("Turno 100 aceptado, intento 101 bloqueado. Se alcanzó el umbral privado.", flush=True)


def observe(s, ids, end):
    fn = s.client("lambda", config=Config(retries={"total_max_attempts": 1}))
    db = s.client("dynamodb")
    cw = s.client("cloudwatch")
    cut = closed = False
    while time.time() < end + 140:
        if (
            not cut
            and fn.get_function_concurrency(FunctionName=ids["Admission"]).get("ReservedConcurrentExecutions")
            == 0
        ):
            try:
                fn.invoke(FunctionName=ids["Admission"], Payload=b"{}")
            except fn.exceptions.TooManyRequestsException:
                cut = True
                print("Alarma · admisión detenida y throttling confirmado", flush=True)
            else:
                raise RuntimeError("Admisión aún activa")
        if not closed and time.time() >= end:
            row = db.get_item(TableName=ids["Daily"], Key=quota.KEY, ConsistentRead=True)["Item"]
            if "enabled" not in row:
                require(row["revision"] == {"N": "100"}, "Cierre alteró el contador")
                closed = True
                print(
                    "Scheduler · cierre sin reponer saldo, observado a +",
                    round(time.time() - end),
                    "s",
                    flush=True,
                )
        if closed and cut:
            return
        if closed:
            state = cw.describe_alarms(AlarmNames=[ids["Alarm"]])["MetricAlarms"][0]["StateValue"]
            print("Revisar circuito", state, flush=True)
            raise RuntimeError("Sin evidencia de corte por volumen")
        time.sleep(10)
    raise RuntimeError("Sin evidencia de cierre programado")


def verify_removal(s, ids, name):
    def missing(call, code, **args):
        try:
            call(**args)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == code:
                return
            raise
        raise RuntimeError("Recurso pendiente " + call.__name__)

    cdn = s.client("cloudfront")
    for stage in ("DEVELOPMENT", "LIVE"):
        missing(cdn.describe_function, "NoSuchFunctionExists", Name=name, Stage=stage)
    missing(cdn.get_origin_access_control, "NoSuchOriginAccessControl", Id=ids["Signing"])
    missing(cdn.get_origin_request_policy, "NoSuchOriginRequestPolicy", Id=ids["Forward"])
    missing(s.client("dynamodb").describe_table, "ResourceNotFoundException", TableName=ids["Daily"])
    missing(s.client("scheduler").get_schedule_group, "ResourceNotFoundException", Name=ids["Timers"])
    for key in ("Sink", "Admission", "Breaker"):
        missing(
            s.client("lambda").get_function_configuration, "ResourceNotFoundException", FunctionName=ids[key]
        )
    for key in ("SinkRole", "AdmissionRole", "BreakerRole", "StopRole"):
        missing(s.client("iam").get_role, "NoSuchEntity", RoleName=ids[key])
    require(not s.client("cloudwatch").describe_alarms(AlarmNames=[name])["MetricAlarms"], "Alarma pendiente")
    require(
        not s.client("logs").describe_log_groups(logGroupNamePrefix="/aws/lambda/" + name)["logGroups"],
        "Logs pendientes",
    )


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--deploy", required=True, action="store_true")
    parser.parse_args()
    budget = os.environ.get("PREFLIGHT_QA_BUDGET")
    require(budget, "Falta el presupuesto de ensayo")
    import validate_local as qa

    with tempfile.TemporaryDirectory(prefix="perimeter-qa-") as tmp:
        folder = Path(tmp)
        qa.check_evidence(json.loads((qa.security.OUTPUT / qa.REPORT).read_bytes()), folder)
        rehearse(folder / "current", budget)


def rehearse(root, budget):
    s = boto3.Session()
    require(s.region_name == "us-east-1", "Región no validada")
    verify_free_plan(s, budget)
    running = s.client("cloudformation").get_paginator("describe_stacks").paginate()
    require(
        not any(
            item["StackName"].startswith("preflight-iac-guest-")
            for page in running
            for item in page["Stacks"]
        ),
        "Comprobar ensayos anteriores antes de crear otro",
    )
    name = "preflight-iac-guest-" + secrets.token_hex(6)
    with ExitStack() as cleanup:
        ids, end, digest = create(s, cleanup, name, root)
        check_scope(s, name, ids, digest)
        fixtures = check_viewer(s.client("cloudfront"), name)
        probe(s, ids, fixtures)
        observe(s, ids, end)
    verify_removal(s, ids, name)
    print("PREFLIGHT_PERIMETER_AWS_OK")


if __name__ == "__main__":
    try:
        main()
    except ClientError as error:
        sys.exit(error.operation_name + " · " + error.response["Error"]["Code"])
    except RuntimeError as error:
        sys.exit(str(error))
    except Exception as error:
        sys.exit(type(error).__name__)
