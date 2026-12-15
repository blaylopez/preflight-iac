"""Evidencias del ensayo 3-A, sin volcar eventos, enlaces o identificadores privados."""

import json
import re
import sys
import time
from datetime import datetime
from decimal import Decimal
from pathlib import Path

from botocore.auth import SigV4Auth
from botocore.awsrequest import AWSRequest
from botocore.httpsession import URLLib3Session


def check(condition, description):
    if not condition:
        raise RuntimeError(description)


def verify_free_plan(session, budget_name):
    plan = session.client("freetier").get_account_plan_state()
    check(
        plan.get("accountPlanType") == "FREE" and plan.get("accountPlanStatus") == "ACTIVE",
        "Plan gratuito inactivo",
    )
    check(Decimal(str(plan["accountPlanRemainingCredits"]["amount"])) > 0, "Sin créditos disponibles")
    if budget_name:
        client = session.client("budgets")
        params = {
            "AccountId": session.client("sts").get_caller_identity()["Account"],
            "BudgetName": budget_name,
        }
        budget = client.describe_budget(**params)["Budget"]
        limit = budget["BudgetLimit"]
        spend = budget["CalculatedSpend"]["ActualSpend"]
        check(
            limit["Unit"] == spend["Unit"] == "USD"
            and budget["TimeUnit"] == "MONTHLY"
            and not budget["CostTypes"]["IncludeCredit"]
            and Decimal(spend["Amount"]) < Decimal(limit["Amount"]) <= 1,
            "Presupuesto de QA fuera de límites",
        )
        alerts = client.describe_notifications_for_budget(**params)["Notifications"]
        check(
            any(
                n["NotificationType"] == "ACTUAL"
                and n["NotificationState"] == "OK"
                and n.get("ThresholdType") == "ABSOLUTE_VALUE"
                and n["ComparisonOperator"] == "GREATER_THAN"
                and 0 < Decimal(str(n["Threshold"])) <= Decimal(limit["Amount"])
                for n in alerts
            ),
            "Alerta de gasto ausente o activa",
        )
        print("Plan gratuito activo, presupuesto y alerta verificados")


def verify_api(session, url):
    region = session.region_name
    check(
        re.fullmatch(rf"https://[a-z0-9]+\.execute-api\.{re.escape(region)}\.amazonaws\.com/prod", url),
        "Endpoint ajeno",
    )
    for code, expected in [(None, 200), ("", 400), ("a" * 26000, 413), ("invalid", 422)]:
        req = AWSRequest(
            method="GET" if code is None else "POST",
            url=url + ("/health" if code is None else "/audit"),
            data=None if code is None else json.dumps({"code": code, "iac_type": "terraform"}).encode(),
            headers={"Content-Type": "application/json"},
        )
        SigV4Auth(session.get_credentials().get_frozen_credentials(), "execute-api", region).add_auth(req)
        response = URLLib3Session(timeout=32).send(req.prepare())
        check(response.status_code == expected, f"Esperado {expected}, recibido {response.status_code}")
        if code is None:
            check(json.loads(response.content).get("status") == "ok", "Salud")
        print("SigV4 OK", expected)


def verify_workflow_role(session, name):
    # Verificar la política tras la transformación, sin imprimir identificadores de la cuenta.
    template = session.client("cloudformation").get_template(StackName=name, TemplateStage="Processed")[
        "TemplateBody"
    ]
    if isinstance(template, str):
        template = json.loads(template)
    role = template["Resources"]["AuditStateMachineRole"]["Properties"]
    statements = [s for p in role["Policies"] for s in p["PolicyDocument"]["Statement"]]
    check(not role.get("ManagedPolicyArns") and len(statements) == 2, "Políticas del flujo")
    invoke = next((s for s in statements if s.get("Sid") == "InvokeAuditFunctions"), {})
    check(
        invoke.get("Effect") == "Allow"
        and invoke.get("Action") == "lambda:InvokeFunction"
        and invoke.get("Resource")
        == [{"Fn::GetAtt": [fn, "Arn"]} for fn in ("ScannerFunction", "AdvisorFunction", "ReporterFunction")],
        "Solo se permiten los tres ARN de Lambda sin comodines",
    )
    delivery = next((s for s in statements if s.get("Sid") == "CloudWatchLogsDelivery"), {})
    check(
        delivery.get("Effect") == "Allow"
        and delivery.get("Resource") == "*"
        and set(delivery.get("Action", []))
        == {
            "logs:CreateLogDelivery",
            "logs:GetLogDelivery",
            "logs:UpdateLogDelivery",
            "logs:DeleteLogDelivery",
            "logs:ListLogDeliveries",
            "logs:PutResourcePolicy",
            "logs:DescribeResourcePolicies",
            "logs:DescribeLogGroups",
        }
        and delivery.get("Condition") == {"StringEquals": {"aws:RequestedRegion": {"Ref": "AWS::Region"}}},
        "Región de entrega de logs",
    )
    print("Rol transformado del flujo limitado a tres ARN exactos y entrega regional de logs")


def verify_storage(session, out):
    s3 = session.client("s3")
    bucket = out["ReportsBucketName"]
    lifecycle = s3.get_bucket_lifecycle_configuration(Bucket=bucket)
    check(
        any(
            r["Status"] == "Enabled" and r.get("Expiration", {}).get("Days") == 7 for r in lifecycle["Rules"]
        ),
        "Expiración S3",
    )
    check(
        all(s3.get_public_access_block(Bucket=bucket)["PublicAccessBlockConfiguration"].values()),
        "Acceso público",
    )
    keys = [o["Key"] for o in s3.list_objects_v2(Bucket=bucket)["Contents"]]
    check(
        len(keys) == 3 and all(re.fullmatch(r"reports/[0-9a-f]{64}/aud_[0-9a-f]{32}\.md", k) for k in keys),
        "Informes S3",
    )
    owners = {k.split("/")[1] for k in keys}
    check(len(owners) == 1, "Propietario de informes")
    for key in keys:
        meta = s3.head_object(Bucket=bucket, Key=key)
        check(
            meta["ServerSideEncryption"] == "AES256" and meta["CacheControl"] == "private, no-store",
            "Metadatos S3",
        )
    db = session.client("dynamodb")
    table = out["HistoryTableName"]
    ttl = db.describe_time_to_live(TableName=table)["TimeToLiveDescription"]
    check(
        ttl.get("AttributeName") == "ttl" and ttl["TimeToLiveStatus"] in ("ENABLING", "ENABLED"),
        "TTL desactivado",
    )
    rows = db.query(
        TableName=table,
        KeyConditionExpression="#o = :owner",
        ExpressionAttributeNames={"#o": "owner", "#ts": "timestamp", "#expiry": "ttl"},
        ExpressionAttributeValues={":owner": {"S": owners.pop()}},
        ProjectionExpression="audit_id, #ts, #expiry",
        ConsistentRead=True,
        Limit=4,
    )["Items"]
    check(
        {r["audit_id"]["S"] for r in rows} == {k.split("/")[-1][:-3] for k in keys},
        "Correspondencia de informes",
    )
    for row in rows:
        start = int(datetime.fromisoformat(row["timestamp"]["S"]).timestamp())
        check(int(row["ttl"]["N"]) - start == 7 * 86400, "Duración del TTL")
    print("S3 privado, AES256 y ciclo de vida de 7 días. Tres TTL numéricos de 7 días en DynamoDB")


def events(logs, group):
    for page in logs.get_paginator("filter_log_events").paginate(logGroupName=group):
        for event in page["events"]:
            raw = event["message"]
            check(
                not re.search(
                    r"EXAMPLE_ONLY_CHANGE_ME|X-Amz-Signature=|customer_exports|Bearer eyJ|AWS4-HMAC-SHA256 Credential",
                    raw,
                ),
                "Dato sensible en logs",
            )
            yield json.loads(raw)


def confirmed_inferences(records):
    """Relacionar consumo y validación en la misma invocación sin imprimir identificadores."""
    usage = [r for r in records if "input_tokens" in r or "output_tokens" in r]
    accepted = [r for r in records if r.get("message") == "Análisis IA completado"]
    ids = {r.get("requestId") for r in usage}
    return (
        len(usage) == len(accepted) == len(ids) == 3
        and all(isinstance(value, str) and value for value in ids)
        and ids == {r.get("requestId") for r in accepted}
        and all(type(r.get(k)) is int and r[k] > 0 for r in usage for k in ("input_tokens", "output_tokens"))
    )


def verify_logs(session, name):
    logs = session.client("logs")
    functions = logs.describe_log_groups(logGroupNamePrefix="/aws/lambda/" + name + "-")["logGroups"]
    workflow = logs.describe_log_groups(logGroupNamePrefix="/aws/vendedlogs/states/" + name + "-")[
        "logGroups"
    ]
    check(len(functions) == 4 and len(workflow) == 1, "Grupos de logs")
    check(all(g.get("retentionInDays") == 7 for g in functions + workflow), "Retención de logs")
    advisor = next(g["logGroupName"] for g in functions if "-AdvisorFunction-" in g["logGroupName"])
    steps = {"StaticSecurityAndFinOpsScan", "BedrockWellArchitectedReview", "PersistAndGenerateReport"}
    for _ in range(18):
        complete = set()
        entered = {}
        for event in events(logs, workflow[0]["logGroupName"]):
            execution = event.get("execution_arn")
            if event.get("type") == "ExecutionSucceeded":
                complete.add(execution)
            if event.get("type") == "TaskStateEntered":
                entered.setdefault(execution, set()).add(event["details"]["name"])
        success = sum(steps <= entered.get(k, set()) for k in complete)
        records = list(events(logs, advisor))
        usage = [
            (e["input_tokens"], e["output_tokens"])
            for e in records
            if all(type(e.get(f)) is int for f in ("input_tokens", "output_tokens"))
        ]
        if success >= 3 and confirmed_inferences(records):
            break
        time.sleep(4)
    for group in functions:
        if group["logGroupName"] != advisor:
            list(events(logs, group["logGroupName"]))
    print(
        "Flujos completos",
        success,
        "Ejecuciones exitosas",
        len(complete),
        "Tokens de entrada y salida",
        usage,
    )
    check(
        success == 3 and confirmed_inferences(records),
        "Evidencias incompletas de ejecución, consumo o validación",
    )
    sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "backend"))
    try:
        from pricing import REGION, inference_cost
    finally:
        sys.path.pop(0)
    if session.region_name == REGION:
        print("Solo tokens Nova Lite · USD de lista", sum(inference_cost(i, o) for i, o in usage))
    check(all(i > 0 and o > 0 for i, o in usage), "Inferencia sin tokens de entrada o salida")


def verify_evidence(session, name, out):
    try:
        verify_storage(session, out)
    finally:
        verify_logs(session, name)
