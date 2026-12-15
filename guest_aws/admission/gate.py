"""Admisión para el ensayo firmado. Nunca interpretar IaC ni registrar contenido aquí."""

import hashlib
import ipaddress
import json
import os
import secrets
import time
from datetime import datetime, timezone
from functools import lru_cache

import boto3
from botocore.config import Config
from botocore.exceptions import ClientError

LIMIT = 100
MAX_BYTES = 128 * 1024
KEY = {"id": {"S": "window"}}
ROUTE = "POST /guest/audit"


@lru_cache
def client(service):
    return boto3.client(
        service,
        config=Config(
            connect_timeout=1,
            read_timeout=12 if service == "lambda" else 1,
            retries={"total_max_attempts": 1},
        ),
    )


def deadline():
    return int(
        datetime.strptime(os.environ["END_UTC"], "%Y-%m-%dT%H:%M:%S").replace(tzinfo=timezone.utc).timestamp()
    )


def source(event):
    context = event["requestContext"]
    if (
        event.get("version") != "2.0"
        or context.get("apiId") != os.environ["API_ID"]
        or context.get("stage") != "demo"
        or context.get("routeKey") != ROUTE
        or context["http"].get("method") != "POST"
        or not context.get("authorizer", {}).get("iam", {}).get("userArn")
        or event.get("rawQueryString")
        or event.get("cookies")
        or event.get("isBase64Encoded") is not False
        or event["headers"].get("content-type") != "application/json"
        or "content-encoding" in event["headers"]
    ):
        raise ValueError
    ip = ipaddress.ip_address(context["http"]["sourceIp"])
    if ip.version == 6:
        ip = ip.ipv4_mapped or ipaddress.ip_network((ip, 64), strict=False).network_address
    return ip.packed


def reserve(db, table, ip, end):
    # Una escritura condicional reserva simultáneamente total, ventana por origen y turno.
    previous = db.get_item(TableName=table, Key=KEY, ConsistentRead=True).get("Item")
    now = time.time()
    if not end - 1800 <= now < end - 20:
        return None
    if previous is None:
        count, recent, salt = 0, [], secrets.token_hex(16)
        condition = {
            "ConditionExpression": "attribute_not_exists(#id)",
            "ExpressionAttributeNames": {"#id": "id"},
        }
    else:
        count = int(previous["used"]["N"])
        if (
            not 1 <= count < LIMIT
            or int(previous["expires"]["N"]) != end
            or float(previous["lease"]["N"]) > now
        ):
            return None
        salt = previous["salt"]["S"]
        recent = [(t, key) for t, key in json.loads(previous["recent"]["S"]) if t > now - 60]
        condition = {
            "ConditionExpression": "#used = :prior AND #lease <= :now AND #end = :end",
            "ExpressionAttributeNames": {"#used": "used", "#lease": "lease", "#end": "expires"},
            "ExpressionAttributeValues": {
                ":prior": {"N": str(count)},
                ":now": {"N": str(now)},
                ":end": {"N": str(end)},
            },
        }
    origin = hashlib.blake2b(ip, key=bytes.fromhex(salt), digest_size=16).hexdigest()
    if sum(key == origin for _, key in recent) >= 6:
        return None
    recent.append((now, origin))
    item = {
        **KEY,
        "used": {"N": str(count + 1)},
        "expires": {"N": str(end)},
        "lease": {"N": str(now + 35)},
        "salt": {"S": salt},
        "recent": {"S": json.dumps(recent, separators=(",", ":"))},
    }
    try:
        db.put_item(TableName=table, Item=item, **condition)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ConditionalCheckFailedException":
            return None
        raise
    return item["used"]


def reply(status, data=None):
    return {
        "statusCode": status,
        "headers": {
            "content-type": "application/json",
            "cache-control": "no-store",
            "x-content-type-options": "nosniff",
        },
        "body": json.dumps(data if status == 200 else {}, ensure_ascii=False, allow_nan=False),
    }


def invoke(body):
    result = client("lambda").invoke(
        FunctionName=os.environ["WORKER"],
        InvocationType="RequestResponse",
        Payload=json.dumps(body, ensure_ascii=False).encode(),
    )
    if result.get("FunctionError") or result["StatusCode"] != 200:
        raise ValueError
    raw = result["Payload"].read(524289)
    if len(raw) > 524288:
        raise ValueError
    status, report = json.loads(raw)
    if status in (400, 403, 413, 422, 503):
        return reply(status)
    if (
        status != 200
        or report["report_download_url"] != ""
        or not report["local_report"]
        or report["audit_details"]["analysis"] != "static"
    ):
        raise ValueError
    return reply(200, report)


def handler(event, context):
    try:
        if os.environ.get("ARMED") != "true":
            return reply(403)
        end = deadline()
        if not end - 1800 <= time.time() < end - 20:
            return reply(403)
        try:
            ip = source(event)
        except (KeyError, TypeError, AttributeError, ValueError):
            return reply(403)
        db, table = client("dynamodb"), os.environ["TABLE"]
        ticket = reserve(db, table, ip, end)
        if not ticket:
            return reply(429)
        body = event.get("body")
        if not isinstance(body, str) or not body:
            response = reply(400)
        elif len(body.encode()) > MAX_BYTES:
            response = reply(413)
        elif time.time() >= end - 15:
            response = reply(403)
        else:
            response = invoke(body)
        # No liberar ante un timeout ambiguo. El turno expira después del máximo de ambas funciones.
        db.update_item(
            TableName=table,
            Key=KEY,
            UpdateExpression="SET #lease = :zero",
            ExpressionAttributeNames={"#lease": "lease", "#used": "used"},
            ConditionExpression="#used = :ticket",
            ExpressionAttributeValues={":ticket": ticket, ":zero": {"N": "0"}},
        )
        return response
    except Exception:
        return reply(503)
