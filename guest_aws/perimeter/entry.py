"""Adaptador candidato para una URL de Lambda con AWS_IAM y OAC. Sin ruta desplegada."""

import hashlib
import ipaddress
import os
import re
import time

from ..admission import gate
from . import quota


def visitor(event):
    # La política de recurso debe exigir la distribución concreta. Un encabezado no autentica al origen.
    ctx = event["requestContext"]
    headers = event["headers"]
    pinned = os.environ.get("OAC_IDENTITY_SHA256")
    if pinned is not None:
        from .witness import principal

        if not re.fullmatch("[a-f0-9]{64}", pinned) or "OAC_PRINCIPAL_ARN" in os.environ:
            raise ValueError
        authenticated = hashlib.sha256(principal(event).encode()).hexdigest() == pinned
    else:
        name = os.environ["OAC_PRINCIPAL_ARN"]
        authenticated = name.startswith("arn:aws:") and ctx["authorizer"]["iam"]["userArn"] == name
    distribution = os.environ["DISTRIBUTION_ID"]
    if (
        not authenticated
        or not re.fullmatch("[A-Z0-9]+", distribution)
        or headers["x-preflight-distribution"] != distribution
        or event["version"] != "2.0"
        or ctx["http"]["method"] != "POST"
        or event["rawPath"] != "/guest/audit"
        or event["rawQueryString"] != ""
        or event.get("cookies")
        or "cookie" in headers
        or "content-encoding" in headers
        or event["isBase64Encoded"] is not False
        or headers["content-type"] != "application/json"
        or headers["x-preflight"] != "audit"
    ):
        raise ValueError
    ip = ipaddress.ip_address(headers["x-preflight-viewer"])
    if ip.version == 6:
        if ip.scope_id is not None:
            raise ValueError
        ip = ip.ipv4_mapped or ipaddress.ip_network((ip, 64), strict=False).network_address
    return ip.packed


def handler(event, context):
    try:
        if os.environ.get("ARMED") != "true" or os.environ.get("ENABLE_BEDROCK") != "false":
            return gate.reply(403)
        end = gate.deadline()
        start = int(os.environ.get("OPEN_EPOCH", end - 1800))
        if not end - 8 * 86400 <= start <= time.time() < end - 20:
            return gate.reply(403)
        try:
            ip = visitor(event)
        except (ValueError, TypeError, KeyError, AttributeError):
            return gate.reply(403)
        body = event.get("body")
        if not isinstance(body, str) or not body:
            return gate.reply(400)
        raw = body.encode()
        if len(raw) > gate.MAX_BYTES:
            return gate.reply(413)
        digest = hashlib.sha256(raw).hexdigest()
        headers = event["headers"]
        if (
            headers.get("x-preflight-digest") != digest
            or headers.get("x-amz-content-sha256", digest) != digest
        ):
            return gate.reply(403)
        db, table = gate.client("dynamodb"), os.environ["DAILY_TABLE"]
        ticket = quota.reserve(db, table, ip, int(time.time() * 1000), keep_until=end)
        if not ticket:
            return gate.reply(429)
        # Conservar el turno en caso de resultado ambiguo. Ningún reintento de análisis.
        result = gate.invoke(body) if time.time() < end - 20 else gate.reply(403)
        quota.release(db, table, ticket)
        return result
    except PermissionError:
        return gate.reply(403)
    except Exception:
        return gate.reply(503)
