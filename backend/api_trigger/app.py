import hashlib
import json
import os
import re
from decimal import Decimal
from functools import lru_cache

import boto3
import history
import timing
from audit_contract import RESPONSE_FIELDS, check_details
from botocore.config import Config
from botocore.exceptions import BotoCoreError, ClientError, ReadTimeoutError
from privacy import redact, reject_credentials

MAX_CODE_CHARS = 25000
DEFAULT_NAMES = {"terraform": "main.tf", "sam": "template.yaml", "cloudformation": "stack.yaml"}


@lru_cache
def client():
    return boto3.client(
        "stepfunctions",
        config=Config(
            connect_timeout=1, read_timeout=timing.CLIENT_READ_SECONDS, retries={"total_max_attempts": 1}
        ),
    )


def _number(value):
    if isinstance(value, Decimal):
        return int(value) if value == value.to_integral_value() else float(value)
    raise TypeError("Tipo de dato no serializable")


def _unique_fields(pairs):
    obj = dict(pairs)
    if len(obj) != len(pairs):
        raise ValueError("duplicate field")
    return obj


def _mapping(value):
    return value if isinstance(value, dict) else {}


def _owner(event):
    # Contexto firmado de HTTP API v2. Nunca confiar en cabeceras, body o query string.
    auth = _mapping(_mapping(event.get("requestContext")).get("authorizer"))
    if event.get("routeKey") in ("POST /web/audit", "GET /web/audits"):
        # API Gateway verifica firma, emisor, cliente, vigencia y alcance.
        claims = _mapping(_mapping(auth.get("jwt")).get("claims"))
        if claims.get("token_use") != "access" or auth.get("iam") is not None:
            return None
        parts = ("cognito", claims.get("iss"), claims.get("sub"))
    else:
        if auth.get("jwt") is not None:
            return None
        iam = _mapping(auth.get("iam"))
        parts = (iam.get("userArn"), iam.get("userId"))
    # Conservar las particiones existentes y evitar separadores ambiguos.
    if not all(
        isinstance(part, str) and part and part.isprintable() and part == part.strip() for part in parts
    ):
        return None
    return hashlib.sha256("\n".join(parts).encode()).hexdigest()


def _response(status, body):
    return {
        "statusCode": status,
        "headers": {"Content-Type": "application/json", "Cache-Control": "no-store"},
        "body": json.dumps(body, ensure_ascii=False, default=_number),
    }


def lambda_handler(event, context):
    route = event.get("routeKey")
    if route not in ("GET /health", "POST /audit", "POST /web/audit", "GET /audits", "GET /web/audits"):
        return _response(404, {"error": "Ruta desconocida."})
    owner = _owner(event)
    if not owner:
        return _response(403, {"error": "Identidad válida requerida."})
    if route == "GET /health":
        return _response(200, {"status": "ok", "service": "preflight-iac"})
    if route in ("GET /audits", "GET /web/audits"):
        try:
            return _response(200, history.recent(owner))
        except (BotoCoreError, ClientError, KeyError, ValueError, TypeError):
            return _response(502, {"error": "No se pudo consultar el historial."})
    try:
        body = json.loads(event.get("body") or "{}", object_pairs_hook=_unique_fields)
        if not isinstance(body, dict) or body.keys() - {"code", "iac_type", "filename"}:
            raise ValueError
        code = body.get("code")
        kind = body.get("iac_type", "terraform")
        if not isinstance(kind, str) or kind.lower() not in DEFAULT_NAMES:
            raise ValueError
        kind = kind.lower()
        name = body.get("filename", DEFAULT_NAMES[kind])
        if not isinstance(name, str) or not re.fullmatch(r"[\w-][\w. -]{0,119}", name):
            raise ValueError
        reject_credentials(name)
        if not isinstance(code, str) or not code.strip() or "\x00" in code:
            raise ValueError
        if len(code) > MAX_CODE_CHARS:
            return _response(413, {"error": "Máximo de 25.000 caracteres por plantilla."})
        payload = {"owner": owner, "iac_type": kind, "filename": name, "code": redact(code)}
        payload["_deadline_ms"] = timing.now_ms() + timing.WINDOW_MS
        encoded = json.dumps(payload, ensure_ascii=False)
        if len(encoded.encode()) > 110000:
            return _response(413, {"error": "Plantilla demasiado grande."})
    except (TypeError, ValueError, RecursionError):
        return _response(400, {"error": "Revisa el JSON, el tipo de IaC y los campos. Omite secretos."})

    try:
        workflow = client()
        if (
            context is not None
            and context.get_remaining_time_in_millis() < (timing.CLIENT_READ_SECONDS + 2) * 1000
        ):
            return _response(503, {"error": "No se inició la auditoría por falta de tiempo."})
        execution = workflow.start_sync_execution(
            stateMachineArn=os.environ["STATE_MACHINE_ARN"], input=encoded
        )
        if execution.get("status") == "TIMED_OUT":
            raise timing.OutOfTime
        if execution.get("status") == "SUCCEEDED":
            result = json.loads(execution["output"], object_pairs_hook=_unique_fields)
            if not isinstance(result, dict):
                raise ValueError("workflow output")
            if result.get("invalid_template") is True:
                return _response(
                    422, {"error": "Plantilla no admitida. Comprueba sintaxis, recursos y secretos."}
                )
            if result.keys() == RESPONSE_FIELDS:
                check_details(result["audit_details"])
                return _response(200, result)
    except (ReadTimeoutError, timing.OutOfTime):
        return _response(504, {"error": "Resultado sin confirmar. Revisa el historial antes de repetir."})
    except (BotoCoreError, ClientError, KeyError, ValueError, TypeError, RecursionError):
        pass
    return _response(502, {"error": "No se pudo completar la auditoría."})
