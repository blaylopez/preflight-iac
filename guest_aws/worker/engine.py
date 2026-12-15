"""Motor sin persistencia. Solo recibe el JSON de una auditoría y devuelve un informe en memoria."""

import json
import os
import re
import subprocess
import sys
import time
from pathlib import Path
import uuid
from datetime import datetime, timezone

MAX_BYTES = 128 * 1024


def local(payload):
    os.environ["ENABLE_BEDROCK"] = "false"
    from advisor import app as advisor
    from reporter import app as reporter
    from scanner import app as scanner

    event = scanner.lambda_handler(payload, None)
    if event.get("invalid_template"):
        return 422, {"error": "Revisa el formato y la sintaxis de tu plantilla. Debe incluir recursos."}
    review = advisor.lambda_handler(event, None)
    result = {k: review[k] for k in reporter.REPORT_FIELDS}
    result.update(
        audit_id="aud_" + uuid.uuid4().hex,
        timestamp=datetime.now(timezone.utc).isoformat(),
        report_download_url="",
    )
    details = reporter.audit_details(review)
    report = reporter.markdown(result, details)
    return 200, {**result, "local_report": report, "audit_details": details}


def unique(pairs):
    if len(pairs) != len(dict(pairs)):
        raise ValueError
    return dict(pairs)


def analyze(body):
    if len(body) > MAX_BYTES:
        return 413, {}
    from privacy import redact, reject_credentials

    try:
        data = json.loads(body.decode(), object_pairs_hook=unique)
        if not isinstance(data, dict) or set(data) != {"iac_type", "code"}:
            raise ValueError
        code, kind = data["code"], data["iac_type"]
        if kind not in ("terraform", "sam", "cloudformation") or not isinstance(code, str):
            raise ValueError
        if (
            not 0 < len(code) <= 25000
            or not code.strip()
            or re.search(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]", code)
        ):
            raise ValueError
        code.encode()
        reject_credentials(code)
        data["code"] = redact(code)
        data["filename"] = "plantilla.tf" if kind == "terraform" else "plantilla"
    except (ValueError, RecursionError):
        return 400, {}
    return local(data)


def offline(event, args):
    if event.startswith(("socket.", "subprocess.", "os.exec", "os.spawn", "os.system")):
        raise PermissionError


def isolated(body, packages, timeout):
    if len(body) > MAX_BYTES:
        return 413, {}
    env = {k: os.environ[k] for k in ("SystemRoot", "WINDIR", "TEMP", "TMP") if k in os.environ}
    env.update(
        ENABLE_BEDROCK="false",
        AWS_EC2_METADATA_DISABLED="true",
        AWS_CONFIG_FILE=os.devnull,
        AWS_SHARED_CREDENTIALS_FILE=os.devnull,
    )
    result = subprocess.run(  # noqa: S603 — intérprete y módulo locales fijos, datos solo por stdin.
        [sys.executable, "-I", "-B", "-X", "utf8", __file__, str(packages)],
        env=env,
        input=body,
        capture_output=True,
        check=True,
        timeout=timeout,
    )
    if len(result.stdout) > 524288:
        raise ValueError
    return json.loads(result.stdout)


def handler(event, context):
    try:
        # Segunda comprobación independiente. Sin registros de entradas ni excepciones de parsers.
        end = (
            datetime.strptime(os.environ["END_UTC"], "%Y-%m-%dT%H:%M:%S")
            .replace(tzinfo=timezone.utc)
            .timestamp()
        )
        start = int(os.environ.get("OPEN_EPOCH", end - 1800))
        if (
            os.environ.get("ARMED") != "true"
            or os.environ.get("ENABLE_BEDROCK") != "false"
            or not end - 8 * 86400 <= start <= time.time() < end - 8
        ):
            return 403, {}
        if not isinstance(event, str):
            return 400, {}
        return isolated(event.encode(), Path("/opt/python"), 6)
    except Exception:
        return 503, {}


if __name__ == "__main__":
    sys.addaudithook(offline)
    sys.path.insert(0, sys.argv[1])
    print(json.dumps(analyze(sys.stdin.buffer.read(MAX_BYTES + 1)), ensure_ascii=False, allow_nan=False))
