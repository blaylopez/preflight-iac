"""Puente de desarrollo por stdin. Nunca imprimir credenciales ni eventos a logs."""

import json
import re
import sys
from pathlib import Path

import boto3
from botocore.auth import SigV4Auth
from botocore.awsrequest import AWSRequest
from botocore.config import Config
from botocore.exceptions import BotoCoreError, ClientError
from botocore.httpsession import URLLib3Session


def local(payload):
    root = Path(__file__).resolve().parents[2]
    sys.path[:0] = [str(root / "backend"), str(root / "guest_aws/worker")]
    from engine import local as evaluate

    return evaluate(payload)


def signed(payload, stack):
    if not re.fullmatch(r"preflight-iac-[a-z0-9-]{1,90}", stack):
        raise ValueError
    session = boto3.Session()
    region = session.region_name
    if not region:
        raise ValueError
    cf = session.client(
        "cloudformation", config=Config(connect_timeout=2, read_timeout=3, retries={"total_max_attempts": 1})
    )
    info = cf.describe_stacks(StackName=stack)["Stacks"][0]
    endpoint = next(o["OutputValue"] for o in info["Outputs"] if o["OutputKey"] == "ApiEndpoint")
    if not re.fullmatch(
        rf"https://[a-z0-9]+\.execute-api\.{re.escape(region)}\.amazonaws\.com/prod", endpoint
    ):
        raise ValueError
    history = payload is None
    req = AWSRequest(
        method="GET" if history else "POST",
        url=endpoint + ("/audits" if history else "/audit"),
        data=None if history else json.dumps(payload).encode(),
        headers={"Content-Type": "application/json"},
    )
    SigV4Auth(session.get_credentials().get_frozen_credentials(), "execute-api", region).add_auth(req)
    response = URLLib3Session(timeout=30).send(req.prepare())
    if response.status_code != 200:
        return response.status_code, {
            "error": "Revisa la plantilla."
            if response.status_code == 422
            else "AWS no pudo completar la auditoría."
        }
    return 200, json.loads(response.content)


def main():
    if sys.argv[2:] == ["history"] and sys.argv[1]:
        return signed(None, sys.argv[1])
    payload = json.load(sys.stdin)
    if (
        not isinstance(payload, dict)
        or set(payload) != {"code", "iac_type", "filename"}
        or payload["iac_type"] not in ("terraform", "sam", "cloudformation")
        or not isinstance(payload["code"], str)
        or not 0 < len(payload["code"]) <= 25000
        or not payload["code"].strip()
        or "\x00" in payload["code"]
        or not isinstance(payload["filename"], str)
        or not re.fullmatch(r"[\w-][\w. -]{0,119}", payload["filename"])
    ):
        return 400, {"error": "Revisa los campos de la plantilla."}
    if not sys.argv[1]:
        return local(payload)
    sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "backend"))
    from privacy import redact, reject_credentials

    try:
        reject_credentials(payload["filename"])
        payload["code"] = redact(payload["code"])
    except ValueError:
        return 400, {"error": "Omite credenciales en la plantilla y su nombre."}
    return signed(payload, sys.argv[1])


if __name__ == "__main__":
    try:
        status, body = main()
    except (ValueError, TypeError, KeyError, StopIteration, BotoCoreError, ClientError):
        status, body = (
            502,
            {"error": "Verifica la configuración de Python, las credenciales y el stack activo."},
        )
    print(json.dumps({"status": status, "body": body}, ensure_ascii=False, allow_nan=False))
