"""Prueba firmada contra un stack efímero ya creado, sin imprimir código ni credenciales."""

import argparse
import json
import re
import time
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

import boto3
from botocore.auth import SigV4Auth
from botocore.awsrequest import AWSRequest
from botocore.exceptions import BotoCoreError
from botocore.httpsession import URLLib3Session

ROOT = Path(__file__).resolve().parents[1]
REGION = "us-east-1"


def download(data, bucket):
    url = data["report_download_url"]
    parsed = urlsplit(url)
    host = parsed.hostname
    if parsed.scheme != "https" or host not in {
        f"{bucket}.s3.amazonaws.com",
        f"{bucket}.s3.{REGION}.amazonaws.com",
    }:
        raise SystemExit("Destino de reporte inesperado.")
    params = parse_qs(parsed.query)
    if params.get("X-Amz-Expires") != ["3600"] or params.get("X-Amz-Algorithm") != ["AWS4-HMAC-SHA256"]:
        raise SystemExit("Firma o duración inesperada.")
    http = URLLib3Session(timeout=10)
    try:
        signed = http.send(AWSRequest(method="GET", url=url).prepare())
        denied = http.send(AWSRequest(method="GET", url=url.split("?")[0]).prepare())
    except BotoCoreError:
        raise SystemExit("Fallo de transporte en S3.") from None
    if signed.status_code != 200 or denied.status_code != 403:
        raise SystemExit(f"Acceso a S3 inesperado {signed.status_code}/{denied.status_code}")
    text = signed.content.decode("utf8")
    if (
        data["audit_id"] not in text
        or "EXAMPLE_ONLY_CHANGE_ME" in text
        or "attachment" not in signed.headers.get("Content-Disposition", "")
        or signed.headers.get("x-amz-server-side-encryption") != "AES256"
        or any(item["rule_id"] not in text for item in data["static_findings"])
    ):
        raise SystemExit("Reporte incompleto o inseguro.")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("stack")
    parser.add_argument("--with-bedrock", action="store_true", help="Permite hasta 3 inferencias en AWS.")
    args = parser.parse_args()
    session = boto3.Session(region_name=REGION)
    stack = session.client("cloudformation").describe_stacks(StackName=args.stack)["Stacks"][0]
    params = {p["ParameterKey"]: p["ParameterValue"] for p in stack["Parameters"]}
    if (params["EnableBedrock"] == "true") != args.with_bedrock:
        raise SystemExit("Comprueba EnableBedrock y --with-bedrock antes de probar.")
    url = next(o["OutputValue"] for o in stack["Outputs"] if o["OutputKey"] == "ApiEndpoint")
    if not re.fullmatch(r"https://[a-z0-9]+\.execute-api\.us-east-1\.amazonaws\.com/prod", url):
        raise SystemExit("Endpoint inesperado.")

    def call(route, payload=None, *, signed=True, expected=200):
        request = AWSRequest(
            method="GET" if payload is None else "POST",
            url=url + route,
            data=None if payload is None else json.dumps(payload).encode(),
            headers={"Content-Type": "application/json"},
        )
        if signed:
            SigV4Auth(session.get_credentials().get_frozen_credentials(), "execute-api", REGION).add_auth(
                request
            )
        response = URLLib3Session(timeout=32).send(request.prepare())
        if response.status_code != expected:
            raise SystemExit(f"{route} HTTP {response.status_code}, esperado {expected}")
        return json.loads(response.content)

    bucket = next(o["OutputValue"] for o in stack["Outputs"] if o["OutputKey"] == "ReportsBucketName")
    call("/health", signed=False, expected=403)
    call("/audits", signed=False, expected=403)
    call("/audit", {}, signed=False, expected=403)
    call("/health")
    call("/audit", {"code": 123}, expected=400)
    call("/audit", {"code": "invalid"}, expected=422)
    call("/audits")
    ids = []
    for file, kind, expected in (
        ("samples/01-vulnerable-vpc.tf", "terraform", 9),
        ("samples/02-expensive-sam.yaml", "sam", 4),
        ("template.yaml", "sam", 0),
    ):
        path = ROOT / file
        start = time.monotonic()
        data = call(
            "/audit", {"iac_type": kind, "filename": path.name, "code": path.read_text(encoding="utf8")}
        )
        if "code" in data or "EXAMPLE_ONLY_CHANGE_ME" in json.dumps(data):
            raise SystemExit("La respuesta incluye datos que deben excluirse.")
        count = len(data["static_findings"])
        ai = not data["ai_summary"].startswith("Solo análisis estático")
        duration = round(time.monotonic() - start, 2)
        download(data, bucket)
        ids.insert(0, data["audit_id"])
        print(
            file,
            count,
            data["risk_level"],
            "IA" if ai else "estático",
            duration,
            "s",
            "S3 OK",
            "diagrama",
            bool(data["mermaid_diagram"]),
            "propuesta",
            bool(data["remediated_code"]),
            flush=True,
        )
        if count != expected or ai != args.with_bedrock:
            raise SystemExit("Resultado inesperado.")
    history = call("/audits")
    items = history["audits"]
    if history["count"] != len(items) or len(items) > 15 or [x["audit_id"] for x in items[:3]] != ids:
        raise SystemExit("Historial desordenado o incompleto.")
    private = {"code", "owner", "ttl", "created", "report_download_url", "report_key", "remediated_code"}
    if any(private.intersection(item) for item in items):
        raise SystemExit("El historial contiene campos internos.")
    print("GET /audits OK", len(items), flush=True)


if __name__ == "__main__":
    main()
