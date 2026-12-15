"""Segundo cliente de prueba. Sin permisos AWS, redirecciones, datos reales ni reintentos."""

import hashlib
import http.client
import json
import os
import re


def handler(event, context):
    host = os.environ["TARGET"]
    if not re.fullmatch(r"[a-z0-9]+\.cloudfront\.net", host) or not re.fullmatch(
        "[a-f0-9]{64}", event["proof"]
    ):
        return 403
    body = (
        b"{}"
        if event["probe"]
        else json.dumps({"iac_type": "terraform", "code": 'resource "aws_s3_bucket" "fixture" {}'}).encode()
    )
    conn = http.client.HTTPSConnection(host, timeout=24)
    try:
        conn.request(
            "POST",
            "/guest/audit",
            body,
            {
                "Origin": "https://" + host,
                "Content-Type": "application/json",
                "Sec-Fetch-Site": "same-origin",
                "X-Preflight": "audit",
                "X-Amz-Content-Sha256": hashlib.sha256(body).hexdigest(),
                "X-Preflight-Trial": event["proof"],
            },
        )
        response = conn.getresponse()
        if response.status != 200:
            return response.status
        data = json.loads(response.read(524289))
        if event["probe"]:
            return {k: data[k] for k in ("kind", "identity", "distribution", "digest", "session", "iam")}
        return (
            200
            if data["audit_details"]["analysis"] == "static"
            and data["local_report"]
            and not data["report_download_url"]
            else 502
        )
    finally:
        conn.close()
