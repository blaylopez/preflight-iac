"""Compilar en un temporal y comprobar las cabeceras en Chrome sin publicar ni abrir conexiones externas."""

import json
import tempfile
from pathlib import Path

from local_tools import ROOT, local_environment, run_tool
from preview_aws import frontend
from security_policy import StrictLoader, verify_headers


def main():
    config = {
        "ApiEndpoint": "https://fixture.execute-api.us-east-1.amazonaws.com/prod",
        "WebClientId": "fixture",
        "ReportsBucketName": "preflight-iac-local-reportsbucket-sample",
    }
    headers = verify_headers(StrictLoader.read((ROOT / "customHttp.yml").read_bytes()))
    with tempfile.TemporaryDirectory(prefix="preflight-browser-") as directory:
        out = Path(directory) / "dist"
        frontend(config, out)
        data = {
            "root": str(out),
            "api": config["ApiEndpoint"],
            "bucket": config["ReportsBucketName"],
            "headers": headers,
        }
        run_tool(
            "node",
            ["tests/browser/hosted.mjs"],
            cwd=ROOT,
            env=local_environment(),
            input=json.dumps(data).encode(),
            timeout=60,
        )


if __name__ == "__main__":
    main()
    print("PREFLIGHT_HOSTED_OK")
