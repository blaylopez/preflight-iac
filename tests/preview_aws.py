"""Ensayo opt-in de PreFlight. Ejecutar desde la raíz tras sam build y pnpm install."""

import argparse
import base64
import io
import json
import os
import re
import secrets
import subprocess
import tempfile
import time
import zipfile
from contextlib import ExitStack
from pathlib import Path
from urllib.parse import urlsplit

import boto3
from botocore.awsrequest import AWSRequest
from botocore.exceptions import BotoCoreError, ClientError
from botocore.httpsession import URLLib3Session
from local_tools import local_environment, run_tool


def require(condition, label):
    if not condition:
        raise RuntimeError(label)


def request(url, method="GET", headers=None, data=None):
    req = AWSRequest(method=method, url=url, headers=headers or {}, data=data)
    return URLLib3Session(timeout=15).send(req.prepare())


def versions(s3, source, prefix):
    items = s3.list_object_versions(Bucket=source, Prefix=prefix)
    require(not items["IsTruncated"], "Demasiadas versiones")
    return [
        {"Key": o["Key"], "VersionId": o["VersionId"]}
        for group in ("Versions", "DeleteMarkers")
        for o in items.get(group, [])
        if o["Key"].startswith(prefix)
    ]


def clean_assets(s3, source, prefix):
    files = versions(s3, source, prefix)
    if files:
        result = s3.delete_objects(Bucket=source, Delete={"Objects": files})
        require(not result.get("Errors"), "Error al borrar artefactos")
    require(not versions(s3, source, prefix), "Quedan versiones temporales")
    print("Artefactos eliminados", len(files))


def clean_late_logs(cf, logs, stack, name):
    # Una última entrega de Lambda puede recrear el grupo tras borrar el stack.
    state = cf.describe_stacks(StackName=stack)["Stacks"][0]
    require(
        state["StackStatus"] == "DELETE_COMPLETE"
        and state["StackName"] == name
        and state["StackId"] == stack
        and re.fullmatch(r"preflight-iac-qa-[0-9a-f]{10}", name),
        "Stack no verificado",
    )
    resources = cf.list_stack_resources(StackName=stack)["StackResourceSummaries"]
    prefix = "/aws/lambda/" + name + "-"
    owned = {
        r["PhysicalResourceId"]
        for r in resources
        if r["ResourceType"] == "AWS::Logs::LogGroup"
        and r["ResourceStatus"] == "DELETE_COMPLETE"
        and r.get("PhysicalResourceId", "").startswith(prefix)
    }

    def remaining():
        groups = logs.describe_log_groups(logGroupNamePrefix=prefix)
        require("nextToken" not in groups, "Demasiados grupos")
        return {g["logGroupName"] for g in groups["logGroups"]}

    found = remaining()
    require(found <= owned, "Grupo no reconocido, revisar sin borrarlo")
    for group in found:
        logs.delete_log_group(logGroupName=group)
    for _ in range(5):
        if not remaining():
            print("Grupos tardíos eliminados", len(found))
            return
        time.sleep(2)
    raise RuntimeError("Quedan grupos de logs")


def clean_stack(cf, s3, logs, stack, name):
    state = cf.describe_stacks(StackName=stack)["Stacks"][0]
    if state["StackStatus"] == "CREATE_COMPLETE":
        bucket = outputs(state)["ReportsBucketName"]
        require(bucket.startswith(name + "-reportsbucket-"), "Bucket ajeno")
        listing = s3.list_objects_v2(Bucket=bucket)
        keys = [i["Key"] for i in listing.get("Contents", [])]
        require(
            not listing["IsTruncated"]
            and all(re.fullmatch(r"reports/[0-9a-f]{64}/aud_[0-9a-f]{32}\.md", k) for k in keys),
            "Objetos inesperados",
        )
        for key in keys:
            s3.delete_object(Bucket=bucket, Key=key)
        print("Informes eliminados", len(keys))
    if state["StackStatus"] not in ("DELETE_IN_PROGRESS", "DELETE_COMPLETE"):
        cf.delete_stack(StackName=stack)
    cf.get_waiter("stack_delete_complete").wait(StackName=stack, WaiterConfig={"Delay": 5, "MaxAttempts": 90})
    clean_late_logs(cf, logs, stack, name)
    print("Stack DELETE_COMPLETE")


def clean_app(amp, app_id):
    amp.delete_app(appId=app_id)
    for _ in range(30):
        try:
            amp.get_app(appId=app_id)
        except amp.exceptions.NotFoundException:
            print("Amplify eliminado")
            return
        time.sleep(3)
    raise RuntimeError("No se confirmó la eliminación de Amplify")


def outputs(state):
    return {x["OutputKey"]: x["OutputValue"] for x in state["Outputs"]}


def deploy(session, cleanup, name, origin, bedrock):
    cf = session.client("cloudformation")
    logs = session.client("logs")
    s3 = session.client("s3")
    source = outputs(cf.describe_stacks(StackName="aws-sam-cli-managed-default")["Stacks"][0])["SourceBucket"]
    prefix = name + "/"
    require(not versions(s3, source, prefix), "Prefijo en uso")
    cleanup.callback(clean_assets, s3, source, prefix)
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "packaged.yaml"
        run_tool(
            "sam",
            [
                "package",
                "--template-file",
                ".aws-sam/build/template.yaml",
                "--s3-bucket",
                source,
                "--s3-prefix",
                name,
                "--region",
                session.region_name,
                "--output-template-file",
                str(path),
                "--no-progressbar",
            ],
            check=True,
            stdout=subprocess.DEVNULL,
        )
        stack = cf.create_stack(
            StackName=name,
            TemplateBody=path.read_text(encoding="utf8"),
            Capabilities=["CAPABILITY_IAM", "CAPABILITY_AUTO_EXPAND"],
            OnFailure="DELETE",
            TimeoutInMinutes=7,
            Parameters=[
                {"ParameterKey": "EnableBedrock", "ParameterValue": str(bedrock).lower()},
                {"ParameterKey": "AllowedOrigin", "ParameterValue": origin},
                {"ParameterKey": "WorkflowLogLevel", "ParameterValue": "ALL"},
            ],
        )["StackId"]
    cleanup.callback(clean_stack, cf, s3, logs, stack, name)
    for _ in range(110):
        info = cf.describe_stacks(StackName=stack)["Stacks"][0]
        if info["StackStatus"] == "CREATE_COMPLETE":
            print("Stack creado")
            return outputs(info)
        if info["StackStatus"] != "CREATE_IN_PROGRESS":
            for ev in cf.describe_stack_events(StackName=stack)["StackEvents"]:
                if ev["ResourceStatus"] == "CREATE_FAILED":
                    print("Falló", ev["LogicalResourceId"])
            break
        time.sleep(4)
    raise RuntimeError("Error al crear stack")


def frontend(out, root):
    env = local_environment()
    env.update(
        COREPACK_ENABLE_NETWORK="0",
        npm_config_offline="true",
        PREFLIGHT_ISOLATED="1",
        PREFLIGHT_API_ENDPOINT=out["ApiEndpoint"],
        PREFLIGHT_WEB_CLIENT=out["WebClientId"],
        PREFLIGHT_REPORTS_BUCKET=out["ReportsBucketName"],
    )
    run_tool(
        "corepack",
        ["pnpm", "build", "--outDir", str(root)],
        cwd="frontend",
        env=env,
        check=True,
        stdout=subprocess.DEVNULL,
        timeout=120,
    )
    bundle = io.BytesIO()
    with zipfile.ZipFile(bundle, "w", zipfile.ZIP_DEFLATED) as archive:
        for path in root.rglob("*"):
            if path.is_dir():
                continue
            key = path.relative_to(root).as_posix()
            require(
                path.resolve().is_relative_to(root.resolve())
                and re.fullmatch(r"index\.html|plane\.svg|assets/[\w.-]+\.(?:css|js|woff2?)", key),
                "Archivo inesperado en dist",
            )
            require(
                not re.search(
                    rb"(?:AKIA|ASIA)[A-Z0-9]{16}|-----BEGIN [A-Z ]*PRIVATE KEY|X-Amz-Signature=[\da-f]{64}",
                    path.read_bytes(),
                ),
                "Posible secreto en dist",
            )
            archive.write(path, key)
    return env, bundle.getvalue()


def publish(amp, branch, bundle):
    upload = amp.create_deployment(**branch)
    require(request(upload["zipUploadUrl"], "PUT", data=bundle).status_code == 200, "Error en carga")
    job = {**branch, "jobId": upload["jobId"]}
    amp.start_deployment(**job)
    for _ in range(75):
        status = amp.get_job(**job)["job"]["summary"]["status"]
        if status == "SUCCEED":
            print("Amplify listo")
            return
        require(status not in ("FAILED", "CANCELLED"), "Error de Amplify")
        time.sleep(4)
    raise RuntimeError("Tiempo de Amplify agotado")


def check_site(origin, basic, api):
    for _ in range(36):
        try:
            public = request(origin + "/")
            if public.status_code == 401:
                break
            require(public.status_code != 200, "Sitio sin restricción")
        except BotoCoreError:
            pass
        time.sleep(5)
    else:
        raise RuntimeError("No se confirmó protección de Amplify")
    headers = {"Authorization": "Basic " + basic}
    page = request(origin + "/", headers=headers)
    require(page.status_code == 200, "Fallo en acceso a Amplify")
    for key, expected in {
        "x-frame-options": "DENY",
        "x-content-type-options": "nosniff",
        "strict-transport-security": "max-age=",
        "referrer-policy": "no-referrer",
        "content-security-policy": "frame-ancestors 'none'",
        "permissions-policy": "camera=()",
    }.items():
        require(expected in page.headers.get(key, ""), "Falta " + key)
    html = page.content.decode()
    require(urlsplit(api).netloc in html and "cognito-idp." in html, "Falta CSP por destino")
    scripts = re.findall(r'src="(/assets/[\w.-]+\.js)"', html)
    require(
        scripts and all(request(origin + src, headers=headers).status_code == 200 for src in scripts),
        "Falta JS",
    )
    print("Amplify 401/200, cabeceras, CSP y JS OK")


def check_cors(url, origin, method):
    for test in [origin, "https://untrusted.invalid"]:
        response = request(
            url,
            "OPTIONS",
            {
                "Origin": test,
                "Access-Control-Request-Method": method,
                "Access-Control-Request-Headers": "authorization,content-type",
            },
        )
        allow = response.headers.get("access-control-allow-origin")
        if test == origin:
            require(
                response.status_code in (200, 204)
                and allow == test
                and "authorization" in response.headers.get("access-control-allow-headers", "").lower(),
                "CORS válido rechazado",
            )
        else:
            require(not allow, "CORS acepta otro origen")
    require(request(url, method, {"Origin": origin}).status_code == 401, "Web sin JWT")


def check_api(session, api, origin):
    for path, method in (("/audit", "POST"), ("/audits", "GET")):
        check_cors(api + "/web" + path, origin, method)
        require(request(api + path, method).status_code == 403, "API sin IAM")
    stage = session.client("apigatewayv2").get_stage(
        ApiId=urlsplit(api).hostname.split(".")[0], StageName=api.rsplit("/", 1)[1]
    )
    limits = stage["DefaultRouteSettings"]
    require(
        0 < limits["ThrottlingBurstLimit"] <= 10 and 0 < limits["ThrottlingRateLimit"] <= 5, "Límites de API"
    )
    print("CORS +/- y límites de API OK, anónimo 401/403")


def exercise(session, out, env, origin, basic=None):
    cognito = session.client("cognito-idp")
    user = {"UserPoolId": out["WebPoolId"], "Username": "demo-" + secrets.token_hex(8)}
    password = secrets.token_urlsafe(32) + "aA1!"
    cognito.admin_create_user(**user, MessageAction="SUPPRESS")
    try:
        cognito.admin_set_user_password(**user, Password=password, Permanent=True)
        payload = {"username": user["Username"], "password": password, "origin": origin}
        if basic:
            payload["basic"] = basic
        script = "tests/browser/release.mjs" if basic else "tests/preview.mjs"
        result = run_tool(
            "node",
            ["--experimental-strip-types", script],
            cwd="." if basic else "frontend",
            env=env,
            check=not basic,
            timeout=200,
            input=json.dumps(payload).encode(),
        )
        return result.returncode
    finally:
        cognito.admin_delete_user(**user)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--deploy", action="store_true", required=True)
    parser.add_argument(
        "--with-bedrock", action="store_true", help="Hasta tres inferencias con consumo de créditos."
    )
    parser.add_argument(
        "--release-qa", action="store_true", help="Matriz 3-A con Chrome y verificación de evidencias"
    )
    args = parser.parse_args()
    if args.release_qa and not args.with_bedrock:
        parser.error("La matriz 3-A necesita --with-bedrock")
    if args.release_qa:
        from release_qa import (
            verify_api,
            verify_evidence,
            verify_free_plan,
            verify_workflow_role,
        )

        require(Path("tests/browser/node_modules/playwright-core").is_dir(), "Instala el entorno de QA")
    session = boto3.Session()
    require(
        session.region_name and Path(".aws-sam/build/template.yaml").is_file(), "Revisa región y sam build"
    )
    if args.release_qa:
        verify_free_plan(session, os.getenv("PREFLIGHT_QA_BUDGET"))
    amp = session.client("amplify")
    name = "preflight-iac-qa-" + secrets.token_hex(5)
    basic = base64.b64encode(("preview:" + secrets.token_hex(24)).encode()).decode()
    print("Ensayo efímero", name, session.region_name)
    with ExitStack() as cleanup:
        app = amp.create_app(
            name=name,
            platform="WEB",
            enableBasicAuth=True,
            basicAuthCredentials=basic,
            customHeaders=Path("customHttp.yml").read_text(encoding="utf8"),
        )["app"]
        cleanup.callback(clean_app, amp, app["appId"])
        branch = {"appId": app["appId"], "branchName": "preview"}
        amp.create_branch(**branch, enableAutoBuild=False, enableBasicAuth=True, basicAuthCredentials=basic)
        origin = "https://" + branch["branchName"] + "." + app["defaultDomain"]
        out = deploy(session, cleanup, name, origin, args.with_bedrock)
        if args.release_qa:
            verify_workflow_role(session, name)
        check_api(session, out["ApiEndpoint"], origin)
        with tempfile.TemporaryDirectory() as tmp:
            env, bundle = frontend(out, Path(tmp))
        publish(amp, branch, bundle)
        check_site(origin, basic, out["ApiEndpoint"])
        if args.release_qa:
            verify_api(session, out["ApiEndpoint"])
        status = exercise(session, out, env, origin, basic if args.release_qa else None)
        # El perfil IAM no debe ver el historial de la sesión web.
        result = run_tool(
            "python",
            ["-B", "frontend/dev/audit.py", name, "history"],
            stdout=subprocess.PIPE,
            check=True,
            timeout=40,
        )
        response = json.loads(result.stdout)
        require(
            response["status"] == 200 and response["body"] == {"audits": [], "count": 0}, "Aislamiento IAM"
        )
        print("Historial IAM aislado")
        if args.release_qa:
            if status in (0, 2):
                verify_evidence(session, name, out)
            if status:
                print("No sellar el release. Revisa los criterios de QA anteriores.")
                raise SystemExit(status)


if __name__ == "__main__":
    try:
        main()
    except ClientError as exc:
        raise SystemExit(f"{exc.operation_name}: {exc.response['Error']['Code']}") from None
    except BotoCoreError as exc:
        raise SystemExit(type(exc).__name__) from None
