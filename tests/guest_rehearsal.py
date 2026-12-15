"""Ensayo privado de invitados. Firma IAM, plantillas sintéticas y retirada obligatoria."""

import argparse
import json
import os
import re
import secrets
import subprocess
import sys
import tempfile
import time
from contextlib import ExitStack
from datetime import datetime, timezone
from pathlib import Path

import boto3
from botocore.auth import SigV4Auth
from botocore.awsrequest import AWSRequest
from botocore.exceptions import ClientError
from botocore.httpsession import URLLib3Session
from guest_policy import expected_permissions, verify_guest
from local_tools import run_tool
from preview_aws import clean_assets, outputs, versions
from release_qa import verify_free_plan
from security_policy import TaggedLoader, require


def resources(cf, stack):
    result = cf.list_stack_resources(StackName=stack)
    require(not result.get("NextToken"), "Inventario incompleto")
    return result["StackResourceSummaries"]


def remove(cf, stack, name):
    state = cf.describe_stacks(StackName=stack)["Stacks"][0]
    require(
        state["StackName"] == name
        and state["StackId"] == stack
        and {"Key": "Purpose", "Value": "GuestRehearsal"} in state.get("Tags", [])
        and re.fullmatch("preflight-iac-guest-[0-9a-f]{12}", name),
        "Stack ajeno",
    )
    if state["StackStatus"] not in ("DELETE_IN_PROGRESS", "DELETE_COMPLETE"):
        cf.delete_stack(StackName=stack)
    print("Retirada en curso", name, flush=True)
    for _ in range(220):
        state = cf.describe_stacks(StackName=stack)["Stacks"][0]
        if state["StackStatus"] == "DELETE_COMPLETE":
            rows = resources(cf, stack)
            require(
                rows and all(r["ResourceStatus"] == "DELETE_COMPLETE" for r in rows),
                "Revisar recursos retenidos o pendientes",
            )
            print("Stack retirado", len(rows), flush=True)
            return
        require(state["StackStatus"] != "DELETE_FAILED", "Revisar la retirada")
        time.sleep(10)
    raise RuntimeError("Verificar retirada de red")


def launch(cf, cleanup, name, **spec):
    # Si AWS acepta la solicitud y se pierde la respuesta, recuperar solo el stack de este intento.
    token = secrets.token_hex(16)
    try:
        stack = cf.create_stack(StackName=name, ClientRequestToken=token, **spec)["StackId"]
    except (Exception, KeyboardInterrupt) as failure:
        try:
            events = cf.describe_stack_events(StackName=name)["StackEvents"]
        except ClientError as lookup:
            raise failure from lookup
        owned = next(
            (e["StackId"] for e in events if e.get("ClientRequestToken") == token and e["StackName"] == name),
            None,
        )
        if owned:
            cleanup.callback(remove, cf, owned, name)
        raise
    cleanup.callback(remove, cf, stack, name)
    return stack


def create(session, build, cleanup, name, zone):
    cf = session.client("cloudformation")
    s3 = session.client("s3")
    bucket = outputs(cf.describe_stacks(StackName="aws-sam-cli-managed-default")["Stacks"][0])["SourceBucket"]
    require(
        all(s3.get_public_access_block(Bucket=bucket)["PublicAccessBlockConfiguration"].values()),
        "Bucket de SAM expuesto",
    )
    prefix = name + "/"
    require(not versions(s3, bucket, prefix), "Prefijo en uso")
    cleanup.callback(clean_assets, s3, bucket, prefix)
    with tempfile.TemporaryDirectory() as tmp:
        packaged = Path(tmp) / "stack.yaml"
        run_tool(
            "sam",
            [
                "package",
                "--template-file",
                build / "template.yaml",
                "--s3-bucket",
                bucket,
                "--s3-prefix",
                name,
                "--region",
                session.region_name,
                "--output-template-file",
                packaged,
                "--no-progressbar",
            ],
            cwd=build,
            env={**os.environ, "SAM_CLI_TELEMETRY": "0"},
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        # El aprovisionamiento de VPC y el enfriamiento de cuota forman parte del ensayo.
        end = (int(time.time()) // 60 + 11) * 60
        utc = datetime.fromtimestamp(end, timezone.utc).strftime("%Y-%m-%dT%H:%M:%S")
        print("Ensayo firmado", name, "cierre UTC", utc, flush=True)
        stack = launch(
            cf,
            cleanup,
            name,
            TemplateBody=packaged.read_text("utf8"),
            Capabilities=["CAPABILITY_IAM", "CAPABILITY_AUTO_EXPAND"],
            OnFailure="DELETE",
            TimeoutInMinutes=7,
            Parameters=[
                {"ParameterKey": "EndUtc", "ParameterValue": utc},
                {"ParameterKey": "GuestZone", "ParameterValue": zone},
                {"ParameterKey": "Armed", "ParameterValue": "true"},
            ],
            Tags=[
                {"Key": "Purpose", "Value": "GuestRehearsal"},
                {"Key": "ExpiresUTC", "Value": utc},
            ],
        )
    while time.time() < end - 200:
        state = cf.describe_stacks(StackName=stack)["Stacks"][0]["StackStatus"]
        if state == "CREATE_COMPLETE":
            ids = {r["LogicalResourceId"]: r["PhysicalResourceId"] for r in resources(cf, stack)}
            print("Creación completa", len(ids), flush=True)
            return ids, end
        if state != "CREATE_IN_PROGRESS":
            for row in cf.describe_stack_events(StackName=stack)["StackEvents"]:
                if row["ResourceStatus"] == "CREATE_FAILED":
                    print("Fallo de creación", row["LogicalResourceId"], flush=True)
            raise RuntimeError("Falló la creación")
        time.sleep(5)
    raise RuntimeError("Ventana restante insuficiente")


def verify_limits(s, ids, end):
    utc = datetime.fromtimestamp(end, timezone.utc).strftime("%Y-%m-%dT%H:%M:%S")
    schedule = s.client("scheduler").get_schedule(Name=ids["Stop"], GroupName=ids["Timers"])
    target = schedule["Target"]
    require(
        schedule["State"] == "ENABLED"
        and schedule["ScheduleExpression"] == f"at({utc})"
        and schedule["ScheduleExpressionTimezone"] == "UTC"
        and schedule["FlexibleTimeWindow"]["Mode"] == "OFF"
        and target["Arn"] == "arn:aws:scheduler:::aws-sdk:apigatewayv2:deleteStage"
        and target["RoleArn"].endswith("/" + ids["StopRole"])
        and json.loads(target["Input"]) == {"ApiId": ids["Gateway"], "StageName": "demo"},
        "Programación o destino de apagado incorrecto",
    )
    quota = s.client("dynamodb").describe_table(TableName=ids["Quota"])["Table"]
    require(
        quota["OnDemandThroughput"] == {"MaxReadRequestUnits": 5, "MaxWriteRequestUnits": 20},
        "Capacidad sin acotar",
    )
    return utc, quota["TableArn"]


def verify_network(s, ids, zone):
    subnet = ids["Subnet"]
    vpc = ids["Network"]
    ec2 = s.client("ec2")
    segment = ec2.describe_subnets(SubnetIds=[subnet])["Subnets"][0]
    require(
        segment["AvailabilityZone"] == zone
        and segment["VpcId"] == vpc
        and not segment["MapPublicIpOnLaunch"],
        "Subred inesperada",
    )
    require(
        not ec2.describe_vpc_attribute(VpcId=vpc, Attribute="enableDnsSupport")["EnableDnsSupport"]["Value"],
        "DNS activo",
    )
    tables = ec2.describe_route_tables(Filters=[{"Name": "vpc-id", "Values": [vpc]}])["RouteTables"]
    require(
        tables and all(r.get("GatewayId") == "local" for t in tables for r in t["Routes"]),
        "Rutas externas",
    )
    group = ec2.describe_security_groups(GroupIds=[ids["Closed"]])["SecurityGroups"][0]
    require(
        group["VpcId"] == vpc
        and not group["IpPermissions"]
        and len(group["IpPermissionsEgress"]) == 1
        and group["IpPermissionsEgress"][0]["IpRanges"] == [{"CidrIp": "127.0.0.1/32"}]
        and not any(
            group["IpPermissionsEgress"][0].get(k)
            for k in ("Ipv6Ranges", "PrefixListIds", "UserIdGroupPairs")
        ),
        "Salida de red inesperada",
    )
    endpoints = ec2.describe_vpc_endpoints(Filters=[{"Name": "vpc-id", "Values": [vpc]}])
    require(not endpoints["VpcEndpoints"] and not endpoints.get("NextToken"), "Endpoint inesperado")


def isolation(s, ids, zone, end):
    utc, quota_arn = verify_limits(s, ids, end)
    api = s.client("apigatewayv2")
    gateway = ids["Gateway"]
    routes = api.get_routes(ApiId=gateway)
    require(
        not routes.get("NextToken")
        and [(x["RouteKey"], x["AuthorizationType"]) for x in routes["Items"]]
        == [("POST /guest/audit", "AWS_IAM")],
        "Ruta sin firma",
    )
    stage = api.get_stage(ApiId=gateway, StageName="demo")
    throttle = stage["DefaultRouteSettings"]
    require(
        throttle["ThrottlingRateLimit"] == 1 and throttle["ThrottlingBurstLimit"] == 2,
        "Límites de API",
    )
    verify_network(s, ids, zone)
    subnet = ids["Subnet"]
    fn = s.client("lambda")
    configs = {k: fn.get_function_configuration(FunctionName=ids[k]) for k in ("Gate", "Worker")}
    worker_arn = configs["Worker"]["FunctionArn"]
    for kind, config in configs.items():
        role = ids[kind + "Role"]
        require(
            config["Role"].endswith("/" + role) and config["State"] == "Active",
            "Identidad de función",
        )
        env = config["Environment"]["Variables"]
        require(
            config["Architectures"] == ["arm64"] and env["END_UTC"] == utc and env["ARMED"] == "true",
            "Arquitectura o plazo incoherente",
        )
        if kind == "Worker":
            require(
                config["VpcConfig"]["SubnetIds"] == [subnet]
                and config["VpcConfig"]["SecurityGroupIds"] == [ids["Closed"]]
                and env["ENABLE_BEDROCK"] == "false",
                "Red o IA del motor",
            )
        else:
            require(
                env["WORKER"] == worker_arn and env["TABLE"] == ids["Quota"] and env["API_ID"] == gateway,
                "Destino de admisión",
            )
    iam = s.client("iam")
    stage_arn = f"arn:aws:apigateway:{s.region_name}::/apis/{gateway}/stages/demo"
    expected = expected_permissions(quota_arn, worker_arn, s.region_name, stage_arn)
    for key, permissions in expected.items():
        role = ids[key]
        require(
            not iam.list_attached_role_policies(RoleName=role)["AttachedPolicies"],
            "Política ajena",
        )
        names = iam.list_role_policies(RoleName=role)["PolicyNames"]
        require(len(names) == 1, "Permisos adicionales")
        grants = iam.get_role_policy(RoleName=role, PolicyName=names[0])["PolicyDocument"]["Statement"]
        require(grants == permissions, "Permisos inesperados en " + key)
    print(
        "Aislamiento IAM, ruta firmada, VPC, DNS, seguridad de red y Bedrock apagado OK",
        flush=True,
    )


def probe(s, ids, end):
    table = ids["Quota"]
    db = s.client("dynamodb")
    gateway = ids["Gateway"]
    require(re.fullmatch("[a-z0-9]+", gateway), "API inválida")
    api = s.client("apigatewayv2")
    url = f"https://{gateway}.execute-api.{s.region_name}.amazonaws.com/demo"
    key = {"id": {"S": "window"}}
    require(
        db.describe_time_to_live(TableName=table)["TimeToLiveDescription"]["TimeToLiveStatus"]
        in ("ENABLING", "ENABLED"),
        "TTL",
    )

    def ledger():
        row = db.get_item(TableName=table, Key=key, ConsistentRead=True).get("Item")
        if not row:
            return 0
        require(
            set(row) == {"id", "used", "expires", "lease", "salt", "recent"}
            and int(row["expires"]["N"]) == end
            and row["lease"]["N"] == "0",
            "Estado imprevisto",
        )
        require(
            all(
                isinstance(t, (int, float)) and re.fullmatch("[0-9a-f]{32}", h)
                for t, h in json.loads(row["recent"]["S"])
            ),
            "Registro no seudonimizado",
        )
        return int(row["used"]["N"])

    def send(payload, expected, *, path="/guest/audit", signed=True):
        time.sleep(1.25)
        req = AWSRequest(
            method="POST" if payload is not None else "GET",
            url=url + path,
            data=json.dumps(payload).encode() if payload is not None else None,
            headers={"Content-Type": "application/json"},
        )
        if signed:
            SigV4Auth(
                s.get_credentials().get_frozen_credentials(),
                "execute-api",
                s.region_name,
            ).add_auth(req)
        start = time.monotonic()
        res = URLLib3Session(timeout=24).send(req.prepare())
        print(
            "Firma" if signed else "Anónimo",
            path,
            res.status_code,
            round((time.monotonic() - start) * 1000),
            "ms",
            flush=True,
        )
        require(res.status_code in expected, "Estado HTTP inesperado")
        if res.status_code == 403 and signed and expected == {403}:
            require(res.content == b"{}", "El rechazo no procede de la admisión")
        if res.status_code == 200:
            data = json.loads(res.content)
            require(
                res.headers.get("cache-control") == "no-store"
                and data["audit_details"]["analysis"] == "static"
                and not data["report_download_url"]
                and data["local_report"]
                and not {"code", "owner", "salt"}.intersection(data),
                "Contrato de informe",
            )
            return {f["rule_id"] for f in data["static_findings"]}
        if res.status_code in (400, 422, 429, 413):
            require(res.content == b"{}", "Rechazo con detalles")
        return None

    def example(acl):
        return {
            "iac_type": "terraform",
            "code": 'resource "aws_s3_bucket" "demo" {\n  acl = "' + acl + '"\n}\n',
        }

    sample = example("private")
    send(sample, {401, 403}, signed=False)
    send(None, {404}, path="/web/audits")
    send(None, {404}, path="/guest/audits")
    require(ledger() == 0, "Rechazos consumieron turnos")
    require(send(example("public-read"), {200}) == {"SEC-004", "SEC-005"}, "Ejemplo público")
    require(send(sample, {200}) == {"SEC-005"}, "Ejemplo privado")
    send({**sample, "filename": "no-enviar.tf"}, {400})
    send({"iac_type": "terraform", "code": "invalid"}, {422})
    send({"iac_type": "terraform", "code": "x" * 131073}, {413})
    send(
        {"iac_type": "sam", "code": "Resources:\n  File:\n    Type: AWS::S3::Bucket\n"},
        {200},
    )
    require(ledger() == 6, "Admisiones esperadas")
    send(sample, {429})
    require(ledger() == 6, "Se descontó un rechazo")
    print(
        "Seis admisiones y séptima rechazada. Esperando a liberar la ventana.",
        flush=True,
    )
    time.sleep(61)
    # Consumir el saldo de prueba por adelantado. Nunca reponerlo ni tocar una tabla compartida.
    require(time.time() < end - 40 and ledger() == 6, "Verificar ventana")
    db.update_item(
        TableName=table,
        Key=key,
        UpdateExpression="SET #n = :last",
        ConditionExpression="#n = :prior AND #expires = :end AND #lease = :zero",
        ExpressionAttributeNames={
            "#n": "used",
            "#expires": "expires",
            "#lease": "lease",
        },
        ExpressionAttributeValues={
            ":prior": {"N": "6"},
            ":last": {"N": "99"},
            ":end": {"N": str(end)},
            ":zero": {"N": "0"},
        },
    )
    send(sample, {200})
    send(sample, {429})
    require(ledger() == 100, "El contador excedió su límite")
    print("Cupo global 99 → 100. Intento 101 rechazado.", flush=True)
    time.sleep(max(0, end - time.time() - 15))
    send(sample, {403})
    require(ledger() == 100, "Actividad después del corte")
    api.get_stage(ApiId=gateway, StageName="demo")
    print("Cierre lógico comprobado antes de retirar la etapa", flush=True)
    time.sleep(max(0, end - time.time()))
    while time.time() < end + 310:
        try:
            api.get_stage(ApiId=gateway, StageName="demo")
        except api.exceptions.NotFoundException:
            print(
                "Etapa retirada automáticamente en",
                round(time.time() - end),
                "s",
                flush=True,
            )
            time.sleep(5)
            send(sample, {403, 404})
            return
        time.sleep(6)
    raise RuntimeError("El horario no retiró la etapa")


def verify_removal(session, ids, name):
    """Comprobar por identificador del ensayo, sin modificar recursos al detectar discrepancias."""

    def missing(call, code, **params):
        try:
            call(**params)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == code:
                return
            raise
        raise RuntimeError("Recurso aún presente: " + call.__name__)

    ec2 = session.client("ec2")
    vpc = [{"Name": "vpc-id", "Values": [ids["Network"]]}]
    require(
        not ec2.describe_network_interfaces(Filters=vpc)["NetworkInterfaces"],
        "Interfaz pendiente",
    )
    require(not ec2.describe_vpcs(Filters=vpc)["Vpcs"], "VPC pendiente")
    missing(
        session.client("apigatewayv2").get_api,
        "NotFoundException",
        ApiId=ids["Gateway"],
    )
    missing(
        session.client("scheduler").get_schedule_group,
        "ResourceNotFoundException",
        Name=ids["Timers"],
    )
    missing(
        session.client("dynamodb").describe_table,
        "ResourceNotFoundException",
        TableName=ids["Quota"],
    )
    iam = session.client("iam")
    for key in ("WorkerRole", "GateRole", "StopRole"):
        missing(iam.get_role, "NoSuchEntity", RoleName=ids[key])
    fn = session.client("lambda")
    for key in ("Worker", "Gate"):
        missing(
            fn.get_function_configuration,
            "ResourceNotFoundException",
            FunctionName=ids[key],
        )
    require(
        not fn.list_layer_versions(LayerName=name + "-rules")["LayerVersions"],
        "Capa pendiente",
    )
    logs = session.client("logs")
    require(
        not logs.describe_log_groups(logGroupNamePrefix="/aws/lambda/" + name + "-")["logGroups"],
        "Logs pendientes",
    )
    print("Inventario de retirada OK", flush=True)


def rehearse(root):
    s = boto3.Session()
    require(s.region_name == "us-east-1", "Región no revisada")
    budget = os.environ.get("PREFLIGHT_QA_BUDGET")
    require(budget, "Falta el presupuesto de ensayo")
    verify_free_plan(s, budget)
    zone = os.environ.get("PREFLIGHT_GUEST_ZONE", "")
    require(
        re.fullmatch(re.escape(s.region_name) + "[a-z]", zone),
        "Falta zona validada para Lambda ARM64",
    )
    zones = s.client("ec2").describe_availability_zones(ZoneNames=[zone])["AvailabilityZones"]
    require(
        len(zones) == 1 and zones[0]["State"] == "available" and zones[0]["ZoneType"] == "availability-zone",
        "Zona no disponible",
    )
    verify_guest(TaggedLoader.read((root / "guest_aws/template.yaml").read_bytes()))
    name = "preflight-iac-guest-" + secrets.token_hex(6)
    with ExitStack() as cleanup:
        ids, end = create(s, root / "guest_aws/.aws-sam/build", cleanup, name, zone)
        require(ids["Quota"].startswith(name + "-Quota-"), "Tabla ajena")
        isolation(s, ids, zone, end)
        probe(s, ids, end)
    verify_removal(s, ids, name)
    print("PREFLIGHT_GUEST_AWS_OK")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--deploy", required=True, action="store_true")
    parser.parse_args()
    import validate_local as qa

    with tempfile.TemporaryDirectory(prefix="guest-aws-") as tmp:
        folder = Path(tmp)
        tree = folder / "source"
        state = qa.sources(tree)
        require(not state["dirty"], "Usa una copia limpia")
        report = json.loads((qa.security.OUTPUT / qa.REPORT).read_bytes())
        qa.check_evidence(report, folder)
        require(state == report["sources"], "La copia a desplegar difiere del informe")
        qa.build_sam(tree, qa.environment(folder))
        rehearse(tree)


if __name__ == "__main__":
    try:
        main()
    except ClientError as error:
        sys.exit(error.operation_name + " · " + error.response["Error"]["Code"])
    except RuntimeError as error:
        sys.exit(str(error))
    except Exception as error:
        sys.exit(type(error).__name__)
