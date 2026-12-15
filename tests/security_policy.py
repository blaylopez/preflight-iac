"""Contrato local de privilegios del proyecto. No transforma SAM ni consulta IAM."""

import re

import yaml


def require(condition, reason):
    if not condition:
        raise RuntimeError(reason)


def unique_mapping(pairs):
    result = {}
    for key, value in pairs:
        require(isinstance(key, str) and key not in result, "Clave inválida o duplicada en la configuración")
        result[key] = value
    return result


class StrictLoader(yaml.SafeLoader):
    """Sin alias, fusiones ni claves ambiguas en los archivos que deciden el control."""

    def compose_node(self, parent, index):
        require(not self.check_event(yaml.AliasEvent), "Alias YAML no admitido en configuración")
        return super().compose_node(parent, index)

    def construct_mapping(self, node, deep=False):
        return unique_mapping(self.construct_pairs(node, deep=deep))

    @classmethod
    def read(cls, source):
        loader = cls(source)
        try:
            return loader.get_single_data()
        finally:
            loader.dispose()


class TaggedLoader(StrictLoader):
    """Conservar intrínsecas cortas del proyecto como datos."""


def tagged(loader, tag, node):
    require(tag in {"Ref", "GetAtt", "Sub", "Equals", "If"}, "Intrínseca de SAM sin revisar")
    value = (
        loader.construct_sequence(node, deep=True)
        if isinstance(node, yaml.SequenceNode)
        else loader.construct_scalar(node)
    )
    return {tag: value}


TaggedLoader.add_multi_constructor("!", tagged)


def ref(name):
    return {"Ref": name}


def arn(name):
    return {"GetAtt": name + ".Arn"}


def statement(action, resource, **fields):
    return {"Effect": "Allow", "Action": action, "Resource": resource, **fields}


def check_grants(props, expected, name):
    policies = [{"Version": "2012-10-17", "Statement": expected}] if expected else []
    require(props.get("Policies", []) == policies, f"Revisar privilegios de {name}")


FUNCTIONS = {"Scanner": "scanner", "Advisor": "advisor", "Reporter": "reporter", "ApiTrigger": "api_trigger"}
TASKS = ["ScannerFunction", "AdvisorFunction", "ReporterFunction"]
DELIVERY = [
    "logs:CreateLogDelivery",
    "logs:GetLogDelivery",
    "logs:UpdateLogDelivery",
    "logs:DeleteLogDelivery",
    "logs:ListLogDeliveries",
    "logs:PutResourcePolicy",
    "logs:DescribeResourcePolicies",
    "logs:DescribeLogGroups",
]


def functions(resources):
    profile = {
        "Sub": "arn:${AWS::Partition}:bedrock:${AWS::Region}:${AWS::AccountId}:inference-profile/${BedrockModelId}"
    }
    model = {"Sub": "arn:${AWS::Partition}:bedrock:*::foundation-model/amazon.nova-lite-v1:0"}
    enabled = {"If": ["UseBedrock", "Allow", "Deny"]}
    table = arn("AuditHistoryTable")
    flow = ref("AuditStateMachine")
    grants = {
        "Scanner": [],
        "Advisor": [
            statement("bedrock:InvokeModel", profile, Effect=enabled, Sid="InvokeSelectedProfile"),
            statement(
                "bedrock:InvokeModel",
                model,
                Effect=enabled,
                Sid="NovaLiteViaProfileOnly",
                Condition={"StringEquals": {"bedrock:InferenceProfileArn": profile}},
            ),
        ],
        "Reporter": [
            statement("dynamodb:PutItem", table),
            statement(
                ["s3:PutObject", "s3:GetObject", "s3:DeleteObject"], {"Sub": "${ReportsBucket.Arn}/reports/*"}
            ),
        ],
        "ApiTrigger": [
            statement("dynamodb:Query", table),
            statement("states:StartSyncExecution", flow, Sid="StartAuditWorkflowSync"),
        ],
    }
    variables = {
        "Scanner": {},
        "Advisor": {"ENABLE_BEDROCK": ref("EnableBedrock"), "BEDROCK_MODEL_ID": ref("BedrockModelId")},
        "Reporter": {"TABLE_NAME": ref("AuditHistoryTable"), "REPORTS_BUCKET": ref("ReportsBucket")},
        "ApiTrigger": {"TABLE_NAME": ref("AuditHistoryTable"), "STATE_MACHINE_ARN": flow},
    }
    for prefix, module in FUNCTIONS.items():
        name = prefix + "Function"
        props = resources[name]["Properties"]
        allowed = {"CodeUri", "Handler", "Timeout", "MemorySize", "Environment", "Policies"}
        if prefix == "ApiTrigger":
            allowed.add("Events")
        require(
            props.keys() <= allowed
            and props["CodeUri"] == "backend/"
            and props["Handler"] == module + ".app.lambda_handler",
            f"Revisar ejecución de {name}",
        )
        require(
            props.get("Environment", {"Variables": {}}) == {"Variables": variables[prefix]},
            f"Revisar entorno de {name}",
        )
        check_grants(props, grants[prefix], name)
        scope = resources[prefix + "LogScope"]
        require(
            "Condition" not in scope
            and scope["Properties"]["RoleName"] == ref(name + "Role")
            and scope["Properties"]["PolicyDocument"]["Statement"]
            == [{"Action": "logs:*", "Effect": "Deny", "NotResource": arn(prefix + "LogGroup")}],
            f"Revisar aislamiento de logs de {name}",
        )


def routes(api, events):
    auth = api["Auth"]
    require(
        auth
        == {
            "EnableIamAuthorizer": True,
            "DefaultAuthorizer": "AWS_IAM",
            "Authorizers": {
                "WebAccess": {
                    "IdentitySource": "$request.header.Authorization",
                    "JwtConfiguration": {
                        "issuer": {"Sub": "https://cognito-idp.${AWS::Region}.${AWS::URLSuffix}/${WebPool}"},
                        "audience": [ref("WebClient")],
                    },
                    "AuthorizationScopes": ["aws.cognito.signin.user.admin"],
                }
            },
        },
        "Revisar autenticación IAM y JWT",
    )
    require(
        api.keys() == {"StageName", "Auth", "CorsConfiguration", "DefaultRouteSettings"}
        and api["CorsConfiguration"]["AllowOrigins"] == [ref("AllowedOrigin")]
        and api["DefaultRouteSettings"] == {"ThrottlingBurstLimit": 10, "ThrottlingRateLimit": 5},
        "Revisar origen, límites o definición de API",
    )
    expected = {}
    for name, method, path in (
        ("GetHealth", "GET", "/health"),
        ("GetAudits", "GET", "/audits"),
        ("PostAudit", "POST", "/audit"),
        ("WebAudit", "POST", "/web/audit"),
        ("WebHistory", "GET", "/web/audits"),
    ):
        props = {"ApiId": ref("PreFlightHttpApi"), "Method": method, "Path": path}
        if path.startswith("/web/"):
            props["Auth"] = {"Authorizer": "WebAccess"}
        expected[name] = {"Type": "HttpApi", "Properties": props}
    require(events == expected, "Revisar rutas o sustitución del autorizador")


def workflow(props):
    require(
        props.keys() == {"Type", "DefinitionUri", "DefinitionSubstitutions", "Logging", "Policies"}
        and props["Type"] == "EXPRESS"
        and props["DefinitionUri"] == "statemachine/audit_workflow.asl.json"
        and props["DefinitionSubstitutions"] == {fn + "Arn": arn(fn) for fn in TASKS}
        and props["Logging"]["IncludeExecutionData"] is False,
        "Revisar definición o logs del flujo",
    )
    check_grants(
        props,
        [
            statement("lambda:InvokeFunction", [arn(fn) for fn in TASKS], Sid="InvokeAuditFunctions"),
            statement(
                DELIVERY,
                "*",
                Sid="CloudWatchLogsDelivery",
                Condition={"StringEquals": {"aws:RequestedRegion": ref("AWS::Region")}},
            ),
        ],
        "AuditStateMachine",
    )


def verify_template(doc):
    resources = doc["Resources"]
    types = {
        "WebPool": "Cognito::UserPool",
        "WebClient": "Cognito::UserPoolClient",
        "PreFlightHttpApi": "Serverless::HttpApi",
        "AuditHistoryTable": "DynamoDB::Table",
        "ReportsBucket": "S3::Bucket",
        "ReportsBucketPolicy": "S3::BucketPolicy",
        "AuditStateMachine": "Serverless::StateMachine",
        "AuditStateMachineLogGroup": "Logs::LogGroup",
    }
    for prefix in FUNCTIONS:
        types[prefix + "Function"] = "Serverless::Function"
        types[prefix + "LogScope"] = "IAM::RolePolicy"
        types[prefix + "LogGroup"] = "Logs::LogGroup"
    require(
        {k: v["Type"] for k, v in resources.items()} == {k: "AWS::" + v for k, v in types.items()},
        "Inventario SAM distinto del revisado",
    )
    require(
        not any("Condition" in resource for resource in resources.values()), "Revisar recursos condicionales"
    )
    require(
        doc["Transform"] == "AWS::Serverless-2016-10-31"
        and set(doc["Globals"]) == {"Function"}
        and doc["Globals"]["Function"].keys() <= {"Runtime", "Architectures", "MemorySize", "LoggingConfig"},
        "Revisar transformaciones o configuración global",
    )
    params = doc["Parameters"]
    require(
        params["AllowedOrigin"]["AllowedPattern"]
        == r"https://[a-z0-9-]+[.][a-z0-9]+[.]amplifyapp[.]com|http://(127[.]0[.]0[.]1|localhost):5173",
        "Revisar restricción del origen web",
    )
    require(
        params["EnableBedrock"]["Default"] == "false"
        and params["BedrockModelId"]["AllowedValues"] == ["us.amazon.nova-lite-v1:0"]
        and doc["Conditions"]["UseBedrock"] == {"Equals": [ref("EnableBedrock"), "true"]},
        "Revisar activación de Bedrock",
    )
    props = {k: v["Properties"] for k, v in resources.items()}
    functions(resources)
    routes(props["PreFlightHttpApi"], props["ApiTriggerFunction"]["Events"])
    workflow(props["AuditStateMachine"])
    require(
        props["WebPool"]["AdminCreateUserConfig"]["AllowAdminCreateUserOnly"] is True
        and props["WebClient"]["GenerateSecret"] is False
        and props["WebClient"]["UserPoolId"] == ref("WebPool"),
        "Revisar identidad web",
    )
    for name, kind in types.items():
        if kind == "Logs::LogGroup":
            require(props[name]["RetentionInDays"] == 7, "Revisar retención de logs")
    table = props["AuditHistoryTable"]
    require(
        table["TimeToLiveSpecification"] == {"AttributeName": "ttl", "Enabled": True}
        and table["SSESpecification"] == {"SSEEnabled": True}
        and "ResourcePolicy" not in table,
        "Revisar protección del historial",
    )
    bucket = props["ReportsBucket"]
    require(
        bucket["BucketEncryption"]["ServerSideEncryptionConfiguration"]
        == [{"ServerSideEncryptionByDefault": {"SSEAlgorithm": "AES256"}}]
        and bucket["LifecycleConfiguration"]["Rules"]
        == [{"Id": "ExpireReportsAfter7Days", "Status": "Enabled", "ExpirationInDays": 7}],
        "Revisar protección y caducidad de reportes",
    )
    policy = props["ReportsBucketPolicy"]
    require(
        bucket["PublicAccessBlockConfiguration"]
        == dict.fromkeys(
            ("BlockPublicAcls", "BlockPublicPolicy", "IgnorePublicAcls", "RestrictPublicBuckets"), True
        )
        and "AccessControl" not in bucket
        and policy["Bucket"] == ref("ReportsBucket")
        and policy["PolicyDocument"]["Statement"]
        == [
            {
                "Sid": "EnforceTLSOnly",
                "Effect": "Deny",
                "Principal": "*",
                "Action": "s3:*",
                "Resource": [arn("ReportsBucket"), {"Sub": "${ReportsBucket.Arn}/*"}],
                "Condition": {"Bool": {"aws:SecureTransport": "false"}},
            }
        ],
        "Revisar política del bucket",
    )


def verify_headers(doc):
    """La lista exacta de destinos de red se verifica en el HTML compilado."""
    groups = doc["customHeaders"]
    require(len(groups) == 1 and groups[0]["pattern"] == "**/*", "Alcance de cabeceras inesperado")
    headers = unique_mapping((entry["key"].lower(), entry["value"]) for entry in groups[0]["headers"])
    require(
        headers.get("x-content-type-options") == "nosniff"
        and headers.get("x-frame-options") == "DENY"
        and headers.get("referrer-policy") == "no-referrer"
        and headers.get("strict-transport-security") == "max-age=31536000"
        and headers.get("permissions-policy") == "camera=(), microphone=(), geolocation=(), payment=()",
        "Revisar cabeceras del sitio",
    )
    parts = (rule.split() for rule in headers["content-security-policy"].split(";") if rule.strip())
    rules = unique_mapping((rule[0], rule[1:]) for rule in parts)
    expected = dict.fromkeys(
        (
            "default-src",
            "script-src-attr",
            "style-src-attr",
            "object-src",
            "frame-src",
            "worker-src",
            "frame-ancestors",
            "base-uri",
            "form-action",
        ),
        ["'none'"],
    )
    expected.update(dict.fromkeys(("script-src", "font-src", "img-src"), ["'self'"]))
    expected["connect-src"] = ["https://*.amazonaws.com"]
    styles = rules.pop("style-src", [])
    require(
        rules == expected
        and len(styles) == 2
        and styles[0] == "'self'"
        and re.fullmatch(r"'sha256-[A-Za-z0-9+/]{43}='", styles[1]),
        "Revisar política de contenido",
    )
    return headers
