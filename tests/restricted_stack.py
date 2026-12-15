"""Infraestructura del ensayo restringido. No existe modo de despliegue anónimo."""

import re

import yaml

from guest_policy import verify_guest
from perimeter_stack import function, get, long_form, role, sub, template
from security_policy import TaggedLoader, ref, require, statement

NO_CACHE = "4135ea2d-6df8-44a3-9df3-4b5a84be39ad"  # Managed-CachingDisabled
EDGE_LIMIT = 48


def resource(kind, **props):
    return {"Type": "AWS::" + kind, "Properties": props}


def restricted(root, end, proof):
    base = root / "guest_aws/perimeter"
    wrapper = (base / "restricted.js").read_text("utf8")
    audit = (base / "viewer.js").read_text("utf8")
    require(
        re.fullmatch("[a-f0-9]{64}", proof) and audit.count("function handler(") == 1, "Control de ensayo"
    )
    return (
        wrapper.replace("__PROOF__", proof).replace("__CLOSE__", str(end))
        + "\n"
        + audit.replace("function handler(", "function audit(").replace("__END_EPOCH__", str(end))
    )


def web_headers(root):
    source = yaml.safe_load((root / "customHttp.yml").read_bytes())
    headers = {i["key"]: i["value"] for i in source["customHeaders"][0]["headers"]}
    csp = headers.pop("Content-Security-Policy")
    directive = "connect-src https://*.amazonaws.com;"
    require(csp.count(directive) == 1, "CSP inesperada")
    require(
        headers.pop("X-Content-Type-Options") == "nosniff"
        and headers.pop("Strict-Transport-Security") == "max-age=31536000",
        "Cabeceras imprevistas",
    )
    headers.update({"Cache-Control": "no-store", "Cross-Origin-Resource-Policy": "same-origin"})
    return resource(
        "CloudFront::ResponseHeadersPolicy",
        ResponseHeadersPolicyConfig={
            "Name": sub("${AWS::StackName}-web"),
            "SecurityHeadersConfig": {
                "StrictTransportSecurity": {"AccessControlMaxAgeSec": 31536000, "Override": True},
                "FrameOptions": {"FrameOption": headers.pop("X-Frame-Options"), "Override": True},
                "ReferrerPolicy": {"ReferrerPolicy": headers.pop("Referrer-Policy"), "Override": True},
                "ContentTypeOptions": {"Override": True},
                "ContentSecurityPolicy": {
                    "ContentSecurityPolicy": csp.replace(directive, "connect-src 'self';"),
                    "Override": True,
                },
            },
            "CustomHeadersConfig": {
                "Items": [{"Header": k, "Value": v, "Override": True} for k, v in headers.items()]
            },
        },
    )


def edge(r, root):
    r["Site"] = resource(
        "S3::Bucket",
        PublicAccessBlockConfiguration={
            k: True
            for k in ["BlockPublicAcls", "BlockPublicPolicy", "IgnorePublicAcls", "RestrictPublicBuckets"]
        },
        OwnershipControls={"Rules": [{"ObjectOwnership": "BucketOwnerEnforced"}]},
        BucketEncryption={
            "ServerSideEncryptionConfiguration": [
                {"ServerSideEncryptionByDefault": {"SSEAlgorithm": "AES256"}}
            ]
        },
    )
    r["StaticSigning"] = resource(
        "CloudFront::OriginAccessControl",
        OriginAccessControlConfig={
            "Name": sub("${AWS::StackName}-static"),
            "OriginAccessControlOriginType": "s3",
            "SigningBehavior": "always",
            "SigningProtocol": "sigv4",
        },
    )
    r["Headers"] = web_headers(root)
    r["Endpoint"] = resource("Lambda::Url", AuthType="AWS_IAM", TargetFunctionArn=get("Admission"))
    shared = {
        "ViewerProtocolPolicy": "https-only",
        "CachePolicyId": NO_CACHE,
        "ResponseHeadersPolicyId": ref("Headers"),
        "FunctionAssociations": [
            {"EventType": "viewer-request", "FunctionARN": get("Viewer", "FunctionARN")}
        ],
    }
    r["Edge"] = resource(
        "CloudFront::Distribution",
        DistributionConfig={
            "Enabled": True,
            "PriceClass": "PriceClass_100",
            "Comment": ref("AWS::StackName"),
            "IPV6Enabled": True,
            "Origins": [
                {
                    "Id": "site",
                    "DomainName": get("Site", "RegionalDomainName"),
                    "OriginAccessControlId": get("StaticSigning", "Id"),
                    "S3OriginConfig": {"OriginAccessIdentity": ""},
                },
                {
                    "Id": "audit",
                    "DomainName": {"Fn::Select": [2, {"Fn::Split": ["/", get("Endpoint", "FunctionUrl")]}]},
                    "OriginAccessControlId": get("Signing", "Id"),
                    "ConnectionAttempts": 1,
                    "ConnectionTimeout": 3,
                    "CustomOriginConfig": {
                        "OriginProtocolPolicy": "https-only",
                        "OriginSSLProtocols": ["TLSv1.2"],
                        "OriginReadTimeout": 22,
                    },
                },
            ],
            "DefaultCacheBehavior": {**shared, "TargetOriginId": "site", "AllowedMethods": ["GET", "HEAD"]},
            "CacheBehaviors": [
                {
                    **shared,
                    "TargetOriginId": "audit",
                    "PathPattern": "/guest/audit",
                    "OriginRequestPolicyId": ref("Forward"),
                    "AllowedMethods": ["GET", "HEAD", "OPTIONS", "PUT", "POST", "PATCH", "DELETE"],
                }
            ],
            "CustomErrorResponses": [
                {"ErrorCode": k, "ErrorCachingMinTTL": 0} for k in (400, 403, 404, 500, 502, 503, 504)
            ],
        },
    )
    arn = sub("arn:${AWS::Partition}:cloudfront::${AWS::AccountId}:distribution/${Edge}")
    r["ReadSite"] = resource(
        "S3::BucketPolicy",
        Bucket=ref("Site"),
        PolicyDocument={
            "Version": "2012-10-17",
            "Statement": [
                statement(
                    "s3:GetObject",
                    sub("${Site.Arn}/*"),
                    Principal={"Service": "cloudfront.amazonaws.com"},
                    Condition={"StringEquals": {"AWS:SourceArn": arn}},
                )
            ],
        },
    )
    for suffix, condition in (
        ("Url", {"FunctionUrlAuthType": "AWS_IAM"}),
        ("", {"InvokedViaFunctionUrl": True}),
    ):
        r["Access" + suffix] = resource(
            "Lambda::Permission",
            FunctionName=get("Admission"),
            Principal="cloudfront.amazonaws.com",
            Action="lambda:InvokeFunction" + suffix,
            SourceArn=arn,
            **condition,
        )
        r["Access" + suffix]["DependsOn"] = "Endpoint"
    return arn


def breaker(r, base, arn):
    r["EdgeRole"] = role([statement(["cloudfront:GetDistribution", "cloudfront:UpdateDistribution"], arn)])
    alarm = sub(
        "arn:${AWS::Partition}:cloudwatch:${AWS::Region}:${AWS::AccountId}:alarm:${AWS::StackName}-edge"
    )
    r["EdgeStop"] = function(
        "EdgeRole",
        {"ZipFile": (base / "edge_stop.py").read_text("utf8")},
        "index.handler",
        {"EDGE": ref("Edge"), "EDGE_ARN": arn, "STACK": ref("AWS::StackName"), "ALARM_ARN": alarm},
        20,
    )
    r["AllowAlarm"] = resource(
        "Lambda::Permission",
        FunctionName=get("EdgeStop"),
        Action="lambda:InvokeFunction",
        Principal="lambda.alarms.cloudwatch.amazonaws.com",
        SourceAccount=ref("AWS::AccountId"),
        SourceArn=alarm,
    )
    r["Traffic"] = resource(
        "CloudWatch::Alarm",
        AlarmName=sub("${AWS::StackName}-edge"),
        Namespace="AWS/CloudFront",
        MetricName="Requests",
        Dimensions=[{"Name": "DistributionId", "Value": ref("Edge")}, {"Name": "Region", "Value": "Global"}],
        Statistic="Sum",
        Period=300,
        Threshold=EDGE_LIMIT,
        EvaluationPeriods=1,
        ComparisonOperator="GreaterThanOrEqualToThreshold",
        TreatMissingData="notBreaching",
        ActionsEnabled=True,
        AlarmActions=[get("EdgeStop")],
    )
    r["Traffic"]["DependsOn"] = "AllowAlarm"


def build(root, end, proof, zone, archives):
    require(re.fullmatch("us-east-1[a-z]", zone), "Zona no revisada")
    doc = template(root, end, archives["Admission"])
    doc["Description"] = "Restricted disposable OAC test with isolated static engine"
    r = doc["Resources"]
    base = root / "guest_aws/perimeter"
    guest = TaggedLoader.read((root / "guest_aws/template.yaml").read_bytes())
    verify_guest(guest)
    source = long_form(guest["Resources"])
    for key in ("Network", "Closed", "Subnet", "WorkerRole"):
        r[key] = source[key]
    doc["Parameters"] = {"GuestZone": guest["Parameters"]["GuestZone"]}
    r["Rules"] = resource(
        "Lambda::LayerVersion",
        Content=archives["Rules"],
        LayerName=sub("${AWS::StackName}-rules"),
        CompatibleRuntimes=["python3.13"],
        CompatibleArchitectures=["arm64"],
    )
    props = r["Admission"]["Properties"]
    variables = props["Environment"]["Variables"]
    variables.pop("OAC_PRINCIPAL_ARN")
    variables.update(ARMED="false", DISTRIBUTION_ID="", WORKER=get("Worker"))
    props["Handler"] = "guest_aws.perimeter.witness.handler"
    r["Worker"] = function(
        "WorkerRole",
        archives["Worker"],
        "engine.handler",
        {"ARMED": "true", "END_UTC": variables["END_UTC"]},
        8,
    )
    r["Worker"]["Properties"].update(
        MemorySize=1024, Layers=[ref("Rules")], VpcConfig=source["Worker"]["Properties"]["VpcConfig"]
    )
    r["AdmissionRole"]["Properties"]["Policies"][0]["PolicyDocument"]["Statement"][1]["Resource"] = get(
        "Worker"
    )
    del r["Sink"], r["SinkRole"]
    r["Viewer"]["Properties"].update(
        AutoPublish=True,
        FunctionCode=restricted(root, end, proof),
        FunctionConfig={"Comment": "Restricted trial only", "Runtime": "cloudfront-js-2.0"},
    )
    arn = edge(r, root)
    breaker(r, base, arn)
    r["ClientRole"] = role([])
    r["Client"] = function(
        "ClientRole",
        {"ZipFile": (base / "remote.py").read_text("utf8")},
        "index.handler",
        {"TARGET": get("Edge", "DomainName")},
        28,
    )
    return doc
