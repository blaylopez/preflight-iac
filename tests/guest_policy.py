"""Invariantes del ensayo previo a la publicación. No depender solo del lint de SAM."""

from security_policy import arn, ref, require, statement


def verify_guest(doc):
    r = doc["Resources"]
    types = {
        "Network": "EC2::VPC",
        "Subnet": "EC2::Subnet",
        "Closed": "EC2::SecurityGroup",
        "WorkerRole": "IAM::Role",
        "GateRole": "IAM::Role",
        "StopRole": "IAM::Role",
        "Worker": "Serverless::Function",
        "Gate": "Serverless::Function",
        "Rules": "Serverless::LayerVersion",
        "Quota": "DynamoDB::Table",
        "Gateway": "ApiGatewayV2::Api",
        "Stage": "ApiGatewayV2::Stage",
        "Route": "ApiGatewayV2::Route",
        "Integration": "ApiGatewayV2::Integration",
        "Invoke": "Lambda::Permission",
        "Timers": "Scheduler::ScheduleGroup",
        "Stop": "Scheduler::Schedule",
    }
    require(
        set(doc)
        == {"AWSTemplateFormatVersion", "Transform", "Description", "Parameters", "Conditions", "Resources"}
        and doc["Transform"] == "AWS::Serverless-2016-10-31"
        and set(doc["Parameters"]) == {"Armed", "EndUtc", "GuestZone"}
        and doc["Parameters"]["GuestZone"]["Type"] == "AWS::EC2::AvailabilityZone::Name"
        and "Default" not in doc["Parameters"]["GuestZone"]
        and doc["Parameters"]["Armed"]
        == {"Type": "String", "AllowedValues": ["false", "true"], "Default": "false"}
        and doc["Conditions"] == {"Active": {"Equals": [ref("Armed"), "true"]}}
        and {name: item["Type"] for name, item in r.items()} == {k: "AWS::" + v for k, v in types.items()},
        "Recursos o activación de invitados",
    )
    for name, item in r.items():
        expected = "Active" if name in {"Stage", "Invoke", "Timers", "Stop", "StopRole"} else None
        require(item.get("Condition") == expected, "Condición de " + name)
    p = {name: item.get("Properties", {}) for name, item in r.items()}
    require(
        p["Gateway"]
        == {
            "Name": ref("AWS::StackName"),
            "ProtocolType": "HTTP",
            "DisableExecuteApiEndpoint": {"If": ["Active", False, True]},
        }
        and p["Route"]
        == {
            "ApiId": ref("Gateway"),
            "RouteKey": "POST /guest/audit",
            "AuthorizationType": "AWS_IAM",
            "Target": {"Sub": "integrations/${Integration}"},
        }
        and p["Integration"]
        == {
            "ApiId": ref("Gateway"),
            "IntegrationType": "AWS_PROXY",
            "IntegrationUri": arn("Gate"),
            "PayloadFormatVersion": "2.0",
            "TimeoutInMillis": 21000,
        }
        and p["Invoke"]
        == {
            "Action": "lambda:InvokeFunction",
            "FunctionName": arn("Gate"),
            "Principal": "apigateway.amazonaws.com",
            "SourceAccount": ref("AWS::AccountId"),
            "SourceArn": {
                "Sub": "arn:${AWS::Partition}:execute-api:${AWS::Region}:${AWS::AccountId}:${Gateway}/demo/POST/guest/audit"
            },
        }
        and r["Stage"]["DependsOn"] == ["Route", "Stop", "Invoke"]
        and p["Stage"]
        == {
            "StageName": "demo",
            "AutoDeploy": True,
            "ApiId": ref("Gateway"),
            "DefaultRouteSettings": {"ThrottlingBurstLimit": 2, "ThrottlingRateLimit": 1},
        },
        "Entrada IAM, límites o dependencias",
    )
    require(
        p["Network"]["EnableDnsSupport"] is False
        and p["Subnet"]["MapPublicIpOnLaunch"] is False
        and p["Subnet"]["AvailabilityZone"] == ref("GuestZone")
        and p["Subnet"]["VpcId"] == ref("Network")
        and p["Closed"]["VpcId"] == ref("Network")
        and not p["Closed"].get("SecurityGroupIngress")
        and p["Closed"]["SecurityGroupEgress"] == [{"IpProtocol": "-1", "CidrIp": "127.0.0.1/32"}],
        "Aislamiento de red",
    )
    require(
        p["Quota"]["TimeToLiveSpecification"] == {"AttributeName": "expires", "Enabled": True}
        and p["Quota"]["OnDemandThroughput"] == {"MaxReadRequestUnits": 5, "MaxWriteRequestUnits": 20}
        and r["Quota"]["DeletionPolicy"] == r["Quota"]["UpdateReplacePolicy"] == "Delete"
        and p["Rules"]["ContentUri"] == "../backend/"
        and p["Rules"]["RetentionPolicy"] == "Delete",
        "Caducidad y capacidades",
    )
    env = {"ARMED": ref("Armed"), "END_UTC": ref("EndUtc")}
    for name, folder, handler, memory, timeout, variables in [
        (
            "Gate",
            "admission/",
            "gate.handler",
            256,
            20,
            {"TABLE": ref("Quota"), "WORKER": arn("Worker"), "API_ID": ref("Gateway")},
        ),
        ("Worker", "worker/", "engine.handler", 1024, 8, {"ENABLE_BEDROCK": "false"}),
    ]:
        extra = (
            {
                "Layers": [ref("Rules")],
                "VpcConfig": {
                    "SecurityGroupIds": [{"GetAtt": "Closed.GroupId"}],
                    "SubnetIds": [ref("Subnet")],
                },
            }
            if name == "Worker"
            else {}
        )
        require(
            p[name]
            == {
                "Runtime": "python3.13",
                "Architectures": ["arm64"],
                "CodeUri": folder,
                "Handler": handler,
                "Role": arn(name + "Role"),
                "MemorySize": memory,
                "Timeout": timeout,
                "Environment": {"Variables": {**env, **variables}},
                **extra,
            },
            "Configuración de " + name,
        )
    permissions = expected_permissions(
        arn("Quota"),
        arn("Worker"),
        ref("AWS::Region"),
        {"Sub": "arn:${AWS::Partition}:apigateway:${AWS::Region}::/apis/${Gateway}/stages/demo"},
    )
    for name, grants in permissions.items():
        role = p[name]
        trust = {
            "Effect": "Allow",
            "Principal": {"Service": "lambda.amazonaws.com"},
            "Action": "sts:AssumeRole",
        }
        if name == "StopRole":
            trust["Principal"]["Service"] = "scheduler.amazonaws.com"
            trust["Condition"] = {
                "StringEquals": {"aws:SourceAccount": ref("AWS::AccountId"), "aws:SourceArn": arn("Timers")}
            }
        require(
            set(role) == {"AssumeRolePolicyDocument", "Policies"}
            and role["AssumeRolePolicyDocument"]["Statement"] == [trust]
            and len(role["Policies"]) == 1
            and role["Policies"][0]["PolicyDocument"]["Statement"] == grants,
            "Permisos de " + name,
        )
    require(
        p["Stop"]
        == {
            "GroupName": ref("Timers"),
            "ScheduleExpression": {"Sub": "at(${EndUtc})"},
            "ScheduleExpressionTimezone": "UTC",
            "FlexibleTimeWindow": {"Mode": "OFF"},
            "Target": {
                "Arn": {"Sub": "arn:${AWS::Partition}:scheduler:::aws-sdk:apigatewayv2:deleteStage"},
                "RoleArn": arn("StopRole"),
                "Input": {"Sub": '{"ApiId":"${Gateway}","StageName":"demo"}'},
                "RetryPolicy": {"MaximumRetryAttempts": 2, "MaximumEventAgeInSeconds": 300},
            },
        },
        "Apagado de la etapa",
    )


def expected_permissions(quota, worker, region, stage):
    return {
        "GateRole": [
            statement(
                ["dynamodb:GetItem", "dynamodb:PutItem", "dynamodb:UpdateItem"],
                quota,
                Condition={"ForAllValues:StringEquals": {"dynamodb:LeadingKeys": ["window"]}},
            ),
            statement("lambda:InvokeFunction", worker),
        ],
        "WorkerRole": [
            statement(
                [
                    "ec2:" + action
                    for action in (
                        "CreateNetworkInterface",
                        "DescribeNetworkInterfaces",
                        "DescribeSubnets",
                        "DeleteNetworkInterface",
                        "AssignPrivateIpAddresses",
                        "UnassignPrivateIpAddresses",
                    )
                ],
                "*",
                Condition={"StringEquals": {"aws:RequestedRegion": region}},
            ),
            {
                "Effect": "Deny",
                "Action": "ec2:*",
                "Resource": "*",
                "Condition": {"Null": {"lambda:SourceFunctionArn": "false"}},
            },
        ],
        "StopRole": [statement("apigateway:DELETE", stage)],
    }


def verify_foundation(doc):
    """La preparación no debe poder abrir rutas, conceder permisos ni emitir una URL."""
    require(
        set(doc) == {"AWSTemplateFormatVersion", "Description", "Resources", "Outputs"}
        and set(doc["Resources"]) == {"Daily", "Signing", "Forward"}
        and doc["Outputs"]
        == {
            "Ledger": {"Value": ref("Daily")},
            "LedgerArn": {"Value": arn("Daily")},
            "OriginControl": {"Value": {"GetAtt": "Signing.Id"}},
            "RequestPolicy": {"Value": ref("Forward")},
        },
        "Recursos inesperados del perímetro",
    )
    items = doc["Resources"]
    require(
        items["Daily"]
        == {
            "Type": "AWS::DynamoDB::Table",
            "DeletionPolicy": "Delete",
            "UpdateReplacePolicy": "Delete",
            "Properties": {
                "AttributeDefinitions": [{"AttributeName": "id", "AttributeType": "S"}],
                "KeySchema": [{"AttributeName": "id", "KeyType": "HASH"}],
                "BillingMode": "PAY_PER_REQUEST",
                "OnDemandThroughput": {"MaxReadRequestUnits": 5, "MaxWriteRequestUnits": 20},
                "SSESpecification": {"SSEEnabled": True},
                "TimeToLiveSpecification": {"AttributeName": "expires", "Enabled": True},
            },
        },
        "Almacenamiento de cuota diaria",
    )
    require(
        items["Signing"]
        == {
            "Type": "AWS::CloudFront::OriginAccessControl",
            "Properties": {
                "OriginAccessControlConfig": {
                    "Name": {"Sub": "${AWS::StackName}-guest-sign"},
                    "OriginAccessControlOriginType": "lambda",
                    "SigningBehavior": "always",
                    "SigningProtocol": "sigv4",
                }
            },
        }
        and items["Forward"]
        == {
            "Type": "AWS::CloudFront::OriginRequestPolicy",
            "Properties": {
                "OriginRequestPolicyConfig": {
                    "Name": {"Sub": "${AWS::StackName}-guest-post"},
                    "CookiesConfig": {"CookieBehavior": "none"},
                    "QueryStringsConfig": {"QueryStringBehavior": "none"},
                    "HeadersConfig": {
                        "HeaderBehavior": "whitelist",
                        "Headers": [
                            "Content-Type",
                            "X-Preflight-Digest",
                            "X-Preflight",
                            "X-Preflight-Distribution",
                            "X-Preflight-Viewer",
                        ],
                    },
                }
            },
        },
        "Firma o reenvío del perímetro",
    )
