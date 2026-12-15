"""Plantilla del ensayo privado. Sin distribución, URL, API, permisos de Bedrock ni datos reales."""

import io
import json
import zipfile
from datetime import datetime, timezone

from guest_policy import verify_foundation
from security_policy import TaggedLoader, ref, require, statement

FILES = ("admission/gate.py", "perimeter/entry.py", "perimeter/quota.py")
IDENTITY = "arn:aws:fixture:origin"
DISTRIBUTION = "D123"
THRESHOLD = 12  # Estímulo privado. No dimensiona ni autoriza la publicación.


def package(root):
    output = io.BytesIO()
    with zipfile.ZipFile(output, "w") as archive:
        for relative in FILES:
            path = root / "guest_aws" / relative
            require(path.resolve() == path, "Archivo redirigido")
            archive.writestr(
                zipfile.ZipInfo("guest_aws/" + relative),
                path.read_text("utf8").encode("utf8"),
            )
    return output.getvalue()


def get(key, attr="Arn"):
    return {"Fn::GetAtt": [key, attr]}


def sub(text):
    return {"Fn::Sub": text}


def long_form(data):
    if isinstance(data, list):
        return [long_form(x) for x in data]
    if not isinstance(data, dict):
        return data
    if set(data) == {"GetAtt"}:
        return get(*data["GetAtt"].split("."))
    if set(data) == {"Sub"}:
        return sub(data["Sub"])
    return {k: long_form(v) for k, v in data.items()}


def role(grants, scheduler=False):
    trust = {"Effect": "Allow", "Action": "sts:AssumeRole"}
    trust["Principal"] = {"Service": "scheduler.amazonaws.com" if scheduler else "lambda.amazonaws.com"}
    if scheduler:
        trust["Condition"] = {
            "StringEquals": {
                "aws:SourceAccount": ref("AWS::AccountId"),
                "aws:SourceArn": get("Timers"),
            }
        }
    props = {"AssumeRolePolicyDocument": {"Version": "2012-10-17", "Statement": [trust]}}
    if grants:
        props["Policies"] = [
            {
                "PolicyName": "GuestProbe",
                "PolicyDocument": {"Version": "2012-10-17", "Statement": grants},
            }
        ]
    return {"Type": "AWS::IAM::Role", "Properties": props}


def function(role_name, code, handler, variables, timeout):
    return {
        "Type": "AWS::Lambda::Function",
        "Properties": {
            "Architectures": ["arm64"],
            "Runtime": "python3.13",
            "Timeout": timeout,
            "MemorySize": 256,
            "Role": get(role_name),
            "Code": code,
            "Handler": handler,
            "Environment": {"Variables": {**variables, "ENABLE_BEDROCK": "false"}},
        },
    }


def template(root, end, code):
    base = root / "guest_aws/perimeter"
    foundation = TaggedLoader.read((base / "foundation.yaml").read_bytes())
    verify_foundation(foundation)
    doc = long_form(foundation)
    doc["Description"] = "Private guest rehearsal. Development function, synthetic events, no listener."
    r = doc["Resources"]
    utc = datetime.fromtimestamp(end, timezone.utc).strftime("%Y-%m-%dT%H:%M:%S")
    viewer = (base / "viewer.js").read_text("utf8")
    require(viewer.count("__END_EPOCH__") == 1, "Vencimiento de visor ausente")
    r["Viewer"] = {
        "Type": "AWS::CloudFront::Function",
        "Properties": {
            "Name": ref("AWS::StackName"),
            "AutoPublish": False,
            "FunctionConfig": {"Comment": "Private offline events", "Runtime": "cloudfront-js-2.0"},
            "FunctionCode": viewer.replace("__END_EPOCH__", str(end)),
        },
    }
    key = {"ForAllValues:StringEquals": {"dynamodb:LeadingKeys": ["daily"]}}
    r["SinkRole"] = role([])
    r["Sink"] = function(
        "SinkRole",
        {
            "ZipFile": """def handler(event, context):
    return [422, {}] if event == "{}" else [503, {}]
""",
        },
        "index.handler",
        {},
        2,
    )
    r["AdmissionRole"] = role(
        [
            statement(["dynamodb:GetItem", "dynamodb:UpdateItem"], get("Daily"), Condition=key),
            statement("lambda:InvokeFunction", get("Sink")),
        ]
    )
    r["Admission"] = function(
        "AdmissionRole",
        code,
        "guest_aws.perimeter.entry.handler",
        {
            "ARMED": "true",
            "END_UTC": utc,
            "OAC_PRINCIPAL_ARN": IDENTITY,
            "DISTRIBUTION_ID": DISTRIBUTION,
            "DAILY_TABLE": ref("Daily"),
            "WORKER": get("Sink"),
        },
        20,
    )
    # Sin dependencia circular. El permiso y la función conocen el ARN antes de crear la alarma.
    alarm_arn = sub(
        "arn:${AWS::Partition}:cloudwatch:${AWS::Region}:${AWS::AccountId}:alarm:${AWS::StackName}"
    )
    r["BreakerRole"] = role([statement("lambda:PutFunctionConcurrency", get("Admission"))])
    r["Breaker"] = function(
        "BreakerRole",
        {
            "ZipFile": (base / "circuit.py").read_text("utf8"),
        },
        "index.handler",
        {"ALARM_ARN": alarm_arn, "ADMISSION_ARN": get("Admission")},
        12,
    )
    r["Permit"] = {
        "Type": "AWS::Lambda::Permission",
        "Properties": {
            "Action": "lambda:InvokeFunction",
            "FunctionName": get("Breaker"),
            "Principal": "lambda.alarms.cloudwatch.amazonaws.com",
            "SourceAccount": ref("AWS::AccountId"),
            "SourceArn": alarm_arn,
        },
    }
    r["Alarm"] = {
        "Type": "AWS::CloudWatch::Alarm",
        "DependsOn": "Permit",
        "Properties": {
            "AlarmName": ref("AWS::StackName"),
            "Namespace": "AWS/Lambda",
            "MetricName": "Invocations",
            "Dimensions": [{"Name": "FunctionName", "Value": ref("Admission")}],
            "Period": 300,
            "Statistic": "Sum",
            "Threshold": THRESHOLD,
            "EvaluationPeriods": 1,
            "ComparisonOperator": "GreaterThanOrEqualToThreshold",
            "TreatMissingData": "notBreaching",
            "ActionsEnabled": True,
            "AlarmActions": [get("Breaker")],
        },
    }
    r["Timers"] = {"Type": "AWS::Scheduler::ScheduleGroup"}
    r["StopRole"] = role([statement("dynamodb:UpdateItem", get("Daily"), Condition=key)], scheduler=True)
    r["Stop"] = {
        "Type": "AWS::Scheduler::Schedule",
        "Properties": {
            "GroupName": ref("Timers"),
            "ScheduleExpression": f"at({utc})",
            "ScheduleExpressionTimezone": "UTC",
            "FlexibleTimeWindow": {"Mode": "OFF"},
            "Target": {
                "Arn": sub("arn:${AWS::Partition}:scheduler:::aws-sdk:dynamodb:updateItem"),
                "RoleArn": get("StopRole"),
                "RetryPolicy": {"MaximumRetryAttempts": 2, "MaximumEventAgeInSeconds": 120},
                "Input": sub(
                    json.dumps(
                        {
                            "TableName": "${Daily}",
                            "Key": {"id": {"S": "daily"}},
                            "UpdateExpression": "REMOVE #on",
                            "ConditionExpression": "attribute_exists(id)",
                            "ExpressionAttributeNames": {"#on": "enabled"},
                        }
                    )
                ),
            },
        },
    }
    return doc
