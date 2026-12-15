"""Revisión local adicional con el intérprete de SAM CLI, sin perfil ni llamadas al proveedor."""

import os
import sys
from copy import deepcopy
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.append(str(ROOT / "tests"))
from security_policy import FUNCTIONS, TaggedLoader, require, verify_template


def offline(event, args):
    if event.startswith(("socket.", "subprocess.", "os.system")):
        raise PermissionError("Solo transformación local")


class NoLookup:
    def load(self):
        return {}


def check_roles(source, transformed):
    original = source["Resources"]
    result = transformed["Resources"]
    require(source["Conditions"] == transformed["Conditions"], "Condiciones distintas")
    targets = {prefix + "Function" for prefix in FUNCTIONS} | {"AuditStateMachine"}
    roles = {key for key, item in result.items() if item["Type"] == "AWS::IAM::Role"}
    require(roles == {key + "Role" for key in targets}, "Roles inesperados")
    for name in targets:
        flow = name == "AuditStateMachine"
        role = name + "Role"
        props = result[role]["Properties"]
        service = "states.amazonaws.com" if flow else "lambda.amazonaws.com"
        principal = {"Action": ["sts:AssumeRole"], "Effect": "Allow", "Principal": {"Service": [service]}}
        managed = [] if flow else ["arn:aws:iam::aws:policy/service-role/AWSLambdaBasicExecutionRole"]
        docs = [p["PolicyDocument"] for p in props.get("Policies", [])]
        require(
            result[name]["Properties"]["RoleArn" if flow else "Role"] == {"Fn::GetAtt": [role, "Arn"]}
            and props["AssumeRolePolicyDocument"]["Statement"] == [principal]
            and props.get("ManagedPolicyArns", []) == managed
            and docs == original[name]["Properties"].get("Policies", []),
            "Revisar permisos transformados de " + name,
        )
    for kind in (
        "AWS::IAM::RolePolicy",
        "AWS::IAM::Policy",
        "AWS::Logs::LogGroup",
        "AWS::DynamoDB::Table",
        "AWS::S3::Bucket",
        "AWS::S3::BucketPolicy",
    ):
        before = {k: v for k, v in original.items() if v["Type"] == kind}
        after = {k: v for k, v in result.items() if v["Type"] == kind}
        require(before == after, "Revisar transformación de " + kind)


def main():
    sys.addaudithook(offline)
    os.environ.clear()
    os.environ.update(
        AWS_DEFAULT_REGION="us-east-1",
        AWS_CONFIG_FILE=os.devnull,
        AWS_SHARED_CREDENTIALS_FILE=os.devnull,
        AWS_EC2_METADATA_DISABLED="true",
    )
    from samtranslator.translator.transform import transform
    from samtranslator.yaml_helper import yaml_parse

    raw = (ROOT / "template.yaml").read_text("utf8")
    verify_template(TaggedLoader.read(raw))
    source = yaml_parse(raw)
    for setting in ("false", "true"):
        prepared = deepcopy(source)
        # Sustituir las referencias locales por ubicaciones ficticias sin subir artefactos.
        for resource in prepared["Resources"].values():
            props = resource["Properties"]
            if "CodeUri" in props:
                props["CodeUri"] = "s3://fixture-bucket/backend.zip"
            if "DefinitionUri" in props:
                props["DefinitionUri"] = "s3://fixture-bucket/flow.json"
        result = transform(prepared, {"EnableBedrock": setting}, NoLookup())
        check_roles(source, result)
    print("PREFLIGHT_TRANSFORM_OK")


if __name__ == "__main__":
    main()
