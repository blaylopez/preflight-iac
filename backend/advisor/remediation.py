"""Alternativa acotada para una contraseña literal de RDS ya enmascarada."""

import json
import re

import hcl2
import yaml
from hcl2.transformer import DictTransformer
from privacy import MASK
from scanner.rules import PARSE_ERRORS

PASSWORD_LINE = re.compile(rf'([ \t]*)password[ \t]*=[ \t]*"{MASK}"[ \t]*')


def managed_password(event):
    code = event["code"]
    if event["iac_type"] != "terraform" or MASK not in code:
        return ""
    try:
        doc = DictTransformer(with_meta=True).transform(hcl2.parses(code))
        lines = code.splitlines(keepends=True)
        for block in doc.get("resource", []):
            for db in block.get("aws_db_instance", {}).values():
                if db.get("password") != MASK or db.get("engine") not in ("mysql", "postgres"):
                    continue
                if db.keys() & {"replicate_source_db", "snapshot_identifier", "manage_master_user_password"}:
                    continue
                for index in range(db["__start_line__"] - 1, db["__end_line__"]):
                    match = PASSWORD_LINE.fullmatch(lines[index].rstrip("\r\n"))
                    if match:
                        lines[index] = match[1] + "manage_master_user_password = true\n"
        return "".join(lines) if MASK not in "".join(lines) else ""
    except PARSE_ERRORS:
        return ""


# Solo para propuestas del modelo. Las correcciones locales se generan por separado.
FIXES = {
    "aws_s3_bucket": {"acl": "private"},
    "aws_s3_bucket_acl": {"acl": "private"},
    "AWS::S3::Bucket": {"AccessControl": "Private"},
    "aws_s3_bucket_public_access_block": {
        "block_public_acls": True,
        "block_public_policy": True,
        "ignore_public_acls": True,
        "restrict_public_buckets": True,
    },
    "aws_db_instance": {"publicly_accessible": False, "storage_encrypted": True},
    "aws_rds_cluster": {"storage_encrypted": True},
    "AWS::RDS::DBInstance": {"PubliclyAccessible": False, "StorageEncrypted": True},
    "AWS::RDS::DBCluster": {"StorageEncrypted": True},
    "aws_cloudwatch_log_group": {"retention_in_days": 7},
    "AWS::Logs::LogGroup": {"RetentionInDays": 7},
}


def _properties(doc, terraform):
    if terraform:
        for block in doc["resource"]:
            for kind, names in block.items():
                for props in names.values():
                    yield kind, props
    else:
        for resource in doc["Resources"].values():
            yield resource["Type"], resource.get("Properties", {})


def permitted_model_edit(event, candidate):
    """Comparar también proveedores, módulos, salidas y atributos ajenos al cambio permitido."""
    terraform = event["iac_type"] == "terraform"

    # Ambas entradas pasaron por el escáner. Si hay intrínsecas YAML opacas, omitir la propuesta.
    def parse(source):
        return hcl2.transform(hcl2.parses(source)) if terraform else yaml.safe_load(source)

    try:
        before, after = parse(event["code"]), parse(candidate)
        for (kind, original), (_, proposed) in zip(
            _properties(before, terraform), _properties(after, terraform), strict=True
        ):
            for key, target in FIXES.get(kind, {}).items():
                if type(proposed.get(key)) is not type(target) or proposed[key] != target:
                    continue
                if key in ("RetentionInDays", "retention_in_days"):
                    eligible = key not in original
                elif key in ("acl", "AccessControl"):
                    eligible = original.get(key) in (
                        "public-read",
                        "public-read-write",
                        "PublicRead",
                        "PublicReadWrite",
                    )
                else:
                    eligible = original.get(key) is not target and type(original.get(key)) is bool
                if eligible:
                    original[key] = target
        # La comparación tipada evita considerar equivalentes true y 1.
        return json.dumps(before, sort_keys=True, allow_nan=False) == json.dumps(
            after, sort_keys=True, allow_nan=False
        )
    except PARSE_ERRORS:
        return False
