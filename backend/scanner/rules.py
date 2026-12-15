"""Controles estáticos por recurso. Nunca evalúa expresiones ni resuelve referencias."""

import json
import re

import hcl2
import yaml
from hcl2.parser import reconstruction_parser
from lark.exceptions import LarkError
from privacy import MASK, check_values
from scanner.catalog import RULES
from scanner.locations import hcl_locations, line_for, yaml_locations

# Preparar la gramática durante INIT sin escribir caché en /var/task (solo lectura).
reconstruction_parser()

PARSE_ERRORS = (
    LarkError,
    yaml.YAMLError,
    TypeError,
    ValueError,
    AttributeError,
    KeyError,
    IndexError,
    RecursionError,
    OverflowError,
)


class TemplateLoader(yaml.SafeLoader):
    @classmethod
    def read(cls, code, locations=None):
        """Leer un solo documento con las restricciones de este SafeLoader."""
        loader = cls(code)
        try:
            node = loader.get_single_node()
            if node is None:
                return None
            doc = loader.construct_document(node)
            if locations is not None:
                locations.extend(yaml_locations(node))
            return doc
        finally:
            loader.dispose()

    def compose_node(self, parent, index):
        if self.check_event(yaml.AliasEvent):
            raise ValueError("alias")
        return super().compose_node(parent, index)

    def construct_mapping(self, node, deep=False):
        result = super().construct_mapping(node, deep)
        if len(result) != len(node.value) or not all(isinstance(k, str) for k in result):
            raise ValueError("keys")
        return result


def intrinsic(loader, suffix, node):
    if isinstance(node, yaml.ScalarNode):
        return "!" + suffix
    if isinstance(node, yaml.SequenceNode):
        return loader.construct_sequence(node, deep=True)
    return loader.construct_mapping(node, deep=True)


TemplateLoader.add_multi_constructor("!", intrinsic)


def resources(code, kind, *, locations=None):
    if kind == "terraform":
        tree = hcl2.parses(code)
        doc = hcl2.transform(tree)
        if locations is not None:
            locations.extend(hcl_locations(tree))
        items = [
            (typ, name, props)
            for block in doc.get("resource", [])
            for typ, group in block.items()
            for name, props in group.items()
        ]
    else:
        doc = TemplateLoader.read(code, locations)
        defaults = doc.get("Globals", {}).get("Function", {})
        items = []
        for name, resource in doc["Resources"].items():
            typ = resource["Type"]
            props = resource.get("Properties", {})
            if typ == "AWS::Serverless::Function":
                props = {**defaults, **props}
            items.append((typ, name, props))
    check_values(doc)
    if (
        not items
        or len(items) > 200
        or any(not isinstance(t, str) or not isinstance(p, dict) for t, _, p in items)
    ):
        raise ValueError("resources")
    return items


def many(value):
    return value if isinstance(value, list) else [value]


def broad_path(obj, path):
    if isinstance(obj, str):
        if obj.split("/")[-1] == "AdministratorAccess":
            return path
        if obj.startswith("${jsonencode(") and obj.endswith(")}"):
            obj = obj[13:-2]
        if obj.startswith("{"):
            try:
                return broad_path(json.loads(obj), path)
            except ValueError:
                return None
    if isinstance(obj, dict) and obj.get("Effect", obj.get("effect")) == "Allow":
        key = "Action" if "Action" in obj else "actions"
        actions = obj.get(key, [])
        for i, action in enumerate(many(actions)):
            if isinstance(action, str) and (action == "*" or action.endswith(":*")):
                return (*path, key, i) if isinstance(actions, list) else (*path, key)
    if isinstance(obj, (list, dict)):
        for key, value in enumerate(obj) if isinstance(obj, list) else obj.items():
            match = broad_path(value, (*path, key))
            if match:
                return match
    return None


def run_static_scan(code, iac_type="terraform"):
    locations = []
    items = resources(code, iac_type, locations=locations)
    if len(locations) != len(items):
        locations = [{} for _ in items]  # No asociar por orden cuando hay ambigüedad.
    found = {}

    def add(rule, evidence, line):
        severity, pillar, title, recommendation = RULES[rule]
        found.setdefault(
            rule,
            {
                "rule_id": rule,
                "severity": severity,
                "pillar": pillar,
                "title": title,
                "evidence": evidence,
                "recommendation": recommendation,
                **({"line_number": line} if line else {}),
            },
        )

    if MASK in code:
        add("SEC-002", "Valor oculto antes de la auditoría", code.count("\n", 0, code.index(MASK)) + 1)
    encrypted = {
        p.get("bucket") for t, _, p in items if t == "aws_s3_bucket_server_side_encryption_configuration"
    }
    for (typ, name, p), lines in zip(items, locations, strict=True):
        evidence = f"{typ} · {name}"[:110]
        for key, value in p.items():
            if "polic" in key.lower() or key == "Statement":
                path = broad_path(value, (key,))
                if path:
                    add("SEC-001", evidence, line_for(lines, path))
                    break
        if typ in (
            "aws_security_group",
            "AWS::EC2::SecurityGroup",
            "aws_security_group_rule",
            "AWS::EC2::SecurityGroupIngress",
            "aws_vpc_security_group_ingress_rule",
        ):
            group = next((k for k in ("ingress", "SecurityGroupIngress") if k in p), None)
            ingress = p[group] if group else p
            for i, rule in enumerate(many(ingress)):
                if rule.get("type") == "egress":
                    continue
                for key in (
                    "CidrIp",
                    "CidrIpv6",
                    "cidr_blocks",
                    "ipv6_cidr_blocks",
                    "cidr_ipv4",
                    "cidr_ipv6",
                ):
                    for j, cidr in enumerate(many(rule.get(key))):
                        if cidr in ("0.0.0.0/0", "::/0"):
                            path = (group,) if group else ()
                            if isinstance(ingress, list):
                                path += (i,)
                            path += (key, j) if isinstance(rule[key], list) else (key,)
                            add("SEC-003", evidence, line_for(lines, path))
        if typ in (
            "aws_s3_bucket",
            "aws_s3_bucket_acl",
            "aws_s3_bucket_public_access_block",
            "AWS::S3::Bucket",
        ):
            block = p.get("PublicAccessBlockConfiguration", p)
            acl = "acl" if "acl" in p else "AccessControl"
            if p.get(acl) in (
                "public-read",
                "public-read-write",
                "PublicRead",
                "PublicReadWrite",
            ):
                add("SEC-004", evidence, line_for(lines, (acl,)))
            else:
                for k in (
                    "block_public_acls",
                    "block_public_policy",
                    "ignore_public_acls",
                    "restrict_public_buckets",
                    "BlockPublicAcls",
                    "BlockPublicPolicy",
                    "IgnorePublicAcls",
                    "RestrictPublicBuckets",
                ):
                    if block.get(k) is False:
                        path = (k,) if block is p else ("PublicAccessBlockConfiguration", k)
                        add("SEC-004", evidence, line_for(lines, path))
                        break
            if typ == "AWS::S3::Bucket" and not p.get("BucketEncryption"):
                add("SEC-005", evidence, line_for(lines, ("BucketEncryption",)))
            if (
                typ == "aws_s3_bucket"
                and not p.get("server_side_encryption_configuration")
                and not (
                    {f"${{aws_s3_bucket.{name}.id}}", f"${{aws_s3_bucket.{name}.bucket}}", p.get("bucket")}
                    - {None}
                )
                & encrypted
            ):
                add("SEC-005", evidence, line_for(lines, ("server_side_encryption_configuration",)))
        if typ in ("AWS::RDS::DBInstance", "AWS::RDS::DBCluster", "aws_db_instance", "aws_rds_cluster"):
            for terraform, aws, unsafe, control in (
                ("publicly_accessible", "PubliclyAccessible", True, "SEC-006"),
                ("storage_encrypted", "StorageEncrypted", False, "SEC-006"),
                ("multi_az", "MultiAZ", False, "REL-001"),
            ):
                key = terraform if terraform in p else aws
                if p.get(key) is unsafe:
                    add(control, evidence, line_for(lines, (key,)))
        if typ in ("aws_nat_gateway", "AWS::EC2::NatGateway"):
            add("FIN-001", evidence, line_for(lines, ()))
        size_key = next(
            (k for k in ("instance_class", "instance_type", "InstanceType", "DBInstanceClass") if k in p),
            None,
        )
        size = p.get(size_key, "")
        if re.fullmatch(r"(?:db\.)?[\w-]+\.(?:\d*xlarge|metal)", str(size)):
            add("FIN-002", evidence, line_for(lines, (size_key,)))
        if (
            typ in ("aws_dynamodb_table", "AWS::DynamoDB::Table")
            and p.get("billing_mode", p.get("BillingMode")) == "PROVISIONED"
        ):
            add(
                "FIN-003",
                evidence,
                line_for(lines, ("billing_mode" if "billing_mode" in p else "BillingMode",)),
            )
        if typ in ("aws_cloudwatch_log_group", "AWS::Logs::LogGroup") and not p.get(
            "retention_in_days", p.get("RetentionInDays")
        ):
            add(
                "FIN-004",
                evidence,
                line_for(lines, ("retention_in_days" if "retention_in_days" in p else "RetentionInDays",)),
            )
        if typ in (
            "aws_lambda_function",
            "AWS::Lambda::Function",
            "AWS::Serverless::Function",
        ) and "arm64" not in many(p.get("architectures", p.get("Architectures"))):
            add(
                "PERF-001",
                evidence,
                line_for(lines, ("architectures" if "architectures" in p else "Architectures",)),
            )
    return [found[k] for k in RULES if k in found]
