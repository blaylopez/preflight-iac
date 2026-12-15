"""Cambios SAM acotados a propiedades literales. No ejecutar ni resolver intrínsecas."""

import re

import yaml
from advisor.evidence import literal as _literal, mapping as _mapping
from privacy import MASK
from scanner.rules import PARSE_ERRORS, TemplateLoader

REVIEW = (
    "Propuesta SAM por reglas locales. Antes de aplicarla revisa permisos de negocio, "
    "dependencias ARM64, tráfico y requisitos de retención."
)


def _admin(node):
    if isinstance(node, yaml.SequenceNode) and node.tag == "tag:yaml.org,2002:seq" and len(node.value) == 1:
        node = node.value[0]
    return _literal(node) == "AdministratorAccess"


def _edits(kind, props, defaults, autoscaling):
    # Un valor None elimina la propiedad. No inventar permisos de aplicación.
    edits = {}
    if kind == "AWS::DynamoDB::Table":
        capacity = _mapping(props.get("ProvisionedThroughput"))
        if (
            _literal(props.get("BillingMode")) == "PROVISIONED"
            and not autoscaling
            and not props.keys() & {"GlobalSecondaryIndexes", "OnDemandThroughput"}
            and capacity.keys() == {"ReadCapacityUnits", "WriteCapacityUnits"}
            and all(n.tag == "tag:yaml.org,2002:int" for n in capacity.values())
        ):
            edits.update(BillingMode="PAY_PER_REQUEST", ProvisionedThroughput=None)
    if kind == "AWS::Logs::LogGroup" and "RetentionInDays" not in props:
        edits["RetentionInDays"] = "7"
    if kind == "AWS::Serverless::Function":
        effective = {**defaults, **props}
        if "Role" not in effective and "Policies" not in defaults and _admin(props.get("Policies")):
            edits["Policies"] = None
        if not effective.keys() & {"Architectures", "Layers", "ImageUri", "PackageType"} and re.fullmatch(
            r"python3\.\d+", _literal(effective.get("Runtime"))
        ):
            edits["Architectures"] = "[arm64]"
    return edits


def propose(event):
    """Partir de la entrada ya escaneada. Mantener etiquetas como !Ref sin evaluarlas."""
    code = event["code"]
    if event["iac_type"] != "sam" or not event["static_findings"] or MASK in code:
        return ""
    if code.lstrip().startswith("{"):
        return ""  # No convertir una plantilla JSON en YAML.
    try:
        root = yaml.compose(code, Loader=TemplateLoader)
        doc = _mapping(root)
        if _literal(doc.get("Transform")) != "AWS::Serverless-2016-10-31":
            return ""
        defaults = _mapping(_mapping(doc.get("Globals")).get("Function"))
        items = [_mapping(node) for node in _mapping(doc.get("Resources")).values()]
        autoscaling = any(
            _literal(item.get("Type")).startswith("AWS::ApplicationAutoScaling::") for item in items
        )
        changed = False
        for item in items:
            node = item.get("Properties")
            props = _mapping(node)
            if not props:
                continue
            edits = _edits(_literal(item.get("Type")), props, defaults, autoscaling)
            if not edits:
                continue
            changed = True
            node.value = [(k, v) for k, v in node.value if k.value not in edits]
            for key, value in edits.items():
                if value is not None:
                    node.value.append(
                        (yaml.compose(key, Loader=TemplateLoader), yaml.compose(value, Loader=TemplateLoader))
                    )
        return yaml.serialize(root, Dumper=yaml.SafeDumper, allow_unicode=True, width=120) if changed else ""
    except PARSE_ERRORS:
        return ""
