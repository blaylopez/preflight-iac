"""Referencias al texto saneado de SAM y CloudFormation. No evaluar intrínsecas."""

import re

import yaml
from audit_contract import MAX_ROWS
from privacy import ACCESS_ID, MASK
from scanner.rules import PARSE_ERRORS, TemplateLoader


def mapping(node):
    if not isinstance(node, yaml.MappingNode) or node.tag != "tag:yaml.org,2002:map":
        return {}
    return {key.value: value for key, value in node.value}


def literal(node):
    return node.value if isinstance(node, yaml.ScalarNode) and node.tag == "tag:yaml.org,2002:str" else ""


def _items(node):
    if isinstance(node, yaml.SequenceNode) and node.tag == "tag:yaml.org,2002:seq":
        return node.value
    return [] if node is None else [node]


def _value(node, choices=()):
    if node is None:
        return "ausente"
    if choices:
        if literal(node) in choices:
            return literal(node)
    elif node.tag == "tag:yaml.org,2002:int" and re.fullmatch(r"[1-9][0-9]{0,5}", node.value):
        return node.value
    return "indeterminado"


def _lifecycle(kind, props, resource):
    if kind == "AWS::Logs::LogGroup":
        days = props.get("RetentionInDays")
        yield days or resource, "RetentionInDays=" + _value(days)
    elif kind == "AWS::DynamoDB::Table":
        name = "TimeToLiveSpecification"
        ttl = props.get(name)
        fields = mapping(ttl)
        enabled = fields.get("Enabled")
        state = "indeterminado"
        if ttl is None or ("AttributeName" in fields and enabled is None):
            state = "ausente"
        elif (
            enabled and enabled.tag == "tag:yaml.org,2002:bool" and enabled.value.lower() in ("true", "false")
        ):
            state = enabled.value.lower()
        yield enabled or ttl or resource, f"{name}.Enabled={state}"
    elif kind == "AWS::S3::Bucket":
        config = props.get("LifecycleConfiguration")
        rules = mapping(config).get("Rules")
        if (
            not isinstance(rules, yaml.SequenceNode)
            or rules.tag != "tag:yaml.org,2002:seq"
            or not rules.value
        ):
            state = "ausente" if config is None else "indeterminado"
            yield config or resource, f"LifecycleConfiguration.Rules={state}"
            return
        for i, node in enumerate(rules.value):
            rule = mapping(node)
            if not rule:
                yield node, f"LifecycleConfiguration.Rules[{i}]=indeterminado"
                continue
            days = rule.get("ExpirationInDays")
            status = _value(rule.get("Status"), ("Enabled", "Disabled"))
            yield (
                days or node,
                f"LifecycleConfiguration.Rules[{i}] Status={status} ExpirationInDays={_value(days)}",
            )


def _effect(node):
    # Conservar ambas ramas en el orden declarado sin decidir cuál aplica.
    choices = ("Allow", "Deny")
    branches = node if node and node.tag == "!If" else mapping(node).get("Fn::If")
    if isinstance(branches, yaml.SequenceNode) and len(branches.value) == 3:
        _, yes, no = branches.value
        return f"Fn::If({_value(yes, choices)}, {_value(no, choices)})"
    return _value(node, choices)


def _condition(node):
    if node is None:
        return ""
    # Mostrar el predicado literal. No inferir el efecto ni la cobertura de la política.
    transport = mapping(mapping(node).get("Bool")).get("aws:SecureTransport")
    if transport is not None:
        state = _value(transport, ("true", "false"))
        return f" + Condition.Bool.aws:SecureTransport={state}"
    return " + Condition"


def _statements(props):
    # Solo documentos de política directos o en Policies. No buscar texto en Metadata ni etiquetas.
    for policy in [props, *(mapping(p) for p in _items(props.get("Policies")))]:
        document = mapping(policy["PolicyDocument"]) if "PolicyDocument" in policy else policy
        for node in _items(document.get("Statement")):
            stmt = mapping(node)
            if not stmt:
                continue
            effect = _effect(stmt.get("Effect"))
            actions = _items(stmt.get("Action"))
            action = f"Action({len(actions)})" if actions else "Action indeterminada"
            if "NotAction" in stmt:
                action = "NotAction"
            elif len(actions) == 1:
                text = literal(actions[0])
                if text == "*" or re.fullmatch(r"[a-z0-9-]{1,24}:(?:\*|[a-zA-Z]{1,40})", text):
                    action = text
            targets = _items(stmt.get("Resource"))
            scope = "NotResource" if "NotResource" in stmt else f"Resource({len(targets)})"
            if any(literal(t) == "*" for t in targets):
                scope = 'Resource="*"'
            condition = _condition(stmt.get("Condition"))
            yield node, f"Statement {effect} {action} {scope}{condition}"


def _rows(code):
    doc = mapping(yaml.compose(code, Loader=TemplateLoader))
    for name, node in mapping(doc.get("Resources")).items():
        resource = mapping(node)
        props = mapping(resource.get("Properties"))
        if (
            not re.fullmatch(r"[a-zA-Z][a-zA-Z0-9]{0,63}", name)
            or re.search(r"[0-9]{12}", name)
            or ACCESS_ID.search(name)
            or MASK in name
        ):
            name = "(identificador omitido)"
        kind = literal(resource.get("Type"))
        if "Properties" in resource and resource["Properties"].tag != "tag:yaml.org,2002:map":
            continue  # Un bloque dinámico no demuestra que falten propiedades.
        for source, text in _lifecycle(kind, props, node):
            yield f"L{source.start_mark.line + 1} {name} {text}"
        for source, text in _statements(props):
            yield f"L{source.start_mark.line + 1} {name} {text}"


def source_index(event):
    """Índice parcial acotado. Sin nombres físicos, valores libres, ARN ni cuerpos de políticas."""
    if event["iac_type"] not in ("sam", "cloudformation"):
        return {}
    rows = {}
    try:
        for i, row in enumerate(_rows(event["code"]), 1):
            if i > MAX_ROWS:
                rows["..."] = "Índice truncado"
                break
            rows[f"E{i}"] = row
    except PARSE_ERRORS:
        return {}
    return rows
