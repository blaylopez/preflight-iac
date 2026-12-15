"""Protección preventiva de patrones conocidos. No admite credenciales reales."""

import re

MASK = "PREFLIGHT_REDACTED"
SUFFIX = (
    r"(?:password|passwd|secret(?:_?access)?_?key|api_?key|access_?key(?:_?id)?|"
    r"secret(?:string)?|token|private_?key|client_?secret)"
)
SENSITIVE = re.compile(SUFFIX + "$", re.IGNORECASE)
ASSIGNMENT = re.compile(
    rf"""(?<![\w.-])(?P<key>["']?[\w.-]{{0,120}}{SUFFIX}["']?[ \t]*[:=][ \t]*)"""
    r"""(?P<value>"(?:[^"\\\n]|\\.)*"|'(?:[^'\n]|'')*'|[^\s,}\]#]+)""",
    re.IGNORECASE,
)
ACCESS_ID = re.compile(r"\b(?:AKIA|ASIA)[A-Z0-9]{16}\b")
REFERENCE = re.compile(r"(?:!Ref|(?:var|local)\.[\w-]+|\$\{(?:var|local)\.[\w-]+\})$")


# Rechazar el documento completo cuando delimitar la credencial no es fiable.
CREDENTIAL = re.compile(
    r"-----BEGIN [\w ]*PRIVATE KEY-----"
    r"|\bBearer[ \t]+[a-z0-9._~+/-]+"
    r"""|\bAuthorization["']?[ \t]*[:=][ \t]*["']?Basic[ \t]+[a-z0-9+/]+"""
    r"|\beyJ[\w-]+\.[\w-]+\.[\w-]+"
    r"|\bX-Amz-Signature(?:=|%3d)"
    r"""|://[^\s/:@?#"']+:[^\s/@?#"']+@""",
    re.IGNORECASE,
)


def reject_credentials(text):
    if CREDENTIAL.search(text) or ACCESS_ID.search(text):
        raise ValueError("credential")


def sensitive(key):
    return SENSITIVE.search(key) and key.lower().replace("_", "") not in (
        "managemasteruserpassword",
        "nopassword",
    )


def cognito_setting(name, value):
    # Permitir únicamente booleanos y unidades literales, nunca un token arbitrario.
    if name == "GenerateSecret":
        return str(value).lower() in ("true", "false")
    return name in ("AccessToken", "IdToken", "RefreshToken") and value in (
        "seconds",
        "minutes",
        "hours",
        "days",
    )


def redact(code):
    if CREDENTIAL.search(code):
        raise ValueError("credential")

    def replace(match):
        key, value = match.groups()
        name = key.rstrip(" \t:=").strip("\"'")
        if not sensitive(name) or REFERENCE.fullmatch(value.strip("\"'")):
            return match.group()
        if value.startswith(("|", ">", "<", "!", "{", "[")) or (
            value[0] in "\"'" and (len(value) < 2 or value[-1] != value[0])
        ):
            raise ValueError("unsupported secret")
        tail = code[match.end() :]
        if (value[0] not in "\"'" and tail.startswith("#")) or not re.match(
            r"[ \t]*(?:$|[\r\n,#}\]]|//)", tail
        ):
            raise ValueError("ambiguous secret")
        if cognito_setting(name, value):
            return match.group()
        return key + '"' + MASK + '"'

    return ACCESS_ID.sub(MASK, ASSIGNMENT.sub(replace, code))


def check_values(node):
    """Rechazar claves sensibles que aparezcan al decodificar JSON, YAML o HCL."""
    if isinstance(node, dict):
        for key, value in node.items():
            reject_credentials(key)
            if (
                sensitive(key)
                and not cognito_setting(key, value)
                and value != MASK
                and not REFERENCE.fullmatch(str(value))
            ):
                raise ValueError("unmasked value")
            check_values(value)
    elif isinstance(node, list):
        for item in node:
            check_values(item)
    elif isinstance(node, str):
        reject_credentials(node)
