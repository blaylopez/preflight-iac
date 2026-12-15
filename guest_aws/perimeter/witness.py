"""Separar la sesión STS del principal de OAC. No reenviar eventos ni identificadores."""

import hashlib
import json
import os
import re

from ..admission import gate

ROLE = re.compile(
    r"(arn:aws:sts::[0-9]{12}:assumed-role/[a-zA-Z0-9_+=,.@-]{1,64})/([a-zA-Z0-9_+=,.@-]{2,64})"
)


def principal(event):
    iam = event["requestContext"]["authorizer"]["iam"]
    arn = iam["userArn"]
    if arn == "cloudfront.amazonaws.com":
        return arn
    match = ROLE.fullmatch(arn)
    if not match:
        raise ValueError
    # Se fija cuenta y nombre completo del rol. Si AWS entrega el ID inmutable,
    # fijarlo también para no aceptar un rol recreado con el mismo nombre.
    ids = set()
    for key in ("userId", "callerId"):
        value = iam.get(key) or ""
        if value.startswith("AROA"):
            role_id, _, session = value.partition(":")
            if not re.fullmatch("AROA[A-Z0-9]{12,32}", role_id) or (session and session != match[2]):
                raise ValueError
            ids.add(role_id)
    if len(ids) > 1:
        raise ValueError
    return match[1] + "|" + next(iter(ids), "")


def handler(event, context):
    try:
        if os.environ.get("ARMED") != "false" or event.get("body") != "{}":
            return gate.reply(403)
        iam = event["requestContext"]["authorizer"]["iam"] or {}
        arn = iam.get("userArn") or ""
        try:
            identity = principal(event)
            fingerprint = hashlib.sha256(identity.encode()).hexdigest()
            kind = (
                "service"
                if identity == "cloudfront.amazonaws.com"
                else "role-id"
                if "|AROA" in identity
                else "role"
            )
        except (ValueError, KeyError, TypeError, AttributeError):
            fingerprint = None
            kind = "other"
        return {
            **gate.reply(200),
            "body": json.dumps(
                {
                    "iam": bool(iam),
                    "kind": kind,
                    "identity": fingerprint,
                    "session": hashlib.sha256(arn.encode()).hexdigest(),
                    "distribution": event["headers"].get("x-preflight-distribution"),
                    "digest": event["headers"].get("x-preflight-digest") == hashlib.sha256(b"{}").hexdigest(),
                }
            ),
        }
    except (KeyError, AttributeError, TypeError):
        return gate.reply(403)
