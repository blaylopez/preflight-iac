"""Cupo móvil compartido entre despliegues. El operador inicializa y habilita la fila."""

import hashlib
import json
import re
import secrets

from botocore.exceptions import ClientError

KEY = {"id": {"S": "daily"}}
DAY = 86_400_000
MINUTE = 60_000
LIMIT = 100
LEASE = 35_000


def initial_state():
    """Solo para provisionar una tabla nueva. Nunca reconstruir el saldo desde admisión."""
    return {
        **KEY,
        "enabled": {"BOOL": False},
        "revision": {"N": "0"},
        "lease": {"N": "0"},
        "record": {"S": '{"times":[],"recent":[],"salt":"","next":0}'},
    }


def advance(record, ip, now):
    """Milisegundos UTC. Las ventanas se conservan al cambiar de día o de función."""
    times, recent = record["times"], record["recent"]
    ready = record["next"]
    if (
        not isinstance(times, list)
        or len(times) > LIMIT
        or any(type(t) is not int or t <= 0 or t > now for t in times)
        or times != sorted(times)
        or type(ready) is not int
        or ready < 0
        or not isinstance(recent, list)
        or not all(re.fullmatch("[a-f0-9]{32}", h) for h in recent)
    ):
        raise ValueError
    if times:
        expected = sum(t > times[-1] - MINUTE for t in times)
        if len(recent) != expected or not re.fullmatch("[a-f0-9]{32}", record["salt"]) or ready <= times[-1]:
            raise ValueError
    elif recent or ready or record["salt"]:
        raise ValueError
    times = [t for t in times if t > now - DAY]
    # Un turno/segundo con ráfaga máxima de dos, además de la exclusión del motor.
    if len(times) >= LIMIT or now < ready - 1000:
        return None
    n = sum(t > now - MINUTE for t in times)
    recent = recent[-n:] if n else []
    salt = record["salt"] if recent else secrets.token_hex(16)
    origin = hashlib.blake2b(ip, key=bytes.fromhex(salt), digest_size=16).hexdigest()
    if recent.count(origin) >= 6:
        return None
    return {
        "times": [*times, now],
        "recent": [*recent, origin],
        "salt": salt,
        "next": max(ready, now) + 1000,
    }


def reserve(db, table, ip, now, *, keep_until=0):
    row = db.get_item(TableName=table, Key=KEY, ConsistentRead=True).get("Item")
    if not row or row.get("enabled") != {"BOOL": True}:
        raise PermissionError
    prior = int(row["revision"]["N"])
    lease = int(row["lease"]["N"])
    record = json.loads(row["record"]["S"])
    if prior < len(record["times"]) or bool(prior) != bool(record["times"]) or lease < 0:
        raise ValueError
    if prior:
        expires = int(row["expires"]["N"])
        if expires * 1000 < record["times"][-1] + DAY or now >= expires * 1000:
            raise PermissionError
    if lease > now:
        return None
    updated = advance(record, ip, now)
    if not updated:
        return None
    ticket = {"N": str(prior + 1)}
    try:
        db.update_item(
            TableName=table,
            Key=KEY,
            UpdateExpression="SET #record = :record, #rev = :ticket, #lease = :until, #ttl = :expires",
            ConditionExpression="#enabled = :on AND #rev = :prior AND #lease <= :now",
            ExpressionAttributeNames={
                "#record": "record",
                "#ttl": "expires",
                "#enabled": "enabled",
                "#rev": "revision",
                "#lease": "lease",
            },
            ExpressionAttributeValues={
                ":record": {"S": json.dumps(updated, separators=(",", ":"))},
                ":on": {"BOOL": True},
                ":prior": row["revision"],
                ":ticket": ticket,
                ":now": {"N": str(now)},
                ":until": {"N": str(now + LEASE)},
                # Conservar el contador entre visitas espaciadas. La ventana sigue siendo móvil.
                ":expires": {"N": str(max(now // 1000 + 25 * 3600, keep_until + 86400))},
            },
        )
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ConditionalCheckFailedException":
            return None
        raise
    return ticket


def release(db, table, ticket):
    db.update_item(
        TableName=table,
        Key=KEY,
        UpdateExpression="SET #lease = :zero",
        ConditionExpression="#rev = :ticket",
        ExpressionAttributeNames={"#lease": "lease", "#rev": "revision"},
        ExpressionAttributeValues={":ticket": ticket, ":zero": {"N": "0"}},
    )
