"""Historial por identidad autenticada. Los índices internos nunca forman parte de la respuesta."""

import os
from datetime import datetime, timezone
from decimal import Decimal
from functools import lru_cache

import boto3
import timing
from boto3.dynamodb.conditions import Key
from botocore.config import Config

RETENTION_SECONDS = 7 * 86400
HISTORY_FIELDS = (
    "audit_id",
    "timestamp",
    "filename",
    "iac_type",
    "risk_level",
    "overall_score",
    "pillar_scores",
    "estimated_monthly_cost_usd",
    "ai_summary",
    "findings_count",
)
STORAGE_CONFIG = Config(
    connect_timeout=timing.STORE_CONNECT, read_timeout=timing.STORE_READ, retries={"total_max_attempts": 1}
)


@lru_cache
def table(*, writing=False):
    # La consulta de historial no comparte el presupuesto de escritura del flujo.
    config = STORAGE_CONFIG if writing else STORAGE_CONFIG.merge(Config(connect_timeout=1, read_timeout=2))
    return boto3.resource("dynamodb", config=config).Table(os.environ["TABLE_NAME"])


def save(owner, now, result, *, deadline, context):
    item = {
        "owner": owner,
        "created": result["timestamp"] + "#" + result["audit_id"],
        "ttl": int(now.timestamp()) + RETENTION_SECONDS,
        **{
            field: result[field]
            for field in HISTORY_FIELDS
            if field not in {"findings_count", "estimated_monthly_cost_usd"}
        },
        "findings_count": len(result["static_findings"]),
        "estimated_monthly_cost_usd": {
            key: Decimal(str(value)) for key, value in result["estimated_monthly_cost_usd"].items()
        },
    }
    db = table(writing=True)
    if not timing.enough(deadline, context, timing.STORE_MS + timing.FINISH_MS):
        raise timing.OutOfTime
    db.put_item(Item=item, ConditionExpression="attribute_not_exists(audit_id)")


def recent(owner):
    # Excluir registros vencidos aunque DynamoDB todavía no haya ejecutado la eliminación TTL.
    now = int(datetime.now(timezone.utc).timestamp())
    cutoff = datetime.fromtimestamp(now - RETENTION_SECONDS + 1, timezone.utc).isoformat(
        timespec="microseconds"
    )
    response = table().query(
        KeyConditionExpression=Key("owner").eq(owner) & Key("created").gte(cutoff),
        ScanIndexForward=False,
        Limit=15,
        ConsistentRead=True,
    )
    items = []
    for item in response.get("Items", []):
        if item["owner"] == owner and item["ttl"] > now:
            items.append({field: item[field] for field in HISTORY_FIELDS})
    return {"audits": items, "count": len(items)}
