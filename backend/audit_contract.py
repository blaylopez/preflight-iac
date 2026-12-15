"""Campos públicos del informe. El evento interno incluye también la plantilla y la identidad."""

import json

from privacy import reject_credentials
from scanner.catalog import RULES

MAX_ROWS = 24
REPORT_FIELDS = (
    "iac_type",
    "filename",
    "overall_score",
    "risk_level",
    "pillar_scores",
    "estimated_monthly_cost_usd",
    "static_findings",
    "ai_summary",
    "remediated_code",
    "mermaid_diagram",
)
RESPONSE_FIELDS = frozenset((*REPORT_FIELDS, "audit_id", "timestamp", "report_download_url", "audit_details"))


def _fields(obj, names):
    if not isinstance(obj, dict) or obj.keys() != set(names.split()):
        raise ValueError("unexpected fields")


def _strings(values):
    if not isinstance(values, list) or any(not isinstance(v, str) for v in values):
        raise ValueError("invalid list")


def check_details(data):
    """Cerrar también las estructuras anidadas antes de persistir o devolver una auditoría."""
    _fields(data, "analysis controls sources truncated unknown_citations prices proposal")
    if (
        data["analysis"] not in ("static", "nova")
        or data["controls"] != {key: rule[2] for key, rule in RULES.items()}
        or type(data["truncated"]) is not bool
        or type(data["unknown_citations"]) is not bool
        or not isinstance(data["sources"], list)
        or len(data["sources"]) > MAX_ROWS
        or (data["truncated"] and len(data["sources"]) != MAX_ROWS)
        or (data["analysis"] == "static" and data["unknown_citations"])
    ):
        raise ValueError("invalid details")
    for i, row in enumerate(data["sources"], 1):
        _fields(row, "id line resource detail cited")
        if (
            row["id"] != f"E{i}"
            or type(row["line"]) is not int
            or not 1 <= row["line"] <= 25000
            or type(row["cited"]) is not bool
            or (data["analysis"] == "static" and row["cited"])
        ):
            raise ValueError("invalid evidence")
        _strings([row["resource"], row["detail"]])
        if len(row["resource"]) > 64 or len(row["detail"]) > 256:
            raise ValueError("evidence too long")
    proposal = data["proposal"]
    if proposal is not None:
        _fields(proposal, "origin remaining")
        _strings(proposal["remaining"])
        remaining = proposal["remaining"]
        if (
            proposal["origin"] not in ("rules", "nova")
            or (proposal["origin"] == "nova" and data["analysis"] == "static")
            or set(remaining) - RULES.keys()
            or len(remaining) != len(set(remaining))
        ):
            raise ValueError("invalid proposal")
    prices = data["prices"]
    if prices is not None:
        _fields(prices, "region escenario publicaciones subtotal_usd partidas supuestos alcance")
        _strings([prices[k] for k in ("region", "escenario", "subtotal_usd", "alcance")])
        _strings(prices["publicaciones"])
        _strings(prices["supuestos"])
        if not isinstance(prices["partidas"], list) or not 1 <= len(prices["partidas"]) <= 24:
            raise ValueError("invalid prices")
        for item in prices["partidas"]:
            _fields(item, "sku servicio concepto unidad cantidad tarifa_usd usd")
            _strings(list(item.values()))
    reject_credentials(json.dumps(data, ensure_ascii=False))
