"""Validación local de la salida de Converse antes de calcular o guardar resultados."""

import json
import re

from privacy import MASK, redact

FIELDS = {
    "overall_score",
    "risk_level",
    "pillar_scores",
    "estimated_monthly_cost_usd",
    "ai_summary",
    "remediated_code",
    "mermaid_diagram",
}
# Controles no imprimibles, sustitutos sin pareja y marcas que alteran la dirección del texto.
HIDDEN = re.compile(
    r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f\u061c\u200b-\u200f\u202a-\u202e\u2066-\u2069\ud800-\udfff\ufeff]"
)
UNSAFE_SUMMARY = re.compile(
    r"</?[a-z][^>]*>|(?:https?://|javascript:|data:text/)|\b[\w.+-]+@[\w.-]+\.[a-z]{2,}|\b\d{12}\b",
    re.IGNORECASE,
)


def unique_fields(pairs):
    obj = dict(pairs)
    if len(obj) != len(pairs):
        raise ValueError("duplicate field")
    return obj


def invalid_constant(_):
    raise ValueError("numeric constant")


def read_response(response, pillars, risks):
    if response.get("stopReason") != "end_turn":
        raise ValueError("incomplete")
    message = response["output"]["message"]
    blocks = message["content"]
    if (
        message.get("role", "assistant") != "assistant"
        or not isinstance(blocks, list)
        or len(blocks) != 1
        or not isinstance(blocks[0], dict)
        or blocks[0].keys() != {"text"}
    ):
        raise ValueError("content")
    raw = blocks[0]["text"]
    if not isinstance(raw, str) or len(raw) > 65536:
        raise ValueError("response size")
    # Admitir un único bloque JSON completo, nunca texto antes o después del objeto.
    raw = raw.strip()
    fence = "\x60" * 3
    if raw.startswith(fence):
        if not raw.endswith(fence):
            raise ValueError("incomplete block")
        raw = raw[3:-3].strip()
        if raw[:4].lower() == "json":
            raw = raw[4:].lstrip()
    obj = json.loads(raw, object_pairs_hook=unique_fields, parse_constant=invalid_constant)
    if not isinstance(obj, dict) or obj.keys() != FIELDS:
        raise ValueError("fields")
    scores, costs = obj["pillar_scores"], obj["estimated_monthly_cost_usd"]
    if (
        not isinstance(scores, dict)
        or scores.keys() != set(pillars)
        or not isinstance(costs, dict)
        or costs.keys() != {"current", "optimized"}
        or obj["risk_level"] not in risks
        or any(type(n) is not int or not 0 <= n <= 100 for n in (obj["overall_score"], *scores.values()))
    ):
        raise ValueError("assessment")
    for key, limit in (("ai_summary", 1400), ("mermaid_diagram", 3500), ("remediated_code", 25000)):
        text = obj[key]
        if not isinstance(text, str) or len(text) > limit or HIDDEN.search(text):
            raise ValueError("text")
    summary = obj["ai_summary"].strip()
    if (
        not summary
        or summary.startswith("Solo análisis estático")
        or MASK in summary
        or UNSAFE_SUMMARY.search(summary)
        or redact(summary) != summary
    ):
        raise ValueError("summary")
    obj["ai_summary"] = summary
    return obj
