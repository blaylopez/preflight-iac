import logging
import math
import os
import re
from collections import Counter
from functools import lru_cache

import boto3
import timing
from advisor import sam
from advisor.evidence import source_index
from advisor.prompts import instructions, messages, review_only
from advisor.remediation import managed_password, permitted_model_edit
from advisor.response import HIDDEN, read_response
from botocore.config import Config
from botocore.exceptions import BotoCoreError, ClientError
from pricing import reference, with_services, workload
from privacy import MASK, redact, reject_credentials
from scanner.rules import PARSE_ERRORS, resources, run_static_scan

logger = logging.getLogger(__name__)

PILLARS = ("security", "cost_optimization", "reliability", "operational_excellence", "performance_efficiency")
RISKS = ("LOW", "MEDIUM", "HIGH", "CRITICAL")
NODE = r"[A-Za-z][A-Za-z0-9_]{0,29}(?:\[[\w .-]{1,48}\])?"
EDGE = re.compile(rf"({NODE})\s*-->\s*({NODE});?")


@lru_cache
def runtime():
    return boto3.client(
        "bedrock-runtime",
        config=Config(
            connect_timeout=timing.NOVA_CONNECT,
            read_timeout=timing.NOVA_READ,
            retries={"total_max_attempts": 1},
        ),
    )


def static_result(findings):
    scores = dict.fromkeys(PILLARS, 100)
    level = 0
    for finding in findings:
        rank = RISKS.index(finding["severity"])
        level = max(rank, level)
        key = finding["pillar"]
        scores[key] = max(0, scores[key] - (5, 12, 20, 35)[rank])
    return {
        "overall_score": min(round(sum(scores.values()) / len(scores)), (100, 79, 59, 34)[level]),
        "risk_level": RISKS[level],
        "pillar_scores": scores,
        "estimated_monthly_cost_usd": dict.fromkeys(("current", "optimized", "potential_savings"), 0.0),
        "ai_summary": "Solo análisis estático. Sin estimación de Nova ni correcciones.",
        "remediated_code": "",
        "mermaid_diagram": "",
    }


def diagram(value):
    if not isinstance(value, str) or len(value) > 3500 or HIDDEN.search(value):
        return ""
    try:
        reject_credentials(value)
    except (TypeError, ValueError):
        return ""
    lines = [line.strip() for line in value.splitlines() if line.strip()]
    if (
        not lines
        or lines[0].removesuffix(";") not in ("graph TD", "flowchart TD")
        or not 2 <= len(lines) <= 16
    ):
        return ""
    nodes = set()
    for line in lines[1:]:
        match = EDGE.fullmatch(line)
        if not match:
            return ""
        nodes.update(node.split("[")[0] for node in match.groups())
    return "\n".join(lines) if len(nodes) <= 10 else ""


def inventory(event):
    """Agrupar tipos declarados sin inferir conectividad ni exponer nombres físicos."""
    try:
        types = Counter(t for t, _, _ in resources(event["code"], event["iac_type"]))
    except PARSE_ERRORS:
        return ""
    lines = ["graph TD"]
    for index, (kind, count) in enumerate(types.most_common(8)):
        label = kind.removeprefix("AWS::").removeprefix("aws_").replace("::", " ").replace("_", " ")
        label = re.sub(r"[^\w .-]", "", label)[:40].strip() or "Recurso"
        lines.append(f"Inventory[Recursos declarados] --> Type{index}[{count} x {label}]")
    if len(types) > 8:
        rest = sum(types.values()) - sum(n for _, n in types.most_common(8))
        lines.append(f"Inventory --> More[{rest} x otros recursos]")
    return diagram("\n".join(lines))


def number(value, limit):
    if type(value) not in (float, int) or not math.isfinite(value) or not 0 <= value <= limit:
        raise ValueError("range")
    return value


def checked_code(candidate, event, *, remaining=None):
    if (
        not isinstance(candidate, str)
        or not candidate
        or not event["static_findings"]
        or candidate.strip() == event["code"].strip()
    ):
        return ""
    try:
        if len(candidate) > 25000 or redact(candidate) != candidate or MASK in candidate:
            return ""
        kind = event["iac_type"]
        before = Counter((t, n) for t, n, _ in resources(event["code"], kind))
        after = Counter((t, n) for t, n, _ in resources(candidate, kind))
        old = {f["rule_id"] for f in event["static_findings"]}
        new = {f["rule_id"] for f in run_static_scan(candidate, kind)}
        if before == after and new < old:
            if remaining is not None:
                remaining.extend(sorted(new))
            return candidate
    except PARSE_ERRORS:
        return ""
    return ""


def normalize(response, event, fallback):
    obj = read_response(response, PILLARS, RISKS)
    summary = obj["ai_summary"]
    rank = max(RISKS.index(obj["risk_level"].upper()), RISKS.index(fallback["risk_level"]))
    costs = obj["estimated_monthly_cost_usd"]
    current, optimized = (round(number(costs[k], 1e9), 2) for k in ("current", "optimized"))
    remaining = []
    candidate = "" if review_only(event) else checked_code(obj["remediated_code"], event, remaining=remaining)
    if candidate and not permitted_model_edit(event, candidate):
        candidate = ""
    if candidate:
        summary += " Propuesta parcial para revisión manual antes de desplegar."
    graph = diagram(obj["mermaid_diagram"])
    # El rótulo de inventario se reserva para los datos generados por el escáner.
    if "Inventory[Recursos declarados]" in graph:
        graph = ""
    return {
        "risk_level": RISKS[rank],
        "overall_score": min(round(number(obj["overall_score"], 100)), (100, 79, 59, 34)[rank]),
        "pillar_scores": {k: round(number(obj["pillar_scores"][k], 100)) for k in PILLARS},
        "estimated_monthly_cost_usd": {
            "current": current,
            "optimized": optimized,
            "potential_savings": max(0, round(current - optimized, 2)),
        },
        "ai_summary": summary + " " + workload(),
        "remediated_code": candidate,
        "_analysis": "nova",
        "_proposal": {"origin": "nova", "remaining": remaining} if candidate else None,
        "mermaid_diagram": graph,
    }


def finish(event, result, prices=None, index=None):
    if event["static_findings"] and not result["remediated_code"]:
        is_sam = event["iac_type"] == "sam"
        remaining = []
        proposal = checked_code(
            sam.propose(event) if is_sam else managed_password(event), event, remaining=remaining
        )
        if proposal:
            result["remediated_code"] = proposal
            result["_proposal"] = {"origin": "rules", "remaining": remaining}
            if result["ai_summary"].startswith("Solo análisis estático"):
                result["ai_summary"] = "Solo análisis estático. Sin estimación de Nova."
            result["ai_summary"] += " " + (
                sam.REVIEW
                if is_sam
                else "Regla local de RDS. Solo se propone pasar a contraseña administrada."
            )
        elif not result["ai_summary"].startswith("Solo análisis estático"):
            result["ai_summary"] += " No hay propuesta de código validada. Revisa los hallazgos."
    if "manage_master_user_password" in result["remediated_code"]:
        result["ai_summary"] += " Revisa los costos de Secrets Manager antes de aplicar."
    if not result["mermaid_diagram"]:
        result["mermaid_diagram"] = inventory(event)
    if prices:
        result["ai_summary"] += (
            f" AWS Price List ({prices['region']}) · Subtotal mensual parcial de la plantilla original "
            f"USD {prices['subtotal_usd']}. Consulta las partidas y exclusiones en el reporte."
        )
    return {
        **event,
        "_analysis": "static",
        "_proposal": None,
        **result,
        "_price_reference": with_services(prices),
        "_source_index": index,
    }


def lambda_handler(event, context):
    fallback = static_result(event["static_findings"])
    prices = reference(event)
    index = source_index(event)
    if os.getenv("ENABLE_BEDROCK") != "true" or len(event["code"]) > 12000:
        return finish(event, fallback, prices, index)
    try:
        if redact(event["code"]) != event["code"]:
            raise ValueError("redaction")
        deadline = event.get("_deadline_ms")
        if not timing.enough(deadline, context, timing.NOVA_MS, timing.REPORT_MS):
            logger.warning("Respaldo estático por tiempo antes de preparar la inferencia")
            return finish(event, fallback, prices, index)
        bedrock = runtime()
        system = instructions(event)
        content = messages(event, prices, index)
        # La inicialización del SDK y el índice también consumen tiempo de la función.
        if not timing.enough(deadline, context, timing.NOVA_MS, timing.REPORT_MS):
            logger.warning("Respaldo estático por tiempo antes de invocar")
            return finish(event, fallback, prices, index)
        response = bedrock.converse(
            modelId=os.environ["BEDROCK_MODEL_ID"],
            system=[{"text": system}],
            messages=content,
            inferenceConfig={
                "temperature": 0.1,
                "maxTokens": 650 if review_only(event) else 2000,
            },
        )
        # Medir también respuestas descartadas. Nunca registrar el contenido del modelo.
        usage = response.get("usage")
        if isinstance(usage, dict):
            counters = {
                field: usage.get(key)
                for field, key in (("input_tokens", "inputTokens"), ("output_tokens", "outputTokens"))
            }
            if all(type(value) is int and value >= 0 for value in counters.values()):
                logger.info("Consumo de inferencia", extra=counters)
        reason = response.get("stopReason")
        if reason != "end_turn":
            known = ("max_tokens", "content_filtered", "guardrail_intervened", "stop_sequence", "tool_use")
            logger.warning("Respuesta incompleta: %s", reason if reason in known else "other")
        result = normalize(response, event, fallback)
        logger.info("Análisis IA completado")
    except (
        ClientError,
        BotoCoreError,
        ValueError,
        TypeError,
        KeyError,
        IndexError,
        AttributeError,
        OverflowError,
        RecursionError,
    ) as error:
        logger.warning("Respaldo estático: %s", type(error).__name__)
        result = fallback
    return finish(event, result, prices, index)
