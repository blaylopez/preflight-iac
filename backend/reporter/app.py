import logging
import os
import re
import uuid
from datetime import datetime, timezone
from decimal import Decimal
from functools import lru_cache

import boto3
import history
import timing
from audit_contract import REPORT_FIELDS, check_details
from botocore.config import Config
from botocore.exceptions import BotoCoreError, ClientError
from privacy import reject_credentials
from scanner.catalog import RULES

logger = logging.getLogger(__name__)
PILLARS = {
    "security": "Seguridad",
    "cost_optimization": "Optimización de costos",
    "reliability": "Confiabilidad",
    "operational_excellence": "Excelencia operativa",
    "performance_efficiency": "Eficiencia del rendimiento",
}


@lru_cache
def storage():
    config = history.STORAGE_CONFIG.merge(
        Config(signature_version="s3v4", s3={"addressing_style": "virtual"})
    )
    return boto3.client("s3", config=config)


def block(value, lang="text"):
    # El texto del modelo y los nombres de recursos pueden contener Markdown o HTML.
    longest = max((len(run) for run in re.findall(r"`+", value)), default=0)
    fence = "`" * max(3, longest + 1)
    return f"{fence}{lang}\n{value}\n{fence}"


def cited_entries(summary, index):
    """Aceptar [E1], (E1, E2-E4) y referencias sueltas. Nunca expandir rangos sin límite."""
    matched = set()
    unknown = False
    for start, end in re.findall(r"\bE([0-9]+)\b(?:\s*[-–]\s*E([0-9]+)\b)?", summary):
        first, last = f"E{start}", f"E{end or start}"
        if first not in index or last not in index or int(start) > int(end or start):
            unknown = True
            continue
        matched.update(
            key for key in index if key.startswith("E") and int(start) <= int(key[1:]) <= int(end or start)
        )
    return [key for key in index if key in matched], unknown


def audit_details(event):
    """Proyectar el índice saneado que recibió el asesor. Nunca interpretar el Markdown o la prosa de IA."""
    index = event.get("_source_index") or {}
    analysis = event["_analysis"]
    cited, unknown = cited_entries(event["ai_summary"], index) if analysis == "nova" else ([], False)
    sources = []
    # Un objeto JSON puede llegar reordenado, por ejemplo E1, E10, E2.
    for i in range(1, len(index.keys() - {"..."}) + 1):
        key = f"E{i}"
        entry = index[key]
        match = re.fullmatch(
            r"L([1-9]\d{0,4}) ([A-Za-z][A-Za-z0-9]{0,63}|\(identificador omitido\)) (.{1,256})", entry
        )
        if not match:
            raise ValueError("source index")
        line, resource, detail = match.groups()
        sources.append(
            {"id": key, "line": int(line), "resource": resource, "detail": detail, "cited": key in cited}
        )
    data = {
        "analysis": analysis,
        "controls": {key: rule[2] for key, rule in RULES.items()},
        "sources": sources,
        "truncated": "..." in index,
        "unknown_citations": unknown,
        "prices": event.get("_price_reference"),
        "proposal": event["_proposal"],
    }
    check_details(data)
    proposal = data["proposal"]
    initial = {f["rule_id"] for f in event["static_findings"]}
    if (
        (analysis == "static") != event["ai_summary"].startswith("Solo análisis estático")
        or bool(proposal) != bool(event["remediated_code"])
        or (proposal and not set(proposal["remaining"]) < initial)
        or not initial <= RULES.keys()
    ):
        raise ValueError("inconsistent audit")
    return data


def source_notes(details):
    rows = details["sources"]
    notes = []
    if rows:
        notes.extend(
            [
                "",
                "## Permisos y retención en la plantilla",
                "",
                "Índice parcial de la entrada saneada. L indica la línea del valor o el inicio del bloque. "
                "Los números entre paréntesis cuentan elementos declarados. Revisa las condiciones, "
                "las referencias dinámicas, los filtros de S3 y los roles generados antes de concluir.",
                "",
                block("\n".join(f"[{r['id']}] L{r['line']} {r['resource']} {r['detail']}" for r in rows)),
            ]
        )
        if details["truncated"]:
            notes.extend(["", f"Índice truncado a las primeras {len(rows)} entradas."])
        if details["analysis"] == "nova":
            cited = [r["id"] for r in rows if r["cited"]]
            if cited:
                notes.extend(
                    [
                        "",
                        "Referencias del resumen presentes en el índice: "
                        + ", ".join(cited)
                        + ". Comprueba que respalden cada afirmación.",
                    ]
                )
            else:
                notes.extend(
                    ["", "El resumen de Nova no cita entradas reconocidas del índice. Revisar manualmente."]
                )
    if details["unknown_citations"]:
        notes.extend(["", "El resumen contiene referencias fuera del índice. No están verificadas."])
    return notes


def control_notes(findings, details):
    active = {f["rule_id"] for f in findings}
    controls = details["controls"]
    proposal = details["proposal"]
    lines = [
        "",
        "## Controles estáticos",
        "",
        f"Original · {len(active)} de {len(controls)} controles activados.",
        "Cada regla cuenta una sola vez. Una regla sin activar puede no aplicar o no detectar el riesgo.",
        "",
    ]
    header = "| Regla | Control | Original |"
    separator = "| :--- | :--- | :--- |"
    if proposal:
        header += " Propuesta |"
        separator += " :--- |"
    lines.extend([header, separator])
    for key, title in controls.items():
        status = "Activado" if key in active else "Sin activar"
        row = f"| {key} | {title} | {status} |"
        if proposal:
            row += " Persiste |" if key in proposal["remaining"] else " Sin activar |"
        lines.append(row)
    return lines


def markdown(data, details):
    findings = data["static_findings"]
    prices = details["prices"]
    static = details["analysis"] == "static"
    lines = [
        "# PreFlight IaC · Auditoría de infraestructura",
        "",
        f"**{data['filename']}** · {data['iac_type']} · {data['timestamp']} (UTC)",
        "",
        f"Identificador `{data['audit_id']}`",
        "",
        f"**Puntaje {data['overall_score']}/100** · Riesgo **{data['risk_level']}**",
        "",
        "Análisis estático con reglas locales." if static else "Análisis estático y evaluación de Nova.",
        "",
        "## Resumen ejecutivo",
        "",
        block(data["ai_summary"]),
        "",
        "## AWS Well-Architected",
        "",
        "| Pilar | Puntaje / 100 |",
        "| :--- | ---: |",
        *(f"| {label} | {data['pillar_scores'][key]} |" for key, label in PILLARS.items()),
        "",
        "## Estimación mensual en USD",
        "",
    ]
    cost = data["estimated_monthly_cost_usd"]
    if static:
        lines.append("Sin estimación de Nova." if prices else "Sin estimación de costos.")
    else:
        lines.extend(
            [
                "| Actual | Optimizado | Ahorro potencial |",
                "| ---: | ---: | ---: |",
                f"| {cost['current']:.2f} | {cost['optimized']:.2f} | {cost['potential_savings']:.2f} |",
                "",
                "Proyección de Nova Lite. Consulta los supuestos del resumen y verifica los precios antes de desplegar.",
            ]
        )
    lines.extend(["", "## Referencia parcial de AWS Price List", ""])
    if prices:
        lines.extend(
            [
                f"Región {prices['region']} · USD mensuales para la plantilla original. {prices['alcance']}",
                "",
                "| Servicio | Concepto | SKU | Cantidad | Unidad | USD por unidad | USD |",
                "| :--- | :--- | :--- | ---: | :--- | ---: | ---: |",
                *(
                    f"| {r['servicio']} | {r['concepto']} | {r['sku']} | {r['cantidad']} | {r['unidad']} | {r['tarifa_usd']} | {r['usd']} |"
                    for r in sorted(prices["partidas"], key=lambda item: Decimal(item["usd"]), reverse=True)
                ),
                "",
                f"**Subtotal parcial USD {prices['subtotal_usd']}**",
                "",
                "El subtotal se redondea al final. No representa un cargo en tu cuenta.",
                "",
                "Catálogos publicados en " + ", ".join(prices["publicaciones"]) + ".",
                prices["escenario"],
                *("- " + note for note in prices["supuestos"]),
            ]
        )
    else:
        lines.append("Sin referencia de lista para esta región o estos recursos. El costo se desconoce.")
    lines.extend(control_notes(findings, details))
    lines.extend(source_notes(details))
    lines.extend(["", f"## Hallazgos estáticos ({len(findings)})", ""])
    if not findings:
        lines.append("Ninguno de los 12 controles se activó. Esto no certifica la seguridad de la plantilla.")
    for finding in findings:
        line = finding.get("line_number")
        lines.extend(
            [
                f"### {finding['rule_id']} · {finding['severity']} · {finding['title']}",
                "",
                f"Pilar de {PILLARS[finding['pillar']].lower()}. {finding['recommendation']}",
                "",
                *([f"Línea {line} de la entrada original.", ""] if type(line) is int and line > 0 else []),
                block(finding["evidence"]),
                "",
            ]
        )
    if data["mermaid_diagram"]:
        lines.extend(["", "## Arquitectura propuesta", "", block(data["mermaid_diagram"], "mermaid")])
    proposal = details["proposal"]
    if proposal:
        origin = "Nova" if proposal["origin"] == "nova" else "reglas locales"
        remaining = proposal["remaining"]
        lang = "hcl" if data["iac_type"] == "terraform" else "yaml"
        lines.extend(
            [
                "",
                "## Propuesta de corrección",
                "",
                f"Cambio parcial propuesto por {origin}. Controles activos de {len(findings)} a {len(remaining)}.",
                "Persisten " + ", ".join(remaining) + "."
                if remaining
                else "Sin activaciones en el segundo escaneo.",
                "La puntuación corresponde al original. Revisa los cambios y los riesgos pendientes antes de aplicar.",
                "",
                block(data["remediated_code"], lang),
            ]
        )
    return "\n".join(lines) + "\n"


def persist(owner, now, result, details, *, deadline, context):
    if not re.fullmatch(r"[0-9a-f]{64}", owner):
        raise ValueError("Identidad inválida")
    report = markdown(result, details)
    reject_credentials(report)
    bucket = os.environ["REPORTS_BUCKET"]
    key = f"reports/{owner}/{result['audit_id']}.md"
    s3 = storage()
    url = s3.generate_presigned_url("get_object", Params={"Bucket": bucket, "Key": key}, ExpiresIn=3600)
    if not timing.enough(deadline, context, 2 * timing.STORE_MS + timing.FINISH_MS):
        raise timing.OutOfTime
    s3.put_object(
        Bucket=bucket,
        Key=key,
        Body=report.encode("utf-8"),
        ContentType="text/markdown; charset=utf-8",
        ContentDisposition=f'attachment; filename="preflight-{result["audit_id"]}.md"',
        CacheControl="private, no-store",
        ServerSideEncryption="AES256",
    )
    try:
        history.save(owner, now, result, deadline=deadline, context=context)
    except (timing.OutOfTime, ClientError) as error:
        # La falta de tiempo previa al envío y el rechazo explícito no son escrituras ambiguas.
        rejected = (
            isinstance(error, timing.OutOfTime)
            or error.response.get("ResponseMetadata", {}).get("HTTPStatusCode") == 400
        )
        if rejected and timing.enough(deadline, context, timing.STORE_MS):
            s3.delete_object(Bucket=bucket, Key=key)
        raise
    return url


def lambda_handler(event, context):
    now = datetime.now(timezone.utc)
    result = {
        "audit_id": f"aud_{uuid.uuid4().hex}",
        "timestamp": now.isoformat(timespec="microseconds"),
        **{k: event[k] for k in REPORT_FIELDS},
    }
    try:
        deadline = event.get("_deadline_ms")
        if not timing.enough(deadline, context, 2 * timing.STORE_MS + timing.FINISH_MS):
            raise timing.OutOfTime
        details = audit_details(event)
        result["report_download_url"] = persist(
            event["owner"], now, result, details, deadline=deadline, context=context
        )
    except (timing.OutOfTime, BotoCoreError, ClientError, KeyError, ValueError, TypeError):
        logger.error("No se pudo guardar la auditoría")
        raise RuntimeError("No se pudo guardar la auditoría") from None
    logger.info("Reporte y resumen guardados")
    return {**result, "audit_details": details}
