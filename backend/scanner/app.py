import logging

from privacy import redact, reject_credentials
from scanner.rules import PARSE_ERRORS, run_static_scan

logger = logging.getLogger(__name__)


def lambda_handler(event, context):
    try:
        reject_credentials(event.get("filename", ""))
        code = redact(event["code"].replace("\r\n", "\n").replace("\r", "\n"))
        findings = run_static_scan(code, event["iac_type"])
    except PARSE_ERRORS:
        # Los errores de los parsers pueden contener líneas completas de la plantilla.
        logger.warning("Plantilla rechazada")
        return {"invalid_template": True}
    logger.info("Controles activados: %d", len(findings))
    return {**event, "code": code, "static_findings": findings}
