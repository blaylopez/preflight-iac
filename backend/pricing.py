"""Referencia mensual parcial a tarifa de lista. No hace llamadas de red ni evalúa intrínsecas."""

import csv
import os
from collections import Counter
from decimal import Decimal
from pathlib import Path

from scanner.rules import PARSE_ERRORS, resources

with Path(__file__).with_name("aws_rates.csv").open(encoding="utf8", newline="") as stream:
    RATES = {row["key"]: row for row in csv.DictReader(stream)}

(REGION,) = {r["region"] for r in RATES.values()}
REQUESTS = 100
HOURS = 730
MIB = 10
GB = Decimal(MIB) / 1024


def workload():
    region = os.getenv("AWS_REGION") or REGION
    return (
        f"Escenario mensual de referencia en {region}, antes de créditos. "
        f"1 usuario, {REQUESTS} solicitudes, {MIB} MiB de datos y {HOURS} horas para capacidad fija."
    )


def inference_cost(input_tokens, output_tokens):
    return sum(
        Decimal(RATES[k]["usd"]) * tokens / 1000
        for k, tokens in (("input", input_tokens), ("output", output_tokens))
    )


def _units(items):
    qty = Counter()
    assumptions = set()
    logs = False
    for kind, _, p in items:
        if p.keys() & {"count", "for_each", "provider", "region"}:
            continue
        if kind in ("aws_nat_gateway", "AWS::EC2::NatGateway"):
            qty["nat"] += HOURS
        elif kind == "aws_db_instance" and (
            p.get("engine") == "postgres"
            and p.get("instance_class") == "db.m5.2xlarge"
            and p.get("multi_az") is False
        ):
            qty["postgres_m5_2xl"] += HOURS
        elif kind in ("AWS::Serverless::Function", "AWS::Lambda::Function"):
            arch = p.get("Architectures", ["x86_64"])
            memory = p.get("MemorySize", 128)
            if arch not in (["arm64"], ["x86_64"]) or type(memory) is not int or not 128 <= memory <= 10240:
                continue
            prefix = "arm" if arch == ["arm64"] else "x86"
            qty[prefix + "_calls"] += REQUESTS
            qty[prefix + "_seconds"] += Decimal(memory) * REQUESTS / 1024
            assumptions.add("Lambda a 1 s por invocación")
        elif kind == "AWS::DynamoDB::Table" and p.get("TableClass", "STANDARD") == "STANDARD":
            mode = p.get("BillingMode", "PROVISIONED")
            capacity = p.get("ProvisionedThroughput", {})
            if mode == "PAY_PER_REQUEST":
                qty["reads"] += REQUESTS
                qty["writes"] += REQUESTS
                assumptions.add("1 RRU y 1 WRU por solicitud y tabla")
            elif mode == "PROVISIONED" and isinstance(capacity, dict):
                for key in ("Read", "Write"):
                    value = capacity.get(key + "CapacityUnits")
                    if type(value) is int and 0 < value <= 10**9:
                        qty[key.lower() + "_capacity"] += value * HOURS
                        assumptions.add("capacidad constante sin descontar unidades gratuitas")
        elif kind == "AWS::Serverless::HttpApi":
            qty["http"] += REQUESTS
        elif kind == "AWS::Serverless::StateMachine" and p.get("Type") == "EXPRESS":
            qty["express"] += REQUESTS
            qty["duration"] += Decimal(64) * 5 * REQUESTS / 1024
            assumptions.add("Express a 64 MiB y 5 s por ejecución")
        elif kind in ("aws_s3_bucket", "AWS::S3::Bucket"):
            qty["put"] += REQUESTS
            qty["get"] += REQUESTS
            qty["storage"] += GB
            assumptions.add(f"S3 Standard con {MIB} MiB por bucket y un PUT y GET por solicitud")
        elif kind == "AWS::Logs::LogGroup" and p.get("LogGroupClass", "STANDARD") == "STANDARD":
            logs = True
    if logs:
        qty["ingestion"] = GB
        assumptions.add(f"{MIB} MiB de ingesta total de logs Standard")
    return qty, sorted(assumptions)


def with_services(prices):
    """Añadir etiquetas al informe después de la inferencia, sin cambiar los datos del modelo."""
    if not prices:
        return None
    services = {row["sku"]: row["service"] for row in RATES.values()}
    items = [{**item, "servicio": services[item["sku"]]} for item in prices["partidas"]]
    return {**prices, "partidas": items}


def reference(event):
    if (os.getenv("AWS_REGION") or REGION) != REGION:
        return None
    try:
        items = resources(event["code"], event["iac_type"])
        quantities, assumptions = _units(items)
    except PARSE_ERRORS:
        return None
    if not quantities:
        return None
    lines = []
    subtotal = Decimal(0)
    for key, quantity in sorted(quantities.items()):
        rate = RATES[key]
        value = quantity * Decimal(rate["usd"])
        subtotal += value
        lines.append(
            {
                "sku": rate["sku"],
                "concepto": rate["usage"],
                "unidad": rate["unit"],
                "cantidad": str(quantity),
                "tarifa_usd": rate["usd"],
                "usd": format(value, "f"),
            }
        )
    return {
        "region": REGION,
        "escenario": workload(),
        "publicaciones": sorted({RATES[key]["published"] for key in quantities}),
        "subtotal_usd": f"{subtotal:.6f}",
        "partidas": lines,
        "supuestos": assumptions,
        "alcance": (
            "Solo partidas enumeradas de la plantilla original a tarifa de lista por recurso. "
            "No incluye créditos, tramos gratuitos, transferencias, impuestos, inferencias ni otros conceptos."
        ),
    }
