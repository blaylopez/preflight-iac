"""Contrasta el catálogo versionado con AWS Price List en modo de solo lectura."""

import csv
import json
from decimal import Decimal
from pathlib import Path

import boto3


def verify(client, row):
    filters = [
        {"Type": "TERM_MATCH", "Field": field, "Value": row[key]}
        for field, key in (("sku", "sku"), ("regionCode", "region"), ("usagetype", "usage"))
    ]
    matches = []
    for page in client.get_paginator("get_products").paginate(ServiceCode=row["service"], Filters=filters):
        for payload in page["PriceList"]:
            product = json.loads(payload)
            for term in product["terms"]["OnDemand"].values():
                for d in term["priceDimensions"].values():
                    if d["beginRange"] == row["start"] and d["unit"] == row["unit"]:
                        matches.append(Decimal(d["pricePerUnit"]["USD"]))
    if matches != [Decimal(row["usd"])]:
        raise ValueError("Revisar precio o tramo de " + row["key"])


if __name__ == "__main__":
    with (Path(__file__).resolve().parents[1] / "backend/aws_rates.csv").open(encoding="utf8") as f:
        rates = list(csv.DictReader(f))
    if not rates or len({r["key"] for r in rates}) != len(rates):
        raise ValueError("Catálogo vacío o con claves repetidas")
    (region,) = {r["region"] for r in rates}
    client = boto3.client("pricing", region_name=region)
    for rate in rates:
        verify(client, rate)
    print(len(rates), "tarifas verificadas en AWS Price List")
