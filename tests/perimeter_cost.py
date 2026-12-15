"""Costos variables parciales de una ventana de 24 h. Sin red, descuentos ni estimación de factura."""

import argparse
import csv
from decimal import Decimal
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def rates():
    result = {}
    for file in ("backend/aws_rates.csv", "guest_aws/perimeter/edge_rates.csv"):
        with (ROOT / file).open(encoding="utf8") as stream:
            for row in csv.DictReader(stream):
                value = Decimal(row["usd"])
                if row["key"] in result or not value.is_finite() or value < 0:
                    raise ValueError("Revisar catálogo")
                result[row["key"]] = value
    return result


def estimate(*, edge=0, throttled=0, denied=0, admitted=0, denied_ms=1000, payload_kib=128):
    """Una solicitud pertenece a una sola etapa. No inferir el volumen a partir de una alarma."""
    values = [edge, throttled, denied, admitted, denied_ms, payload_kib]
    if (
        any(type(x) is not int or x < 0 for x in values)
        or admitted > 100
        or not 1 <= denied_ms <= 20000
        or not 1 <= payload_kib <= 128
    ):
        raise ValueError("Revisar escenario")
    price = rates()
    running = denied + admitted
    forwarded = throttled + running
    # Se simulan 1 KiB por rechazo y 512 KiB por resultado. Solo cuerpos, sin cabeceras.
    to_viewer = Decimal(edge + throttled + denied + admitted * 512) / 1024**2
    to_origin = Decimal(forwarded * payload_kib) / 1024**2
    admission_seconds = Decimal(denied * denied_ms) / 1000 + admitted * 20
    return {
        "CloudFront HTTPS y filtro": edge * price["https"]
        + forwarded * price["post"]
        + (edge + forwarded) * price["function"],
        "Transferencia": to_viewer * price["to_viewer"] + to_origin * price["to_origin"],
        "Admisión": running * price["arm_calls"] + admission_seconds * price["arm_seconds"] / 4,
        "Motor": admitted * (price["arm_calls"] + 8 * price["arm_seconds"]),
        "DynamoDB": running * price["reads"] + admitted * 2 * 4 * price["writes"],
    }


def website(files, visits):
    """Una lectura al origen por archivo en cada visita, con caché desactivada."""
    if not files or type(visits) is not int or visits < 0:
        raise ValueError("Revisar visitas o compilación")
    sizes = [p.stat().st_size for p in files if p.is_file()]
    if not sizes:
        raise ValueError("Compilación sin archivos")
    price = rates()
    requests = visits * len(sizes)
    return {
        "Web HTTPS y filtro": requests * (price["https"] + price["function"]),
        "Web S3": requests * price["get"] + len(sizes) * price["put"],
        "Web a visitantes": Decimal(visits * sum(sizes)) / 1024**3 * price["to_viewer"],
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for key, label in (
        ("edge", "rechazos del visor"),
        ("throttled", "bloqueos antes de ejecutar Lambda"),
        ("denied", "rechazos en la admisión"),
        ("admitted", "admisiones del motor"),
    ):
        parser.add_argument("--" + key, type=int, default=0, help=label)
    parser.add_argument("--denied-ms", type=int, default=1000)
    parser.add_argument("--payload-kib", type=int, default=128)
    parser.add_argument("--visits", type=int, help="visitas completas a la web temporal")
    parser.add_argument("--dist", type=Path, help="compilación guest verificada en disco")
    args = vars(parser.parse_args())
    dist = args.pop("dist")
    visits = args.pop("visits")
    try:
        detail = estimate(**args)
        if dist is not None or visits is not None:
            if not dist or not dist.is_dir() or visits is None:
                raise ValueError("Indicar --visits y --dist juntos")
            detail.update(website(list(dist.rglob("*")), visits))
    except ValueError as exc:
        parser.error(str(exc))
    for stage, amount in detail.items():
        print(f"{stage} · USD {amount:.8f}")
    print(f"Subtotal de lista · USD {sum(detail.values()):.8f}")
    print("Escenario US / us-east-1. Consultar supuestos y exclusiones en README.md, sección Costos.")


if __name__ == "__main__":
    main()
