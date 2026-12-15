"""Validación integral local. Sin despliegues, activación de Bedrock ni aprobación de entrega."""

import argparse
import hashlib
import json
import os
import re
import subprocess
import sys
import tempfile
from datetime import datetime, timezone
from pathlib import Path

import security_local as security
from local_tools import ROOT, local_environment, run_tool
from perimeter_stack import template as probe_template
from restricted_stack import build as restricted_template
from security_policy import require, unique_mapping

REPORT = "validation.json"
SBOM = "sbom.cdx.json"
STEPS = ("security", "python", "frontend", "sam", "hosted", "guest", "browser", "integrity")
FUNCTIONS = ("ApiTriggerFunction", "ScannerFunction", "AdvisorFunction", "ReporterFunction")


def digest(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def sources(tree):
    head = security.invoke("git", ["rev-parse", "--verify", "HEAD"]).decode().strip()
    index = security.invoke("git", ["ls-files", "--stage", "-z"])
    dirty = bool(security.invoke("git", ["status", "--porcelain=v1", "-z", "--untracked-files=all"]))
    security.snapshot(tree)
    fingerprint = hashlib.sha256(index)
    for path in sorted(tree.rglob("*")):
        if path.is_file():
            fingerprint.update(path.relative_to(tree).as_posix().encode() + b"\0")
            fingerprint.update(bytes.fromhex(digest(path)))
    return {"head": head, "dirty": dirty, "sha256": fingerprint.hexdigest()}


def environment(temp):
    return {
        **local_environment(),
        "PATH": sys.base_prefix + os.pathsep + os.environ["PATH"],
        "ENABLE_BEDROCK": "false",
        "AWS_CONFIG_FILE": str(temp / "no-config"),
        "AWS_SHARED_CREDENTIALS_FILE": str(temp / "no-credentials"),
        "AWS_EC2_METADATA_DISABLED": "true",
        "AWS_DEFAULT_REGION": "us-east-1",
        "SAM_CLI_TELEMETRY": "0",
        "COREPACK_ENABLE_NETWORK": "0",
        "npm_config_offline": "true",
        "PREFLIGHT_PYTHON": sys.executable,
    }


def execute(tool, args, env, cwd=ROOT):
    result = run_tool(
        tool,
        args,
        cwd=cwd,
        env=env,
        timeout=180,
        check=False,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
    )
    require(result.returncode == 0, "Código de salida distinto de cero")
    return result.stdout.decode("utf8", errors="replace").splitlines()


def tap_count(lines):
    counts = {}
    keys = {"tests", "pass", "fail", "cancelled", "skipped", "todo"}
    for line in lines:
        match = re.fullmatch(r"# (\w+) (\d+)", line)
        if match and match[1] in keys:
            require(match[1] not in counts, "Resumen duplicado")
            counts[match[1]] = int(match[2])
    require(
        counts.keys() == keys
        and counts["tests"] == counts["pass"] > 0
        and not any(counts[k] for k in keys - {"tests", "pass"}),
        "Pruebas de frontend incompletas",
    )
    return counts["pass"]


def wheels(tree, folder):
    folder.mkdir()
    expected = {
        (name.lower().replace("-", "_"), pin)
        for name, pin in security.python_packages(tree / "backend/requirements.txt")
    }
    packages = set()
    for line in (tree / "tests/sam-wheels.sha256").read_text(encoding="ascii").splitlines():
        match = re.fullmatch(r"([a-f0-9]{64})  ((\w+)-([\d.]+)-[\w.-]+\.whl)", line)
        require(match is not None, "Formato inválido de huella de paquete")
        checksum, filename, name, pin = match.groups()
        require((name, pin) in expected - packages, "Paquete no declarado o duplicado")
        path = security.OUTPUT / "wheels" / filename
        require(path.resolve() == path, "Caché redirigida")
        data = path.read_bytes()
        require(hashlib.sha256(data).hexdigest() == checksum, "Paquete distinto del revisado")
        (folder / filename).write_bytes(data)
        packages.add((name, pin))
    require(packages == expected, "Faltan paquetes para SAM")
    return {f"{name}-{pin}.dist-info" for name, pin in expected}


def build_sam(tree, env):
    folder = tree.parent / "wheels"
    packages = wheels(tree, folder)
    isolated = dict(
        env,
        PIP_NO_INDEX="1",
        PIP_FIND_LINKS=folder.as_uri(),
        PIP_ONLY_BINARY=":all:",
        PIP_PLATFORM="manylinux2014_aarch64",
        PIP_CONFIG_FILE=os.devnull,
        PIP_DISABLE_PIP_VERSION_CHECK="1",
        PIP_NO_INPUT="1",
        PIP_NO_CACHE_DIR="1",
        HTTP_PROXY="http://127.0.0.1:1",
        HTTPS_PROXY="http://127.0.0.1:1",
    )
    execute("sam", ["validate", "--lint"], isolated, tree)
    execute("sam", ["build"], isolated, tree)
    build = tree / ".aws-sam/build"
    require((build / "template.yaml").is_file(), "Falta la plantilla compilada")
    backend = tree / "backend"
    for function in FUNCTIONS:
        output = build / function
        require(
            {p.name for p in output.glob("*.dist-info") if p.is_dir()} == packages,
            "Dependencias de SAM incompletas",
        )
        for path in backend.rglob("*"):
            if path.suffix in {".py", ".csv"}:
                require(digest(path) == digest(output / path.relative_to(backend)), "Código de SAM distinto")
    guest = tree / "guest_aws"
    execute("sam", ["validate", "--lint"], isolated, guest)
    execute("sam", ["validate", "--lint", "--template-file", "perimeter/foundation.yaml"], isolated, guest)
    probe = tree.parent / "guest-probe.json"
    sample_code = {"S3Bucket": "fixture-bucket", "S3Key": "probe.zip", "S3ObjectVersion": "fixture"}
    probe.write_text(json.dumps(probe_template(tree, 1900000000, sample_code)), encoding="utf8")
    execute("sam", ["validate", "--lint", "--template-file", probe], isolated, guest)
    archives = {k: sample_code for k in ("Admission", "Worker", "Rules")}
    trial = restricted_template(tree, 1900000000, "1" * 64, "us-east-1a", archives)
    probe.write_text(json.dumps(trial), encoding="utf8")
    execute("sam", ["validate", "--lint", "--template-file", probe], isolated, guest)
    execute("sam", ["build"], isolated, guest)
    artifacts = guest / ".aws-sam/build"
    layer = artifacts / "Rules/python"
    require({p.name for p in layer.glob("*.dist-info") if p.is_dir()} == packages, "Capa sin verificar")
    for path in backend.rglob("*"):
        if path.suffix in {".py", ".csv"}:
            require(digest(path) == digest(layer / path.relative_to(backend)), "Motor invitado distinto")
    for logical, folder, script in (("Gate", "admission", "gate.py"), ("Worker", "worker", "engine.py")):
        output = artifacts / logical
        require({p.name for p in output.iterdir()} == {script}, "Paquete invitado inesperado")
        require(digest(output / script) == digest(guest / folder / script), "Código invitado distinto")
    return len(FUNCTIONS) + 2


def check_evidence(report, temp):
    require(
        report["scope"] == "local"
        and report["release_approved"] is False
        and report["status"] == "passed"
        and report["completed"] == list(STEPS),
        "Faltan controles",
    )
    require(report["sources"]["dirty"] is False, "Se requiere un commit limpio")
    check_integrity(report, temp)


def check_integrity(report, temp):
    require(
        all(type(report[key]) is int and report[key] > 0 for key in ("python", "frontend", "components"))
        and report["functions"] == len(FUNCTIONS) + 2,
        "Totales incompletos",
    )
    require(report["sources"] == sources(temp / "current"), "Cambios en el repositorio")
    require(report["database"] == security.database_version(temp), "La base de Trivy cambió")
    sbom = security.OUTPUT / SBOM
    require(sbom.resolve() == sbom and report["sbom_sha256"] == digest(sbom), "Inventario distinto")


def validate(temp, report):
    tree = temp / "source"
    env = environment(temp)

    def passed(step):
        require(step == STEPS[len(report["completed"])], "Orden inesperado")
        report["completed"].append(step)
        print("OK ·", step, report.get(step, ""), flush=True)

    report["sources"] = sources(tree)
    bom, report["database"] = security.scan(temp, tree)
    report["components"] = len({c["purl"] for c in bom["components"] if c["type"] == "library"})
    security.write_json(SBOM, bom)
    report["sbom_sha256"] = digest(security.OUTPUT / SBOM)
    passed("security")

    lines = execute("python", ["-I", "-B", "-X", "utf8", "tests/unit_local.py"], env)
    counts = [int(m[1]) for line in lines if (m := re.fullmatch(r"PREFLIGHT_PYTHON_OK ([1-9]\d*)", line))]
    require(len(counts) == 1, "Resumen de Python incompleto")
    report["python"] = counts[0]
    passed("python")

    report["frontend"] = tap_count(execute("corepack", ["pnpm", "test"], env, ROOT / "frontend"))
    passed("frontend")

    report["functions"] = build_sam(tree, env)
    passed("sam")

    lines = execute("python", ["-E", "-s", "-B", "-X", "utf8", "tests/hosted_local.py"], env)
    require("PREFLIGHT_HOSTED_OK" in lines, "Compilación web incompleta")
    passed("hosted")

    lines = execute("python", ["-E", "-s", "-B", "-X", "utf8", "tests/guest_local.py"], env)
    require("PREFLIGHT_GUEST_OK" in lines, "Demo sin cuenta incompleta")
    passed("guest")

    lines = execute(
        "node", ["--experimental-strip-types", "dev/validate.mjs", "--local"], env, ROOT / "frontend"
    )
    require("PREFLIGHT_BROWSER_OK" in lines, "Pruebas de Chrome incompletas")
    passed("browser")

    check_integrity(report, temp)
    passed("integrity")


def run():
    report = {
        "scope": "local",
        "release_approved": False,
        "status": "running",
        "completed": [],
        "started": datetime.now(timezone.utc).isoformat(),
    }
    security.write_json(REPORT, report)
    try:
        with tempfile.TemporaryDirectory(prefix="preflight-qa-") as directory:
            validate(Path(directory), report)
        require(report["completed"] == list(STEPS), "Validación incompleta")
    except (Exception, KeyboardInterrupt) as error:
        report["status"] = "failed"
        report["failed"] = (STEPS + ("cleanup",))[len(report["completed"])]
        security.write_json(REPORT, report)
        print("Bloqueado ·", report["failed"], type(error).__name__, file=sys.stderr)
        return 1
    # Otra ejecución puede haber invalidado nuestra evidencia mientras corrían las pruebas.
    current = json.loads((security.OUTPUT / REPORT).read_bytes(), object_pairs_hook=unique_mapping)
    require(current["status"] == "running" and current["started"] == report["started"], "Ejecución solapada")
    report["status"] = "passed"
    report["finished"] = datetime.now(timezone.utc).isoformat()
    security.write_json(REPORT, report)
    print(
        "Validación local completa ·",
        "con cambios pendientes" if report["sources"]["dirty"] else "commit limpio",
    )
    return 0


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--verify", action="store_true", help="Comprobar evidencia existente del commit limpio"
    )
    if not parser.parse_args().verify:
        return run()
    path = security.OUTPUT / REPORT
    require(path.resolve() == path, "Informe redirigido")
    report = json.loads(path.read_bytes(), object_pairs_hook=unique_mapping)
    with tempfile.TemporaryDirectory(prefix="preflight-check-") as directory:
        check_evidence(report, Path(directory))
    print("Evidencia local vigente ·", report["sources"]["head"][:12])
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Exception as error:
        sys.exit(
            f"Validación bloqueada ({type(error).__name__}). Revisa el entorno y repite el control completo."
        )
