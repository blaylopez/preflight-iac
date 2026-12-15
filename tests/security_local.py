"""Control local de solo lectura sobre las fuentes. No actualizar bases ni consultar registros."""

import argparse
import base64
import json
import re
import shutil
import subprocess
import sys
import tempfile
from datetime import datetime, timedelta, timezone
from importlib.metadata import version
from pathlib import Path

import yaml
from guest_policy import verify_foundation, verify_guest
from local_tools import ROOT, local_environment, run_tool
from security_policy import (
    StrictLoader,
    TaggedLoader,
    require,
    unique_mapping,
    verify_headers,
    verify_template,
)

OUTPUT = ROOT / "artifacts/security"
PYTHON_LOCKS = ("backend/requirements.txt", "tests/requirements.txt")
NODE_ROOTS = ("frontend", "tests/browser")
TRIVY = [
    "--disable-telemetry",
    "--skip-version-check",
    "--skip-db-update",
    "--skip-check-update",
    "--offline-scan",
    "--include-dev-deps",
    "--ignorefile=",
    "--secret-config=",
    "--quiet",
]


def invoke(name, args, cwd=ROOT, *, findings=False):
    # Las herramientas no necesitan credenciales, variables de proveedor ni configuración de plugins.
    env = local_environment()
    env.update(GIT_TERMINAL_PROMPT="0", GIT_ALLOW_PROTOCOL="", GIT_NO_LAZY_FETCH="1")
    result = run_tool(
        name, args, cwd=cwd, check=False, env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE
    )
    # No imprimir argumentos, líneas de código, valores encontrados ni mensajes del parser.
    require(
        result.returncode == 0 or (findings and result.returncode == 1),
        f"{name} no completó el análisis (código {result.returncode})",
    )
    if result.returncode:
        require(json.loads(result.stdout), f"{name} falló sin emitir resultados")
    return result.stdout


def snapshot(destination):
    files = invoke("git", ["ls-files", "-z", "--cached", "--others", "--exclude-standard"])
    for entry in files.split(b"\0"):
        if not entry:
            continue
        relative = Path(entry.decode("utf-8"))
        src = ROOT / relative
        require(
            not relative.is_absolute() and ".." not in relative.parts and src.resolve().is_relative_to(ROOT),
            "Ruta de Git fuera del repositorio",
        )
        require(not src.is_symlink() and src.resolve() == src, "Enlace en los archivos de entrada")
        if not src.exists():
            continue  # Baja local. Se escanean también el índice y la historia.
        require(src.is_file(), "Entrada de Git que no es archivo")
        path = destination / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(src, path)


def secrets_scan(temp, tree):
    config = temp / "defaults.toml"
    config.write_text("[extend]\nuseDefault = true\n", encoding="utf8")
    flags = [
        "--config",
        config,
        "--gitleaks-ignore-path",
        temp,
        "--ignore-gitleaks-allow",
        "--no-banner",
        "--no-color",
        "--redact=100",
        "--report-format=json",
        "--report-path=-",
    ]
    targets = [("índice", ["git", "--pre-commit", "--staged"], ROOT)]
    if tree:
        targets.extend(
            [
                ("historia de HEAD", ["git", "--log-opts=--no-ext-diff --no-textconv HEAD"], ROOT),
                ("archivos de trabajo", ["dir"], tree),
            ]
        )
    for label, args, folder in targets:
        results = json.loads(invoke("gitleaks", [*args, *flags, "."], folder, findings=True))
        require(results == [], f"Gitleaks detectó posibles secretos en {label}. Revisar en privado.")
        print("Gitleaks OK ·", label)


def static_scan(tree):
    flags = [
        "check",
        "--isolated",
        "--no-cache",
        "--no-respect-gitignore",
        "--select",
        "E9,F,B,S,RUF100",
        "--output-format",
        "json",
        ".",
    ]
    issues = json.loads(invoke("ruff", flags, tree, findings=True))
    for issue in issues[:20]:
        print("Ruff", issue["code"], Path(issue["filename"]).relative_to(tree), issue["location"]["row"])
    require(issues == [], "Revisar los hallazgos de Ruff")
    print("Ruff OK · Python")


def python_packages(path):
    result = set()
    for line in path.read_text(encoding="utf8").splitlines():
        if not line.strip() or line.startswith("#"):
            continue
        require(re.fullmatch(r"[\w.-]+==[0-9][\w.]*", line), "Se requiere una versión Python exacta")
        name, pin = line.split("==")
        require(version(name) == pin, f"Versión instalada distinta del pin de {name}")
        result.add((name, pin))
    require(result, "Inventario Python vacío")
    return result


def node_packages(folder):
    policy = StrictLoader.read((folder / "pnpm-workspace.yaml").read_bytes())
    switches = {
        "ignoreScripts",
        "verifyStoreIntegrity",
        "blockExoticSubdeps",
        "saveExact",
        "strictDepBuilds",
        "strictPeerDependencies",
        "packageManagerStrictVersion",
    }
    require(
        policy.keys() <= switches | {"trustPolicy", "trustPolicyExclude", "minimumReleaseAge"},
        "Configuración adicional de pnpm sin revisar",
    )
    for key in switches:
        require(policy.get(key) is True, f"Revisar la política pnpm {key}")
    require(
        policy.get("minimumReleaseAge", 0) >= 1440 and policy.get("trustPolicy") == "no-downgrade",
        "Edad o confianza de paquetes insuficiente",
    )
    # Única excepción revisada en 2-B. No permitir patrones ni exclusiones nuevas.
    allowed = {"undici-types@6.21.0"} if folder.name == "frontend" else set()
    require(set(policy.get("trustPolicyExclude", [])) <= allowed, "Excepción de confianza no revisada")
    package = json.loads((folder / "package.json").read_bytes(), object_pairs_hook=unique_mapping)
    require(
        package.get("private") is True
        and "pnpm" not in package
        and package["devEngines"]["packageManager"] == {"name": "pnpm", "onFail": "error"},
        "Revisar gestor, privacidad o configuración alternativa",
    )
    require(
        package.get("scripts", {}).keys() <= {"build", "test", "dev", "preview"},
        "Script del proyecto sin revisar",
    )
    require(
        re.fullmatch(r"pnpm@\d+\.\d+\.\d+\+sha512\.[0-9a-f]{128}", package["packageManager"]),
        "Falta versión de pnpm con integridad",
    )
    lock = StrictLoader.read((folder / "pnpm-lock.yaml").read_bytes())
    require(
        set(lock) == {"lockfileVersion", "settings", "importers", "packages", "snapshots"}
        and lock["lockfileVersion"] == "9.0"
        and set(lock["importers"]) == {"."}
        and lock["settings"] == {"autoInstallPeers": True, "excludeLinksFromLockfile": False},
        "Estructura de bloqueo de pnpm sin revisar",
    )
    snapshots = lock["snapshots"]
    require(
        {name.split("(")[0] for name in snapshots} == set(lock["packages"]),
        "El grafo de pnpm no coincide con las resoluciones inventariadas",
    )
    for snapshot in snapshots.values():
        for group in ("dependencies", "optionalDependencies"):
            for name, target in snapshot.get(group, {}).items():
                require(f"{name}@{target}" in snapshots, "Referencia transitiva fuera del grafo verificado")
    root = lock["importers"]["."]
    expected = set()
    for identity, spec in lock["packages"].items():
        name, pin = identity.rsplit("@", 1)
        resolution = spec["resolution"]
        digest = resolution.get("integrity", "")
        require(
            set(resolution) == {"integrity"}
            and digest.startswith("sha512-")
            and len(base64.b64decode(digest[7:], validate=True)) == 64,
            "Origen inesperado o integridad SHA-512 ausente",
        )
        expected.add((name, pin))
    for group in ("dependencies", "devDependencies", "optionalDependencies"):
        declared = package.get(group, {})
        locked = root.get(group, {})
        require(declared.keys() == locked.keys(), "Manifiesto y lock de pnpm desalineados")
        for name, pin in declared.items():
            require(
                (name, pin) in expected
                and pin == locked[name]["specifier"]
                and locked[name]["version"].split("(")[0] == pin
                and name + "@" + locked[name]["version"] in snapshots,
                "Dependencia directa sin fijar",
            )
    require(expected, "Inventario pnpm vacío")
    return expected, package["packageManager"]


def check_database(info, now):
    db = info["VulnerabilityDB"]
    updated = datetime.fromisoformat(db["UpdatedAt"])
    require(
        timedelta(0) <= now - updated <= timedelta(hours=48),
        "La base local de Trivy debe tener como máximo 48 horas. Consultar el README.",
    )
    print("Trivy · base UTC", updated.isoformat(timespec="seconds"))


def database_version(folder):
    info = json.loads(invoke("trivy", ["version", "--format", "json"], folder))
    check_database(info, datetime.now(timezone.utc))
    return info["VulnerabilityDB"]["UpdatedAt"]


def audit_results(results, expected):
    checked = set()
    vulns = 0
    for row in results:
        target = row["Target"].replace("\\", "/")
        actual = {(p["Name"], p["Version"]) for p in row["Packages"]}
        require(expected.get(target) == actual, f"Cobertura incompleta de Trivy en {target}")
        checked.update(p["Identifier"]["PURL"] for p in row["Packages"])
        for issue in row.get("Vulnerabilities", []):
            print("Trivy", target, issue["PkgName"], issue["VulnerabilityID"], issue["Severity"])
            vulns += 1
    require(
        {r["Target"].replace("\\", "/") for r in results} == set(expected),
        "Trivy omitió al menos un manifiesto",
    )
    require(not vulns, "Dependencias con avisos de seguridad. Revisar antes de avanzar.")
    return checked


def verify_manifest_scope(tree):
    covered = set(PYTHON_LOCKS)
    for folder in NODE_ROOTS:
        covered.update(
            {f"{folder}/package.json", f"{folder}/pnpm-lock.yaml", f"{folder}/pnpm-workspace.yaml"}
        )
    for path in tree.rglob("*"):
        if not path.is_file():
            continue
        require(
            path.name.lower() not in {".npmrc", ".pnpmfile.cjs", ".pnpmfile.mjs", "pnpmfile.cjs"},
            "Configuración de instalación adicional sin revisar",
        )
        if path.match("requirements*.txt"):
            if not path.read_bytes().strip():
                continue
        elif path.name not in {
            "pyproject.toml",
            "uv.lock",
            "Pipfile",
            "poetry.lock",
            "package.json",
            "package-lock.json",
            "pnpm-lock.yaml",
            "pnpm-workspace.yaml",
            "npm-shrinkwrap.json",
            "yarn.lock",
            "bun.lock",
        }:
            continue
        require(path.relative_to(tree).as_posix() in covered, "Manifiesto adicional sin cobertura de SCA")


def dependencies(tree, inputs):
    verify_manifest_scope(tree)
    invoke("python", ["-I", "-B", "-m", "pip", "--disable-pip-version-check", "check"])
    database = database_version(inputs)
    expected = {key: python_packages(tree / key) for key in PYTHON_LOCKS}
    managers = set()
    for folder in NODE_ROOTS:
        expected[folder + "/pnpm-lock.yaml"], manager = node_packages(tree / folder)
        managers.add(manager)
    require(len(managers) == 1, "Versiones o huellas de pnpm distintas entre los dos proyectos")
    for key in expected:
        path = inputs / key
        path.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(tree / key, path)
    report = json.loads(
        invoke("trivy", ["fs", *TRIVY, "--scanners", "vuln", "--format", "json", "."], inputs)
    )
    packages = audit_results(report["Results"], expected)
    bom = json.loads(invoke("trivy", ["fs", *TRIVY, "--format", "cyclonedx", "."], inputs))
    inventory = {c["purl"] for c in bom["components"] if c["type"] == "library"}
    require(bom["bomFormat"] == "CycloneDX" and inventory == packages, "El SBOM difiere del análisis")
    bom["metadata"]["component"]["name"] = "preflight-iac"
    print("Dependencias OK ·", len(packages), "componentes en", len(expected), "manifiestos")
    return bom, database


def scan(temp, tree):
    inputs = temp / "locks"
    inputs.mkdir()
    secrets_scan(temp, tree)
    static_scan(tree)
    verify_template(TaggedLoader.read((tree / "template.yaml").read_bytes()))
    print("SAM fuente OK · privilegios, rutas, aislamiento de datos y activación de Bedrock")
    verify_guest(TaggedLoader.read((tree / "guest_aws/template.yaml").read_bytes()))
    verify_foundation(TaggedLoader.read((tree / "guest_aws/perimeter/foundation.yaml").read_bytes()))
    print("Demo AWS OK · IAM, aislamiento, cuotas, apagado y perímetro sin publicar")
    verify_headers(StrictLoader.read((tree / "customHttp.yml").read_bytes()))
    print("Cabeceras y CSP OK · política estática")
    return dependencies(tree, inputs)


def write_json(name, data):
    require(OUTPUT.resolve() == OUTPUT, "Directorio de salida redirigido")
    OUTPUT.mkdir(parents=True, exist_ok=True)
    dest = OUTPUT / name
    with tempfile.TemporaryDirectory(dir=OUTPUT) as staging:
        tmp = Path(staging) / dest.name
        tmp.write_text(json.dumps(data, ensure_ascii=False, indent=2) + "\n", encoding="utf8")
        tmp.replace(dest)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--staged", action="store_true", help="Solo detectar secretos preparados para commit")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="preflight-security-") as folder:
        temp = Path(folder)
        if args.staged:
            secrets_scan(temp, None)
            return
        tree = temp / "tree"
        tree.mkdir()
        snapshot(tree)
        bom, _ = scan(temp, tree)
        write_json("sbom.cdx.json", bom)
        print("SBOM local ·", (OUTPUT / "sbom.cdx.json").relative_to(ROOT))


if __name__ == "__main__":
    try:
        main()
    except RuntimeError as error:
        sys.exit(str(error))
    except (
        OSError,
        ValueError,
        KeyError,
        TypeError,
        AttributeError,
        ImportError,
        RecursionError,
        yaml.YAMLError,
        subprocess.SubprocessError,
    ) as error:
        sys.exit(f"Control incompleto ({type(error).__name__}). Revisar herramientas, entorno y manifiestos.")
