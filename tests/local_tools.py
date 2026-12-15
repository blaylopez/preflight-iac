"""Procesos de QA. No buscar ejecutables dentro del checkout ni usar shell=True."""

import hashlib
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
TOOLS = {"sam", "corepack", "node", "git", "gitleaks", "ruff", "trivy"}
# SHA-256 de los ejecutables oficiales verificados para el entorno Windows x64 del proyecto.
WINDOWS_SHA256 = {
    "gitleaks": "17157e2ee8b76fc8b1d8bee607a250e34b8a8023c8bc81822d4b5ee4d78fcb7c",
    "ruff": "bd38bcef24863ae54a2abb5a0cc33446ef1ed6f1385b60bf6329fcbbce0a105a",
    "trivy": "51e50a34f8739424bc88282602d10945b25249ffdb51703fe3c9453c20217c42",
}


def local_environment():
    """Variables del sistema para procesos de compilación y validación sin acceso a la cuenta."""
    keep = {
        "SYSTEMROOT",
        "WINDIR",
        "SYSTEMDRIVE",
        "TEMP",
        "TMP",
        "HOME",
        "USERPROFILE",
        "LOCALAPPDATA",
        "APPDATA",
        "PATH",
        "PATHEXT",
        "LANG",
        "COMSPEC",
        "PROGRAMFILES",
        "PROGRAMFILES(X86)",
        "PROGRAMW6432",
        "TMPDIR",
        "XDG_CACHE_HOME",
    }
    return {k: v for k, v in os.environ.items() if k.upper() in keep}


def executable(name):
    if name == "python":
        return Path(sys.executable).resolve(strict=True)
    if name not in TOOLS:
        raise ValueError("Herramienta fuera del conjunto permitido")
    local = Path(sys.executable).parent / (name + ".exe")
    pinned = os.name == "nt" and name in WINDOWS_SHA256
    location = local if pinned and local.is_file() else shutil.which(name)
    if not location or not Path(location).is_absolute():
        raise RuntimeError(f"No se encontró {name} en una ruta absoluta")
    path = Path(location).resolve(strict=True)
    if pinned:
        with path.open("rb") as stream:
            if hashlib.file_digest(stream, "sha256").hexdigest() != WINDOWS_SHA256[name]:
                raise RuntimeError(f"SHA-256 inesperado para {name}. Revisar la versión antes de ejecutar.")
    elif path.is_relative_to(ROOT):
        raise RuntimeError(f"Se rechazó un ejecutable del proyecto para {name}")
    return path


def run_tool(
    name, args, *, cwd=ROOT, env=None, timeout=120, check=True, stdout=None, stderr=None, input=None
):
    path = executable(name)
    argv = [str(path), *map(str, args)]
    # Windows puede despachar .cmd y .bat a través del intérprete incluso con shell=False.
    if path.suffix.lower() in {".cmd", ".bat"} and any(re.search(r'[&|<>^%!()\r\n"]', s) for s in argv):
        raise ValueError("Metacaracteres en un argumento del lanzador")
    return subprocess.run(  # noqa: S603 — ejecutable validado, argumentos separados, sin shell.
        argv,
        shell=False,
        cwd=cwd,
        env=env,
        timeout=timeout,
        check=check,
        input=input,
        stdout=stdout,
        stderr=stderr,
    )
