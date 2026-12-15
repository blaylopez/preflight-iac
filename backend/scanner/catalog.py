"""Definiciones compartidas entre el escáner y el informe."""

RULES = {
    "SEC-001": (
        "CRITICAL",
        "security",
        "Privilegios IAM amplios",
        "Limita las acciones y los recursos permitidos.",
    ),
    "SEC-002": (
        "CRITICAL",
        "security",
        "Posible secreto incrustado",
        "Rota el valor y usa una referencia a Secrets Manager o SSM.",
    ),
    "SEC-003": (
        "HIGH",
        "security",
        "Ingreso abierto a Internet",
        "Revisa los puertos y restringe los orígenes de entrada.",
    ),
    "SEC-004": (
        "CRITICAL",
        "security",
        "S3 público o con bloqueo parcial",
        "Activa los cuatro controles de bloqueo público y revisa las ACL.",
    ),
    "SEC-005": (
        "MEDIUM",
        "security",
        "S3 sin cifrado explícito",
        "Declara el cifrado del bucket para que quede verificable en IaC.",
    ),
    "SEC-006": (
        "CRITICAL",
        "security",
        "Base pública o sin cifrado",
        "Usa subredes privadas y activa el cifrado en reposo.",
    ),
    "FIN-001": (
        "HIGH",
        "cost_optimization",
        "NAT Gateway con costo fijo",
        "Revisa el tráfico y la necesidad de salida a Internet por zona.",
    ),
    "FIN-002": (
        "HIGH",
        "cost_optimization",
        "Instancia de gran tamaño",
        "Verifica CPU y memoria antes de reducir el tamaño.",
    ),
    "FIN-003": (
        "MEDIUM",
        "cost_optimization",
        "DynamoDB con capacidad fija",
        "Compara con pago por solicitud para carga irregular.",
    ),
    "FIN-004": (
        "LOW",
        "cost_optimization",
        "Logs sin retención finita",
        "Define la retención según tus requisitos.",
    ),
    "PERF-001": (
        "LOW",
        "performance_efficiency",
        "Lambda sin ARM64 explícito",
        "Comprueba la compatibilidad de librerías con ARM64.",
    ),
    "REL-001": (
        "MEDIUM",
        "reliability",
        "Base de datos Single-AZ",
        "Considera Multi-AZ si necesitas alta disponibilidad.",
    ),
}
