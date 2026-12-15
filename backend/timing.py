"""Presupuesto interno del flujo síncrono. Las duraciones se verifican contra SAM y ASL."""

import time

FLOW_SECONDS = 24
CLIENT_READ_SECONDS = 26
# Reservar un segundo para las transiciones y la devolución del resultado.
WINDOW_MS = (FLOW_SECONDS - 1) * 1000
NOVA_CONNECT = 1
NOVA_READ = 8
NOVA_MS = (NOVA_CONNECT + NOVA_READ) * 1000 + 1000
REPORT_MS = 6000
STORE_CONNECT = 0.5
STORE_READ = 1.5
STORE_MS = int((STORE_CONNECT + STORE_READ) * 1000)
FINISH_MS = 500


class OutOfTime(Exception):
    """No queda margen para iniciar la siguiente operación."""


def now_ms():
    return time.time_ns() // 1_000_000


def enough(deadline, context, needed, reserve=0):
    # El puente de desarrollo no ejecuta Step Functions ni recibe contexto de Lambda.
    if deadline is None and context is None:
        return True
    if type(deadline) is not int:
        return False
    left = deadline - now_ms()
    return needed + reserve <= left <= WINDOW_MS and (
        context is None or context.get_remaining_time_in_millis() >= needed
    )
