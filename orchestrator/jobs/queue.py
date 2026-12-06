"""arq queue config — async jobs sobre Redis."""

from __future__ import annotations

from collections.abc import Awaitable, Callable
from typing import Any

import structlog
from arq import cron
from arq.connections import RedisSettings

from orchestrator.config import settings

log = structlog.get_logger(__name__)


def _redis_settings() -> RedisSettings:
    """Constrói RedisSettings a partir de REDIS_URL (`redis://host:port/db`)."""
    return RedisSettings.from_dsn(settings.REDIS_URL)


async def startup(ctx: dict[str, Any]) -> None:
    # O worker configura o log como a API (redação, formato, ring buffer) e publica
    # fase e log no canal de eventos, que a API assina para o SSE. `ctx["redis"]` é a
    # conexão do próprio arq: nenhuma conexão nova por processo.
    from orchestrator.ai import eventos
    from orchestrator.logs import configurar

    configurar()
    eventos.ativar_publicacao(ctx["redis"])
    log.info("worker.startup")


async def shutdown(ctx: dict[str, Any]) -> None:
    from orchestrator.ai import eventos

    log.info("worker.shutdown")
    await eventos.esvaziar()
    eventos.desativar_publicacao()


# Late import pra evitar ciclo: queue.py é importado pelos workers,
# que por sua vez importam pipelines.
def _functions() -> list[Callable[..., Awaitable[Any]]]:
    from orchestrator.jobs import workers

    return [
        workers.run_scan_job,
        workers.run_exposure_job,
    ]


class WorkerSettings:
    """Config consumida por `arq orchestrator.jobs.queue.WorkerSettings`."""

    redis_settings = _redis_settings()
    on_startup = startup
    on_shutdown = shutdown
    max_jobs = 4
    job_timeout = 3600  # scans podem ser longos
    keep_result = 3600 * 24
    # Deixa o POST /scans/{id}/cancel abortar o job que está rodando agora (arq levanta
    # CancelledError dentro do job). Sem isto, `Job.abort()` só marcava a intenção e o
    # scan seguia até o fim. O cancelamento persistido em `scans.cancel_requested` é a
    # garantia que sobrevive ao restart; o abort é o que para na hora.
    allow_abort_jobs = True
    # arq lê `functions` como ATRIBUTO iterável (não chama um método). Atribuído
    # logo abaixo, após a classe estar definida, pra preservar o late import de
    # `workers` (evita o ciclo queue<->workers) sem quebrar arq >=0.26 (0.28
    # falhava: `'classmethod' object is not iterable`).
    functions: list[Callable[..., Awaitable[Any]]] = []
    # Retenção de evidência: uma vez por dia, de madrugada (03:17 UTC, fora da hora
    # cheia para não coincidir com outros crons). Com EVIDENCE_RETENTION_DAYS=0 o job
    # roda e não faz nada.
    cron_jobs: list[Any] = []


# Bind após a definição da classe + do módulo: o late import de `workers` roda
# com `queue` já totalmente carregado, então qualquer import indireto de volta
# pra `queue` encontra todos os nomes resolvidos.
WorkerSettings.functions = _functions()


def _crons() -> list[Any]:
    from orchestrator.jobs import workers

    return [
        cron(workers.evidence_retention_job, hour={3}, minute={17}, run_at_startup=False),
        # Código enviado e nunca escaneado: de hora em hora, porque o prazo é em horas.
        cron(workers.code_upload_purge_job, minute={41}, run_at_startup=True),
    ]


WorkerSettings.cron_jobs = _crons()
