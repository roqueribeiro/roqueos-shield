"""Configuração do structlog, a mesma para a API e para o worker.

Antes ela morava só no lifespan da API. O worker (`arq ...WorkerSettings`) nunca a
chamava e rodava com o default do structlog: sem o `redaction_processor` (credencial
em URL `user:senha@` ia crua para o stdout do worker, que é o processo que fala com
os scanners), sem JSON com `LOG_FORMAT=json`, e sem o `log_processor`, então nada do
que o worker logava chegava ao SSE.
"""

from __future__ import annotations

import logging
import sys

import structlog

from orchestrator.ai.observability import log_processor
from orchestrator.config import settings
from orchestrator.domain.redaction import redaction_processor


def configurar() -> None:
    level = getattr(logging, settings.LOG_LEVEL.upper(), logging.INFO)
    logging.basicConfig(level=level, format="%(message)s", stream=sys.stderr)
    structlog.configure(
        processors=[
            # `scan_id` amarrado pelo job (`bound_contextvars` no worker) entra em toda
            # linha do scan, inclusive nas dos adapters, e o SSE filtra por ele.
            structlog.contextvars.merge_contextvars,
            structlog.processors.add_log_level,
            structlog.processors.TimeStamper(fmt="iso"),
            redaction_processor,  # credencial nunca chega ao stdout nem ao SSE
            log_processor,  # ring buffer do SSE, e o canal de eventos no worker
            (
                structlog.processors.JSONRenderer()
                if settings.LOG_FORMAT == "json"
                else structlog.dev.ConsoleRenderer()
            ),
        ],
        wrapper_class=structlog.make_filtering_bound_logger(level),
    )
