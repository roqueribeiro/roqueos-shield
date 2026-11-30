"""Canal de eventos entre processos: o worker publica, a API assina.

O scan roda no worker (`arq`), e o SSE é servido pela API. Até aqui as duas pontas
conversavam por memória de processo (`observability.py`), então tudo o que o worker
emitia (fase, linha de log) morria no próprio worker: o `/ui/api/events` transmitia
só o log da API, e a tela andava porque o polling de 4s lia o banco. Num container
só (CLI, testes) as duas pontas são o mesmo processo e ninguém via a diferença.

Formato, um JSON por mensagem no canal `roqueshield:eventos` (Redis pub/sub):

    {"v": 1, "tipo": "phase" | "log" | ..., "scan_id": str | null,
     "ts": "<iso>", "dados": {...}}

Quem quiser um tipo novo registra o handler com `ao_receber(tipo, handler)` e publica
com `publicar`/`publicar_sem_esperar`. Tipo sem handler é descartado.

É telemetria ao vivo, não registro: pub/sub entrega a quem está ouvindo agora. O que
precisa sobreviver (fase, cobertura, achados) vai ao banco pelo pipeline, e a tela lê
de lá também. Por isso falha de publicação não derruba o scan: vira um contador
(`descartados`) que o `/health` pode mostrar, e não uma linha de log, porque este
módulo é chamado de dentro do processor do structlog e logar aqui seria recursão.
"""

from __future__ import annotations

import asyncio
import contextlib
import json
from collections.abc import Callable
from datetime import UTC, datetime
from typing import Any

CANAL = "roqueshield:eventos"
VERSAO = 1

Handler = Callable[[str | None, dict[str, Any]], None]

_handlers: dict[str, Handler] = {}
_cliente: Any = None
_publicando = False
_pendentes: set[asyncio.Task[None]] = set()
# Teto de publicações em voo. Um worker que loga mais rápido do que o Redis aceita
# não pode acumular task sem fim: acima disto a mensagem é descartada e contada.
TETO_EM_VOO = 1000

estatisticas: dict[str, int] = {"publicados": 0, "descartados": 0, "recebidos": 0}


def ao_receber(tipo: str, handler: Handler) -> None:
    """Registra quem trata `tipo` do lado de quem assina (um handler por tipo)."""
    _handlers[tipo] = handler


def ativar_publicacao(cliente: Any) -> None:
    """Liga a publicação neste processo (o worker chama no startup)."""
    global _cliente, _publicando
    _cliente = cliente
    _publicando = True


def desativar_publicacao() -> None:
    global _cliente, _publicando
    _cliente = None
    _publicando = False


def publicando() -> bool:
    return _publicando


def mensagem(tipo: str, scan_id: str | None, dados: dict[str, Any]) -> str:
    return json.dumps(
        {
            "v": VERSAO,
            "tipo": tipo,
            "scan_id": scan_id,
            "ts": datetime.now(UTC).isoformat(),
            "dados": dados,
        },
        default=str,
        ensure_ascii=False,
    )


async def publicar(tipo: str, scan_id: str | None, dados: dict[str, Any]) -> bool:
    """Publica e devolve se o Redis aceitou. Sem publicação ativa, devolve False."""
    cliente = _cliente
    if not _publicando or cliente is None:
        return False
    try:
        await cliente.publish(CANAL, mensagem(tipo, scan_id, dados))
    except Exception:  # noqa: BLE001  telemetria ao vivo: contada, não propagada
        estatisticas["descartados"] += 1
        return False
    estatisticas["publicados"] += 1
    return True


def publicar_sem_esperar(tipo: str, scan_id: str | None, dados: dict[str, Any]) -> None:
    """Versão síncrona para quem não é async (emit_phase, processor do structlog).

    Agenda a publicação no loop corrente e guarda a referência da task até ela
    acabar (task sem referência pode ser coletada no meio). Sem loop rodando, não há
    onde agendar: conta como descartada.
    """
    if not _publicando:
        return
    try:
        loop = asyncio.get_running_loop()
    except RuntimeError:
        estatisticas["descartados"] += 1
        return
    if len(_pendentes) >= TETO_EM_VOO:
        estatisticas["descartados"] += 1
        return
    task = loop.create_task(_publicar_task(tipo, scan_id, dados))
    _pendentes.add(task)
    task.add_done_callback(_pendentes.discard)


async def _publicar_task(tipo: str, scan_id: str | None, dados: dict[str, Any]) -> None:
    await publicar(tipo, scan_id, dados)


async def esvaziar(timeout: float = 2.0) -> None:  # noqa: ASYNC109
    """Espera as publicações em voo (o worker chama antes de desligar)."""
    if _pendentes:
        with contextlib.suppress(TimeoutError):
            await asyncio.wait_for(
                asyncio.gather(*list(_pendentes), return_exceptions=True), timeout
            )


def despachar(bruto: bytes | str) -> bool:
    """Entrega uma mensagem do canal ao handler do tipo. False se ignorada."""
    try:
        msg = json.loads(bruto)
    except (TypeError, ValueError):
        return False
    if not isinstance(msg, dict) or msg.get("v") != VERSAO:
        return False
    handler = _handlers.get(str(msg.get("tipo")))
    dados = msg.get("dados")
    if handler is None or not isinstance(dados, dict):
        return False
    scan_id = msg.get("scan_id")
    handler(scan_id if isinstance(scan_id, str) else None, dados)
    estatisticas["recebidos"] += 1
    return True


async def assinar(cliente: Any, *, reconectar_em: float = 2.0) -> None:
    """Laço da API: assina o canal e despacha cada mensagem. Roda até ser cancelado.

    Redis caiu, a conexão volta sozinha: o laço espera `reconectar_em` e assina de
    novo. O que foi publicado nesse intervalo se perde (é pub/sub), e a tela segue
    pelo banco.
    """
    while True:
        pubsub = cliente.pubsub(ignore_subscribe_messages=True)
        try:
            await pubsub.subscribe(CANAL)
            async for item in pubsub.listen():
                if item and item.get("type") == "message":
                    try:
                        despachar(item.get("data"))
                    except Exception:  # noqa: BLE001  handler quebrado não derruba o laço
                        estatisticas["descartados"] += 1
        except asyncio.CancelledError:
            raise
        except Exception:  # noqa: BLE001  queda do Redis: reassina
            await asyncio.sleep(reconectar_em)
        finally:
            with contextlib.suppress(Exception):
                await pubsub.aclose()
