"""Observability primitives — log ring buffer + phase emitter + SSE stream.

Os buffers são do processo, e o SSE lê deles. Quem roda o scan é o worker, então o
worker PUBLICA fase e log no canal de eventos (`ai/eventos.py`) e a API, que assina o
canal no lifespan, deita cada mensagem nos próprios buffers. Num processo só (CLI,
testes) não há publicação ativa e tudo fica local, como antes. Reseta no restart.
"""

from __future__ import annotations

import asyncio
import json
from collections import deque
from collections.abc import AsyncIterator, MutableMapping
from datetime import UTC, datetime
from typing import Any

from orchestrator.ai import eventos

# Ring buffer de logs (últimas 1000 linhas estruturadas)
_LOG_BUFFER: deque[dict[str, Any]] = deque(maxlen=1000)

# Última atualização de fase por scan_id
_PHASE_BUFFER: dict[str, dict[str, Any]] = {}

# Asyncio event que dispara quando algo novo chega (logs ou phase)
_EVENT_SIGNAL: asyncio.Event | None = None


def _signal() -> asyncio.Event:
    """Cria/retorna o event signal (lazy — precisa de loop async)."""
    global _EVENT_SIGNAL
    if _EVENT_SIGNAL is None:
        _EVENT_SIGNAL = asyncio.Event()
    return _EVENT_SIGNAL


def log_processor(
    _logger: Any, _method_name: str, event_dict: MutableMapping[str, Any]
) -> MutableMapping[str, Any]:
    """structlog processor — appenda no ring buffer e propaga.

    Não modifica `event_dict` (devolve igual). Só escuta.
    """
    snapshot = dict(event_dict)
    snapshot["_received_at"] = datetime.now(UTC).isoformat()
    _registrar_log(snapshot)
    if eventos.publicando() and not str(snapshot.get("event", "")).startswith("ui.sse"):
        sid = snapshot.get("scan_id")
        eventos.publicar_sem_esperar("log", str(sid) if sid else None, snapshot)
    return event_dict


def _acordar() -> None:
    try:
        _signal().set()
    except RuntimeError:
        # Sem loop async corrente (ex: import-time logs) — ignora
        pass


def _registrar_log(snapshot: dict[str, Any]) -> None:
    _LOG_BUFFER.append(snapshot)
    _acordar()


def _registrar_fase(scan_id: str, snapshot: dict[str, Any]) -> None:
    _PHASE_BUFFER[scan_id] = snapshot
    _acordar()


def _log_de_outro_processo(_scan_id: str | None, dados: dict[str, Any]) -> None:
    _registrar_log(dados)


def _fase_de_outro_processo(scan_id: str | None, dados: dict[str, Any]) -> None:
    if scan_id and isinstance(dados.get("phase"), str):
        _registrar_fase(scan_id, dados)


eventos.ao_receber("log", _log_de_outro_processo)
eventos.ao_receber("phase", _fase_de_outro_processo)


def emit_phase(scan_id: str, phase: str, progress: int | None = None) -> None:
    """Pipeline chama isso em cada transição de fase.

    Não persiste no DB (isso é responsabilidade do `_update_phase` no pipeline);
    apenas notifica consumidores SSE em tempo real.
    """
    snapshot = {
        "scan_id": scan_id,
        "phase": phase,
        "progress": progress,
        "ts": datetime.now(UTC).isoformat(),
    }
    _registrar_fase(scan_id, snapshot)
    eventos.publicar_sem_esperar("phase", scan_id, snapshot)


def get_recent_logs(limit: int = 200) -> list[dict[str, Any]]:
    """Retorna últimos N logs do buffer (mais recentes no fim)."""
    return list(_LOG_BUFFER)[-limit:]


def get_phase(scan_id: str) -> dict[str, Any] | None:
    return _PHASE_BUFFER.get(scan_id)


async def sse_stream(scan_id: str | None = None, max_idle_seconds: int = 30) -> AsyncIterator[str]:
    """Async generator que emite linhas SSE (`data: {...}\\n\\n`).

    - Logs novos: emite `event: log` com payload JSON.
    - Phase update do scan_id (se passado): emite `event: phase`.
    - Heartbeat: a cada 15s emite `: keepalive\\n\\n` pra manter conexão viva.
    """
    last_log_idx = len(_LOG_BUFFER)
    last_phase_seen: dict[str, str] = {}

    # primeira emissão: snapshot inicial
    if scan_id and (cur := _PHASE_BUFFER.get(scan_id)):
        yield f"event: phase\ndata: {json.dumps(cur)}\n\n"
        last_phase_seen[scan_id] = cur["phase"]

    while True:
        ev = _signal()
        try:
            await asyncio.wait_for(ev.wait(), timeout=15.0)
        except TimeoutError:
            # heartbeat
            yield ": keepalive\n\n"
            continue
        ev.clear()

        # Novos logs
        cur_len = len(_LOG_BUFFER)
        if cur_len > last_log_idx:
            new = list(_LOG_BUFFER)[last_log_idx - cur_len :]  # slice negativo
            for entry in new:
                # filtro mínimo: descartar mensagens internas do servidor SSE
                if str(entry.get("event", "")).startswith("ui.sse"):
                    continue
                # Com o log do worker chegando, o buffer mistura os scans que rodam
                # ao mesmo tempo (o arq roda até quatro jobs). Quem pediu um scan vê
                # as linhas dele: as que o job amarrou com o mesmo `scan_id`.
                if scan_id and str(entry.get("scan_id") or "") != scan_id:
                    continue
                yield f"event: log\ndata: {json.dumps(entry, default=str)}\n\n"
            last_log_idx = cur_len

        # Phase update do scan_id solicitado
        if scan_id and (cur := _PHASE_BUFFER.get(scan_id)):
            if last_phase_seen.get(scan_id) != cur.get("phase") or True:
                # sempre emite — UI filtra. Inclui progress changes.
                yield f"event: phase\ndata: {json.dumps(cur)}\n\n"
                last_phase_seen[scan_id] = cur["phase"]
