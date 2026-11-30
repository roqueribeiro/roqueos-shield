"""Fase e log do worker chegam ao SSE da API (canal de eventos, `ai/eventos.py`).

Antes, o buffer do SSE era memória de processo e o scan roda no worker: nada que o
worker emitia chegava ao `/ui/api/events`. Estes testes simulam as duas pontas no
mesmo processo trocando o Redis por um cliente que só grava o que recebeu. A viagem
completa, num Redis de verdade, está em `tests/integration/test_eventos_redis.py`.
"""

from __future__ import annotations

import asyncio
import json
from collections.abc import AsyncIterator, Iterator

import pytest

from orchestrator.ai import eventos, observability


class _RedisDeMentira:
    def __init__(self, falha: bool = False) -> None:
        self.publicadas: list[tuple[str, str]] = []
        self.falha = falha

    async def publish(self, canal: str, msg: str) -> int:
        if self.falha:
            raise ConnectionError("redis fora")
        self.publicadas.append((canal, msg))
        return 1


@pytest.fixture(autouse=True)
def _limpo() -> Iterator[None]:
    observability._LOG_BUFFER.clear()
    observability._PHASE_BUFFER.clear()
    observability._EVENT_SIGNAL = None
    yield
    eventos.desativar_publicacao()
    observability._LOG_BUFFER.clear()
    observability._PHASE_BUFFER.clear()
    observability._EVENT_SIGNAL = None


async def _proximos(gen: AsyncIterator[str], n: int) -> list[str]:
    saida: list[str] = []
    while len(saida) < n:
        saida.append(await asyncio.wait_for(gen.__anext__(), 2))
    return saida


async def test_worker_publica_a_fase_no_canal() -> None:
    redis = _RedisDeMentira()
    eventos.ativar_publicacao(redis)

    observability.emit_phase("s1", "zap_running")
    await eventos.esvaziar()

    assert len(redis.publicadas) == 1
    canal, bruto = redis.publicadas[0]
    msg = json.loads(bruto)
    assert canal == eventos.CANAL
    assert msg["v"] == eventos.VERSAO
    assert msg["tipo"] == "phase"
    assert msg["scan_id"] == "s1"
    assert msg["dados"]["phase"] == "zap_running"


async def test_fase_que_chega_do_canal_sai_no_sse() -> None:
    """O lado da API: mensagem do worker vira `event: phase` para quem assiste."""
    gen = observability.sse_stream(scan_id="s1")
    primeira = asyncio.ensure_future(gen.__anext__())
    await asyncio.sleep(0)

    bruto = eventos.mensagem("phase", "s1", {"scan_id": "s1", "phase": "trivy_running"})
    assert eventos.despachar(bruto)

    linha = await asyncio.wait_for(primeira, 2)
    assert linha.startswith("event: phase")
    assert "trivy_running" in linha
    await gen.aclose()


async def test_sse_de_um_scan_nao_mostra_log_de_outro() -> None:
    gen = observability.sse_stream(scan_id="s1")
    primeira = asyncio.ensure_future(gen.__anext__())
    await asyncio.sleep(0)

    eventos.despachar(eventos.mensagem("log", "s2", {"event": "do.outro", "scan_id": "s2"}))
    eventos.despachar(eventos.mensagem("log", "s1", {"event": "deste.scan", "scan_id": "s1"}))

    linha = await asyncio.wait_for(primeira, 2)
    assert "deste.scan" in linha
    assert "do.outro" not in linha
    await gen.aclose()


async def test_log_do_worker_vai_redigido_e_so_com_publicacao_ligada() -> None:
    redis = _RedisDeMentira()
    observability.log_processor(None, "info", {"event": "api.sozinha"})
    await eventos.esvaziar()
    assert redis.publicadas == []  # API não publica: só assina

    eventos.ativar_publicacao(redis)
    observability.log_processor(None, "info", {"event": "nmap.port", "scan_id": "s9"})
    await eventos.esvaziar()
    assert [json.loads(m)["dados"]["event"] for _, m in redis.publicadas] == ["nmap.port"]
    assert json.loads(redis.publicadas[0][1])["scan_id"] == "s9"


async def test_redis_fora_nao_derruba_o_scan_e_fica_contado() -> None:
    eventos.ativar_publicacao(_RedisDeMentira(falha=True))
    antes = eventos.estatisticas["descartados"]

    observability.emit_phase("s1", "dedup")  # não levanta
    await eventos.esvaziar()

    assert eventos.estatisticas["descartados"] == antes + 1
    assert observability.get_phase("s1") is not None  # o buffer local segue valendo


def test_mensagem_estranha_e_ignorada() -> None:
    assert not eventos.despachar(b"nao e json")
    assert not eventos.despachar(json.dumps({"v": 99, "tipo": "phase", "dados": {}}))
    assert not eventos.despachar(eventos.mensagem("tipo_sem_handler", None, {}))
