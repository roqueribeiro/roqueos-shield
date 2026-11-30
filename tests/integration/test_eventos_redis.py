"""Fase do worker chega à API por um Redis de verdade (job Postgres real do CI).

Roda quando `REDIS_TEST_URL` existe; o CI sobe o Redis como serviço do job.
"""

from __future__ import annotations

import asyncio
import os
from typing import Any

import pytest

from orchestrator.ai import eventos, observability


@pytest.mark.skipif(not os.environ.get("REDIS_TEST_URL"), reason="sem REDIS_TEST_URL")
async def test_viagem_completa_pelo_redis() -> None:
    """Worker e API com clientes separados num Redis de verdade."""
    from redis.asyncio import Redis

    url = os.environ["REDIS_TEST_URL"]
    do_worker: Any = Redis.from_url(url)
    da_api: Any = Redis.from_url(url)
    assinatura = asyncio.create_task(eventos.assinar(da_api))
    try:
        # espera a assinatura existir antes de publicar (pub/sub não guarda nada)
        for _ in range(100):
            if (await do_worker.pubsub_numsub(eventos.CANAL))[0][1] > 0:
                break
            await asyncio.sleep(0.02)
        eventos.ativar_publicacao(do_worker)

        observability._PHASE_BUFFER.clear()
        eventos.publicar_sem_esperar("phase", "sx", {"scan_id": "sx", "phase": "reporting"})
        for _ in range(100):
            if observability.get_phase("sx"):
                break
            await asyncio.sleep(0.02)
        assert (observability.get_phase("sx") or {}).get("phase") == "reporting"
    finally:
        assinatura.cancel()
        with pytest.raises(asyncio.CancelledError):
            await assinatura
        await do_worker.aclose()
        await da_api.aclose()
        eventos.desativar_publicacao()
