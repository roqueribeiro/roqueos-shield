"""Cancelar um pentest, e o cancelamento SOBREVIVER ao restart da stack.

O bug do Roque: parar uma execução só parava o cliente; quando a stack do shield subia
de novo, o worker re-executava o job do zero e a execução "parada" voltava. O conserto
grava `cancel_requested` no Postgres; o `run_scan_job` o checa no início e NÃO retoma.

A suíte roda em SQLite; aqui o teste afirma o COMPORTAMENTO: a rota marca o
cancelamento, e a função que o worker chama ao (re)começar fecha o scan como `canceled`
em vez de rodar. O abort do arq é melhor-esforço (sem Redis no teste) e não pode
derrubar a rota.
"""

from __future__ import annotations

import uuid

import pytest
from httpx import ASGITransport, AsyncClient

from orchestrator.api import deps
from orchestrator.domain.roles import Role
from orchestrator.jobs import workers
from orchestrator.main import app
from orchestrator.persistence.db import init_db, session
from orchestrator.persistence.models import ScanRow, ScanState, TargetRow


async def _criar_scan(state: str) -> uuid.UUID:
    scan_id = uuid.uuid4()
    async with session() as s:
        alvo = TargetRow(asset_type="host", value=f"alvo-{scan_id}.test")
        s.add(alvo)
        await s.flush()
        s.add(ScanRow(id=scan_id, target_id=alvo.id, state=state))
        await s.commit()
    return scan_id


def _admin() -> None:
    app.dependency_overrides[deps.get_principal] = lambda: deps.Principal(
        id="u1", email="admin@x", role=Role.ADMIN, is_service=True
    )


async def test_cancelar_running_persiste_e_nao_retoma_no_restart(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    await init_db()

    # Sem Redis no teste: o abort é melhor-esforço e não pode quebrar a rota.
    async def _sem_pool(*a: object, **k: object) -> object:
        raise ConnectionError("sem redis no teste")

    monkeypatch.setattr("orchestrator.api.routers.scans.create_pool", _sem_pool)

    scan_id = await _criar_scan(ScanState.RUNNING.value)
    _admin()
    try:
        async with AsyncClient(transport=ASGITransport(app=app), base_url="http://t") as client:
            resp = await client.post(f"/scans/{scan_id}/cancel")
    finally:
        app.dependency_overrides.pop(deps.get_principal, None)
    assert resp.status_code == 200, resp.text

    # Marca persistida; running segue running até o worker/abort fechar.
    async with session() as s:
        row = await s.get(ScanRow, scan_id)
        assert row is not None and row.cancel_requested is True

    # Restart da stack: o worker (re)começa o job e vê o cancelamento → fecha como
    # canceled em vez de rodar. ESTE é o check que mata o "voltou sozinho".
    assert await workers._cancelado_antes_de_comecar(scan_id) is True
    async with session() as s:
        row = await s.get(ScanRow, scan_id)
        assert row is not None and row.state == ScanState.CANCELED.value
        assert row.finished_at is not None


async def test_cancelar_pending_fecha_na_hora(monkeypatch: pytest.MonkeyPatch) -> None:
    await init_db()

    async def _sem_pool(*a: object, **k: object) -> object:
        raise ConnectionError("sem redis no teste")

    monkeypatch.setattr("orchestrator.api.routers.scans.create_pool", _sem_pool)

    scan_id = await _criar_scan(ScanState.PENDING.value)
    _admin()
    try:
        async with AsyncClient(transport=ASGITransport(app=app), base_url="http://t") as client:
            resp = await client.post(f"/scans/{scan_id}/cancel")
    finally:
        app.dependency_overrides.pop(deps.get_principal, None)
    assert resp.status_code == 200, resp.text
    async with session() as s:
        row = await s.get(ScanRow, scan_id)
        assert row is not None and row.state == ScanState.CANCELED.value


async def test_cancelar_scan_que_ja_terminou_recusa() -> None:
    await init_db()
    scan_id = await _criar_scan(ScanState.DONE.value)
    _admin()
    try:
        async with AsyncClient(transport=ASGITransport(app=app), base_url="http://t") as client:
            resp = await client.post(f"/scans/{scan_id}/cancel")
    finally:
        app.dependency_overrides.pop(deps.get_principal, None)
    assert resp.status_code == 409, resp.text
