"""POST /investigate responde 202 e a investigação roda em segundo plano.

Antes a rota segurava a request durante a investigação inteira (minutos no modo
invasor). O proxy do RoqueOS desistia antes do fim e a tela dizia "a investigação não
começou" com o motor ainda rodando. Estes testes travam o contrato novo:

- a resposta sai antes de a investigação terminar;
- o resultado ainda vai para a trilha (`investigate.commands`) e para `exploitations`;
- se a execução morrer, a tela recebe um documento `falhou` (nunca silêncio);
- `aguardar=true` mantém o contrato antigo para scripts.
"""

from __future__ import annotations

import asyncio
from contextlib import asynccontextmanager
from typing import Any
from uuid import uuid4

import pytest
from httpx import ASGITransport, AsyncClient

from orchestrator.ai import agente_ao_vivo
from orchestrator.api import deps
from orchestrator.api.routers import investigate as inv_router
from orchestrator.domain.roles import Role
from orchestrator.main import app


class _Finding:
    scan_id = None
    deduped_key = "k"
    title = "CORS"
    payload: dict[str, Any] = {"target": {"value": "http://juice-shop:3000"}}


class _Sessao:
    def __init__(self, gravados: list[object]) -> None:
        self.gravados = gravados

    async def get(self, model: object, ident: object) -> object:
        return _Finding()

    def add(self, obj: object) -> None:
        self.gravados.append(obj)

    async def commit(self) -> None:
        return None


@pytest.fixture
def ambiente(monkeypatch: pytest.MonkeyPatch) -> dict[str, Any]:
    estado: dict[str, Any] = {"audit": [], "gravados": [], "publicados": []}

    async def spy_audit(session: object, **kw: object) -> None:
        estado["audit"].append(kw)

    @asynccontextmanager
    async def sessao_falsa():  # type: ignore[no-untyped-def]
        yield _Sessao(estado["gravados"])

    async def sem_anterior(finding_id: object) -> None:
        return None

    async def publicar(fid: str, iid: str, doc: dict[str, Any]) -> None:
        estado["publicados"].append(dict(doc))

    async def ler(finding_id: object) -> dict[str, Any]:
        ultimo = estado["publicados"][-1] if estado["publicados"] else None
        return {"disponivel": True, "investigacao": ultimo}

    monkeypatch.setattr(inv_router, "log_audit_event", spy_audit)
    monkeypatch.setattr("orchestrator.persistence.db.session", sessao_falsa)
    monkeypatch.setattr(agente_ao_vivo, "id_atual_do_achado", sem_anterior)
    monkeypatch.setattr(agente_ao_vivo, "_publicar_no_redis", publicar)
    monkeypatch.setattr(agente_ao_vivo, "ler_do_achado", ler)
    app.dependency_overrides[deps.get_principal] = lambda: deps.Principal(
        id="u", email="u@x", role=Role.ADMIN, is_service=False
    )
    app.dependency_overrides[deps.get_session] = lambda: _Sessao(estado["gravados"])
    yield estado
    app.dependency_overrides.clear()


def _cliente() -> AsyncClient:
    return AsyncClient(transport=ASGITransport(app=app), base_url="http://t")


async def _esperar_segundo_plano() -> None:
    for _ in range(100):
        if not inv_router._EM_SEGUNDO_PLANO:
            return
        await asyncio.sleep(0.01)
    raise AssertionError("a investigação em segundo plano não terminou")


async def test_responde_antes_de_a_investigacao_terminar(
    ambiente: dict[str, Any], monkeypatch: pytest.MonkeyPatch
) -> None:
    liberar = asyncio.Event()

    async def demorada(finding: object, **kw: object) -> dict[str, Any]:
        await liberar.wait()
        return {
            "engine": "hermes",
            "transcript": [],
            "commands_audit": [{"cmd": "curl -H Origin:evil"}],
            "final_assessment": "explorado",
            "exploited": True,
            "attack_chain": ["CORS refletido", "leu /rest/user/whoami"],
        }

    monkeypatch.setattr("orchestrator.ai.agentic.cai_expert.investigate_finding", demorada)
    async with _cliente() as c:
        r = await asyncio.wait_for(
            c.post(f"/investigate/{uuid4()}", json={"dry_run": True, "instructions": "delegue"}),
            timeout=5,
        )
    assert r.status_code == 202
    corpo = r.json()
    assert corpo["estado"] == "aceita"
    assert corpo["acompanhar"].endswith("/agent-live")
    # A intenção foi auditada antes; o resultado ainda não existe.
    assert [a["action"] for a in ambiente["audit"]] == ["investigate.run"]
    assert ambiente["audit"][0]["metadata"]["has_instructions"] is True

    liberar.set()
    await _esperar_segundo_plano()
    acoes = [a["action"] for a in ambiente["audit"]]
    assert "investigate.commands" in acoes
    explor = [g for g in ambiente["gravados"] if type(g).__name__ == "ExploitationRow"]
    assert len(explor) == 1 and explor[0].exploited is True
    assert explor[0].attack_chain == ["CORS refletido", "leu /rest/user/whoami"]


async def test_falha_em_segundo_plano_vira_documento_falhou(
    ambiente: dict[str, Any], monkeypatch: pytest.MonkeyPatch
) -> None:
    async def quebra(finding: object, **kw: object) -> dict[str, Any]:
        raise RuntimeError("alvo fora do escopo")

    monkeypatch.setattr("orchestrator.ai.agentic.cai_expert.investigate_finding", quebra)
    async with _cliente() as c:
        r = await c.post(f"/investigate/{uuid4()}", json={"dry_run": True})
    assert r.status_code == 202
    await _esperar_segundo_plano()
    assert ambiente["publicados"], "a tela precisa receber o estado falhou"
    doc = ambiente["publicados"][-1]
    assert doc["estado"] == "falhou"
    assert "alvo fora do escopo" in doc["erro"]
    assert "investigate.failed" in [a["action"] for a in ambiente["audit"]]


async def test_falha_depois_de_publicar_fecha_a_investigacao_aberta(
    ambiente: dict[str, Any], monkeypatch: pytest.MonkeyPatch
) -> None:
    async def publica_e_quebra(finding: object, **kw: object) -> dict[str, Any]:
        await agente_ao_vivo._publicar_no_redis(
            "f", "nova", {"id": "nova", "estado": "agindo", "volta": 2, "passos": []}
        )
        raise RuntimeError("runner caiu")

    monkeypatch.setattr("orchestrator.ai.agentic.cai_expert.investigate_finding", publica_e_quebra)
    async with _cliente() as c:
        await c.post(f"/investigate/{uuid4()}", json={"dry_run": True})
    await _esperar_segundo_plano()
    doc = ambiente["publicados"][-1]
    assert doc["id"] == "nova" and doc["estado"] == "falhou"
    assert doc["passos"][-1]["tipo"] == "erro"


async def test_investigacao_ja_terminada_nao_e_reescrita(
    ambiente: dict[str, Any], monkeypatch: pytest.MonkeyPatch
) -> None:
    async def conclui_e_quebra(finding: object, **kw: object) -> dict[str, Any]:
        await agente_ao_vivo._publicar_no_redis("f", "nova", {"id": "nova", "estado": "concluida"})
        raise RuntimeError("falhou ao montar a resposta")

    monkeypatch.setattr("orchestrator.ai.agentic.cai_expert.investigate_finding", conclui_e_quebra)
    async with _cliente() as c:
        await c.post(f"/investigate/{uuid4()}", json={"dry_run": True})
    await _esperar_segundo_plano()
    assert [d["estado"] for d in ambiente["publicados"]] == ["concluida"]


async def test_aguardar_mantem_o_contrato_antigo(
    ambiente: dict[str, Any], monkeypatch: pytest.MonkeyPatch
) -> None:
    async def rapida(finding: object, **kw: object) -> dict[str, Any]:
        return {"transcript": [{"role": "tool"}], "final_assessment": "ok", "confirmed": True}

    monkeypatch.setattr("orchestrator.ai.agentic.cai_expert.investigate_finding", rapida)
    async with _cliente() as c:
        r = await c.post(f"/investigate/{uuid4()}?aguardar=true", json={"dry_run": True})
    assert r.status_code == 200
    corpo = r.json()
    assert corpo["final_assessment"] == "ok" and corpo["confirmed"] is True
    assert not inv_router._EM_SEGUNDO_PLANO
