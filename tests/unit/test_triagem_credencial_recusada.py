"""Credencial recusada para a triagem no primeiro lote, uma vez, com orientação.

Shield do RoqueOS, 08/12/2026: a conexão de IA apontava para o gateway LiteLLM das DGX
sem chave virtual. Os 54 lotes de uma varredura foram ao gateway, um por um, e cada um
voltou em 0,1 s com o mesmo "LiteLLM Virtual Key expected". A tela encheu de cartão
vermelho e ninguém sabia o que fazer. Aqui: o primeiro 401 corta os lotes que ainda não
saíram, e o motivo que chega ao relatório diz o que configurar.
"""

from __future__ import annotations

import json
from typing import Any
from uuid import uuid4

import httpx
import litellm
import pytest

from orchestrator.ai import analyzer, ao_vivo
from orchestrator.domain.schemas import AssetType, Confidence, Finding, Severity, Target


def _achado(i: int) -> Finding:
    return Finding(
        scan_id=uuid4(),
        target=Target(asset_type=AssetType.URL, value="https://app.example"),
        source_tool="zap",
        title=f"achado {i}",
        description="d",
        severity=Severity.HIGH,
        confidence=Confidence.FIRM,
    )


def _erro_401(texto: str) -> litellm.AuthenticationError:
    return litellm.AuthenticationError(
        message=texto,
        llm_provider="openai",
        model="openai/qwen",
        response=httpx.Response(401, request=httpx.Request("POST", "http://gw/v1")),
    )


class _Gateway:
    def __init__(self, erro: BaseException | None) -> None:
        self.chamadas = 0
        self.erro = erro

    async def complete_json(self, messages: list[dict[str, Any]], **kw: Any) -> dict[str, Any]:
        self.chamadas += 1
        if self.erro is not None:
            raise self.erro
        achados = json.loads(messages[1]["content"].split("FINDINGS:\n", 1)[1])
        return {
            "triages": [
                {"finding_id": a["finding_id"], "adjusted_severity": "low", "rationale": "ok"}
                for a in achados
            ]
        }


@pytest.fixture
def gateway(monkeypatch: pytest.MonkeyPatch) -> Any:
    def montar(erro: BaseException | None, teto: int = 1) -> _Gateway:
        g = _Gateway(erro)
        monkeypatch.setattr(analyzer, "complete_json", g.complete_json)
        monkeypatch.setattr(analyzer.settings, "LLM_MODEL", "openai/qwen")
        monkeypatch.setattr(analyzer.settings, "LLM_API_BASE", "http://gw/v1")
        monkeypatch.setattr(analyzer.settings, "AI_TRIAGE_CONCURRENCY", teto)
        return g

    return montar


VIRTUAL = (
    "litellm.AuthenticationError: OpenAIException - LiteLLM Virtual Key expected. "
    "Received=****, expected to start with 'sk-'."
)


async def test_chave_recusada_para_no_primeiro_lote(gateway: Any) -> None:
    g = gateway(_erro_401(VIRTUAL))
    achados = [_achado(i) for i in range(54 * 6)]  # 54 lotes, como no print

    await analyzer.triage_batch(achados, batch_size=6, skip_severities=set())

    assert g.chamadas == 1
    assert all(f.ai_triage is not None for f in achados)
    motivo = achados[-1].ai_triage.rationale  # type: ignore[union-attr]
    assert "chave virtual" in motivo and "sk-" in motivo and "LLM_API_KEY" in motivo


async def test_com_teto_maior_so_os_que_ja_sairam_falham(gateway: Any) -> None:
    g = gateway(_erro_401("Incorrect API key provided"), teto=4)
    achados = [_achado(i) for i in range(20 * 6)]

    await analyzer.triage_batch(achados, batch_size=6, skip_severities=set())

    assert g.chamadas <= 4
    motivo = achados[-1].ai_triage.rationale  # type: ignore[union-attr]
    assert "recusou a credencial" in motivo


async def test_erro_passageiro_nao_interrompe(gateway: Any) -> None:
    g = gateway(TimeoutError("o modelo não respondeu"))
    achados = [_achado(i) for i in range(5 * 6)]

    await analyzer.triage_batch(achados, batch_size=6, skip_severities=set())

    assert g.chamadas == 5


def test_orientacao_so_para_credencial() -> None:
    assert ao_vivo.orientacao_de_credencial(_erro_401(VIRTUAL)) is not None
    assert ao_vivo.orientacao_de_credencial(TimeoutError("x")) is None


async def test_cartao_ao_vivo_diz_o_que_fazer() -> None:
    publicados: list[dict[str, Any]] = []

    async def publicar(_scan: str, _id: str, retrato: dict[str, Any]) -> None:
        publicados.append(retrato)

    chamada = ao_vivo.ChamadaAoVivo(uuid4(), purpose="triage", model="openai/q", publicar=publicar)
    await chamada.falhar(_erro_401(VIRTUAL))

    erro = publicados[-1]["erro"]
    assert "Virtual Key expected" in erro
    assert "Configure a chave da conexão de IA" in erro
