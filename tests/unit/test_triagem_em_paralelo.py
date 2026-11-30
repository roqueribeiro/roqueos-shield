"""Lotes de triagem vão ao modelo em paralelo, com teto por provedor.

Em série, 346 achados (58 lotes de 6) no shield central em 19/11/2026 passaram do
job_timeout de 3600 s do arq e o scan morreu na triagem. Aqui: o teto segura quantos
lotes estão no modelo ao mesmo tempo; endpoint local fica em 1 por padrão; um lote que
falha não leva os outros, e os achados dele recebem a triagem determinística.
"""

from __future__ import annotations

import asyncio
from typing import Any
from uuid import uuid4

import pytest

from orchestrator.ai import analyzer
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


class _Modelo:
    """Responde cada lote depois de uma pausa e mede quantos estavam no ar juntos."""

    def __init__(self, falhar_lote: int | None = None) -> None:
        self.agora = 0
        self.pico = 0
        self.falhar_lote = falhar_lote

    async def complete_json(self, messages: list[dict[str, Any]], **kw: Any) -> dict[str, Any]:
        self.agora += 1
        self.pico = max(self.pico, self.agora)
        try:
            await asyncio.sleep(0.02)
        finally:
            self.agora -= 1
        if kw["ao_vivo"]["lote"] == self.falhar_lote:
            raise TimeoutError("o modelo não respondeu")
        import json

        achados = json.loads(messages[1]["content"].split("FINDINGS:\n", 1)[1])
        return {
            "triages": [
                {"finding_id": a["finding_id"], "adjusted_severity": "low", "rationale": "ok"}
                for a in achados
            ]
        }


@pytest.fixture
def modelo(monkeypatch: pytest.MonkeyPatch) -> Any:
    def montar(falhar_lote: int | None = None, teto: int = 0, base: str = "") -> _Modelo:
        m = _Modelo(falhar_lote)
        monkeypatch.setattr(analyzer, "complete_json", m.complete_json)
        monkeypatch.setattr(analyzer.settings, "ANTHROPIC_API_KEY", "sk-teste")
        monkeypatch.setattr(analyzer.settings, "LLM_MODEL", "anthropic/claude-x")
        monkeypatch.setattr(analyzer.settings, "AI_TRIAGE_CONCURRENCY", teto)
        monkeypatch.setattr(analyzer.settings, "LLM_API_BASE", base)
        return m

    return montar


async def test_lotes_vao_juntos_ate_o_teto(modelo: Any) -> None:
    m = modelo(teto=3)
    achados = [_achado(i) for i in range(30)]  # 5 lotes de 6
    await analyzer.triage_batch(achados, batch_size=6, skip_severities=set())

    assert m.pico == 3
    assert all(f.ai_triage and f.ai_triage.adjusted_severity == Severity.LOW for f in achados)


async def test_nuvem_sem_teto_declarado_usa_o_padrao(modelo: Any) -> None:
    m = modelo()
    await analyzer.triage_batch([_achado(i) for i in range(60)], batch_size=6)
    assert m.pico == analyzer.CONCORRENCIA_NUVEM


async def test_endpoint_local_vai_um_lote_por_vez(modelo: Any) -> None:
    m = modelo(base="http://host.docker.internal:1234/v1")
    await analyzer.triage_batch([_achado(i) for i in range(30)], batch_size=6)
    assert m.pico == 1


def test_teto_automatico_por_provedor(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(analyzer.settings, "AI_TRIAGE_CONCURRENCY", 0)
    monkeypatch.setattr(analyzer.settings, "LLM_API_BASE", "")
    assert analyzer.concorrencia_da_triagem("ollama/qwen2.5") == 1
    assert analyzer.concorrencia_da_triagem("lm_studio/qwen") == 1
    assert analyzer.concorrencia_da_triagem("anthropic/claude-x") == analyzer.CONCORRENCIA_NUVEM
    monkeypatch.setattr(analyzer.settings, "AI_TRIAGE_CONCURRENCY", 6)
    assert analyzer.concorrencia_da_triagem("ollama/qwen2.5") == 6


async def test_lote_que_falha_nao_leva_os_outros(modelo: Any) -> None:
    modelo(falhar_lote=2, teto=4)
    achados = [_achado(i) for i in range(18)]  # 3 lotes
    await analyzer.triage_batch(achados, batch_size=6, skip_severities=set())

    do_lote_2 = achados[6:12]
    resto = achados[:6] + achados[12:]
    assert all(f.ai_triage and f.ai_triage.model_used == analyzer.settings.LLM_MODEL for f in resto)
    assert all(
        f.ai_triage and f.ai_triage.model_used == analyzer.TRIAGEM_DETERMINISTICA for f in do_lote_2
    )
    assert all("não respondeu" in (f.ai_triage.rationale if f.ai_triage else "") for f in do_lote_2)
