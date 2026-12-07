"""O motor Hermes plugado na investigação — o fio que faltava.

As peças do Hermes (parser, agregador, launcher, runner) existiam, mas nenhum fluxo
real as chamava: a investigação ao vivo rodava sempre no loop próprio (litellm). Estes
testes são o gate desse fio em `investigate_finding`:

- com o runner configurado e alvo de rede, a investigação roda NO Hermes;
- alvo fora do escopo é RECUSA e sobe — não cai para outro motor pela porta dos fundos;
- runner indisponível DEGRADA para o loop próprio (não derruba a investigação);
- sem `LLM_API_BASE` (modelo de nuvem puro), o Hermes nem entra: o loop próprio roda.
"""

from __future__ import annotations

import pytest

from orchestrator.ai.agentic import cai_expert
from orchestrator.ai.agentic.hermes_launcher import RunnerIndisponivel
from orchestrator.config import settings
from orchestrator.domain.target_validator import AlvoForaDoEscopo


class _Finding:
    id = "f1"
    scan_id = "s1"
    source_tool = "zap"
    title = "SQL injection no login"
    severity = "high"
    payload = {"target": {"value": "juice-shop", "asset_type": "host"}}


class _FindingForaDoEscopo:
    id = "f2"
    scan_id = "s1"
    source_tool = "nmap"
    title = "porta aberta"
    severity = "medium"
    payload = {"target": {"value": "banco-de-verdade.com", "asset_type": "host"}}


@pytest.fixture(autouse=True)
def _lab_e_runner(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(settings, "LAB_ONLY", True)
    monkeypatch.setattr(settings, "TARGET_ALLOWLIST", "juice-shop,dvwa")
    monkeypatch.setattr(settings, "AGENT_ENABLED", True)
    monkeypatch.setattr(settings, "HERMES_RUNNER_URL", "http://cai-kali-toolbox:8731")
    monkeypatch.setattr(settings, "HERMES_RUNNER_TOKEN", "tok")
    monkeypatch.setattr(settings, "LLM_API_BASE", "http://dgx:4000/v1")
    monkeypatch.setattr(settings, "LLM_MODEL", "custom/qwen3.6-35b")
    monkeypatch.setattr(settings, "LLM_INVESTIGATION_MODEL", "")


async def test_investigacao_roda_no_hermes_quando_configurado(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    chamado: dict[str, object] = {}

    async def fake_lancar(**kwargs: object) -> dict[str, object]:
        chamado.update(kwargs)
        return {
            "estado": "concluida",
            "veredito": "Confirmado: SQLi explorável no /login.",
            "passos": [
                {
                    "tipo": "delegacao",
                    "subagentes": [{"task_index": 0}, {"task_index": 1}],
                },
                {"tipo": "ferramenta"},
            ],
        }

    monkeypatch.setattr(cai_expert.hermes_launcher, "lancar_hermes_ao_vivo", fake_lancar)

    out = await cai_expert.investigate_finding(_Finding(), dry_run=False, max_steps=6)

    assert out["engine"] == "hermes"
    assert out["final_assessment"].startswith("Confirmado")
    assert out["commands_executed"] == 2  # dois subagentes
    # o modelo vai sem o prefixo de provider; a base e a chave vêm das settings
    assert chamado["model"] == "qwen3.6-35b"
    assert chamado["base_url"] == "http://dgx:4000/v1"
    assert chamado["alvo"] == "juice-shop"


async def test_alvo_fora_do_escopo_e_recusa_nao_cai_para_outro_motor(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # Sem mock no launcher: o `validate_target_value` de verdade é a porta de entrada.
    # Alvo fora da allowlist levanta AlvoForaDoEscopo ANTES de tocar no runner, e a
    # recusa sobe — não pode cair para outro motor (seria furar o perímetro).
    caiu_no_loop = {"sim": False}

    async def nao_deveria(*a: object, **k: object) -> dict[str, object]:
        caiu_no_loop["sim"] = True
        return {}

    monkeypatch.setattr(cai_expert, "_investigate_with_cai", nao_deveria)
    monkeypatch.setattr(cai_expert, "_investigate_fallback", nao_deveria)

    with pytest.raises(AlvoForaDoEscopo):
        await cai_expert.investigate_finding(_FindingForaDoEscopo(), dry_run=False, max_steps=6)
    assert caiu_no_loop["sim"] is False


async def test_runner_indisponivel_degrada_para_o_loop_proprio(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    async def fake_lancar(**kwargs: object) -> dict[str, object]:
        raise RunnerIndisponivel("runner recusou /lancar")

    degradou = {"sim": False}

    async def fake_loop(*a: object, **k: object) -> dict[str, object]:
        degradou["sim"] = True
        return {"engine": "agent", "transcript": [], "final_assessment": "loop próprio"}

    monkeypatch.setattr(cai_expert.hermes_launcher, "lancar_hermes_ao_vivo", fake_lancar)
    monkeypatch.setattr(cai_expert, "_investigate_with_cai", fake_loop)

    out = await cai_expert.investigate_finding(_Finding(), dry_run=False, max_steps=6)
    assert degradou["sim"] is True
    assert out["engine"] == "agent"


async def test_sem_base_url_o_hermes_nao_entra(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(settings, "LLM_API_BASE", "")

    async def nao_deveria(**kwargs: object) -> dict[str, object]:
        raise AssertionError("não devia chamar o Hermes sem endpoint OpenAI-compat")

    async def fake_loop(*a: object, **k: object) -> dict[str, object]:
        return {"engine": "agent", "transcript": [], "final_assessment": "loop próprio"}

    monkeypatch.setattr(cai_expert.hermes_launcher, "lancar_hermes_ao_vivo", nao_deveria)
    monkeypatch.setattr(cai_expert, "_investigate_with_cai", fake_loop)

    out = await cai_expert.investigate_finding(_Finding(), dry_run=False, max_steps=6)
    assert out["engine"] == "agent"
