"""SEC-03: fallback local→cloud respeita ALLOW_CLOUD_FALLBACK (soberania de dados)."""

from __future__ import annotations

import pytest

from orchestrator.ai import gateway


class _FakeResp:
    def __init__(self, text: str) -> None:
        msg = type("M", (), {"content": text})()
        self.choices = [type("C", (), {"message": msg})()]
        self.usage = None


async def _noop_persist(**kwargs: object) -> None:
    return None


def _local_primary_cloud_fallback(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(gateway.settings, "LLM_API_BASE", "http://localhost:1234/v1")
    monkeypatch.setattr(gateway.settings, "LLM_API_KEY", "lm-studio")  # noqa: S106
    monkeypatch.setattr(gateway.settings, "LLM_FALLBACK_MODEL", "anthropic/claude-haiku-4-5")
    monkeypatch.setattr(gateway, "_persist_ai_run", _noop_persist)


async def test_cloud_fallback_blocked_when_disabled(monkeypatch: pytest.MonkeyPatch) -> None:
    _local_primary_cloud_fallback(monkeypatch)
    monkeypatch.setattr(gateway.settings, "ALLOW_CLOUD_FALLBACK", False)
    calls: list[dict] = []

    async def fake_acompletion(**kwargs: object) -> _FakeResp:
        calls.append(kwargs)
        if kwargs.get("api_base"):
            raise TimeoutError("local down")
        return _FakeResp("cloud answer")

    monkeypatch.setattr(gateway, "acompletion", fake_acompletion)
    with pytest.raises(TimeoutError):
        await gateway.complete([{"role": "user", "content": "x"}], model="openai/qwen-local")
    assert all(c.get("api_base") for c in calls)  # nenhuma chamada cloud aconteceu


async def test_cloud_fallback_allowed_when_enabled(monkeypatch: pytest.MonkeyPatch) -> None:
    _local_primary_cloud_fallback(monkeypatch)
    monkeypatch.setattr(gateway.settings, "ALLOW_CLOUD_FALLBACK", True)
    calls: list[dict] = []

    async def fake_acompletion(**kwargs: object) -> _FakeResp:
        calls.append(kwargs)
        if kwargs.get("api_base"):
            raise TimeoutError("local down")
        return _FakeResp("cloud answer")

    monkeypatch.setattr(gateway, "acompletion", fake_acompletion)
    out = await gateway.complete([{"role": "user", "content": "x"}], model="openai/qwen-local")
    assert out == "cloud answer"
    assert any(not c.get("api_base") for c in calls)  # o fallback cloud foi exercido


async def test_erro_de_credencial_vira_ai_run_de_falha(monkeypatch: pytest.MonkeyPatch) -> None:
    """Chave ausente não é erro de rede: antes não gravava AIRun e a falha sumia no restart."""
    gravados: list[dict] = []

    async def persist(**kwargs: object) -> None:
        gravados.append(dict(kwargs))

    class ChaveAusente(Exception):
        pass

    async def fake_acompletion(**kwargs: object) -> _FakeResp:
        raise ChaveAusente("Missing Anthropic API Key")

    monkeypatch.setattr(gateway, "_persist_ai_run", persist)
    monkeypatch.setattr(gateway, "acompletion", fake_acompletion)
    monkeypatch.setattr(gateway.settings, "LLM_FALLBACK_MODEL", "anthropic/claude-haiku-4-5")
    with pytest.raises(ChaveAusente):
        await gateway.complete(
            [{"role": "user", "content": "x"}], model="anthropic/claude-opus-4-7", purpose="triage"
        )
    assert len(gravados) == 1  # só o primário; credencial errada não tenta o fallback
    run = gravados[0]
    assert run["success"] is False and run["purpose"] == "triage"
    assert "Missing Anthropic API Key" in str(run["error"])


async def test_fallback_nome_cru_usa_o_endpoint_local_do_primario(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Fallback `qwen-...` sem provedor é outro modelo do mesmo servidor local.

    Antes ia sem api_base e sem prefixo: "LLM Provider NOT provided", ou bloqueado
    como se fosse nuvem. Reverter `_fallback_route` reprova este teste.
    """
    monkeypatch.setattr(gateway.settings, "LLM_API_BASE", "http://dgx.local:8000/v1")
    monkeypatch.setattr(gateway.settings, "LLM_API_KEY", "chave-do-hub")  # noqa: S106
    monkeypatch.setattr(gateway.settings, "LLM_FALLBACK_MODEL", "no2-qwen3.6-35b-200k")
    monkeypatch.setattr(gateway.settings, "ALLOW_CLOUD_FALLBACK", False)
    monkeypatch.setattr(gateway, "_persist_ai_run", _noop_persist)
    calls: list[dict] = []

    async def fake_acompletion(**kwargs: object) -> _FakeResp:
        calls.append(kwargs)
        if kwargs["model"] == "openai/qwen3.6-35b-a3b":
            raise TimeoutError("primario caiu")
        return _FakeResp("resposta do fallback")

    monkeypatch.setattr(gateway, "acompletion", fake_acompletion)
    out = await gateway.complete([{"role": "user", "content": "x"}], model="qwen3.6-35b-a3b")
    assert out == "resposta do fallback"
    assert len(calls) == 2
    fb = calls[1]
    assert fb["model"] == "openai/no2-qwen3.6-35b-200k"
    assert fb["api_base"] == "http://dgx.local:8000/v1"
    assert fb["api_key"] == "chave-do-hub"  # noqa: S105


def test_fallback_com_provedor_cloud_continua_indo_para_a_nuvem() -> None:
    modelo, extra = gateway._fallback_route(
        None, "http://dgx.local:8000/v1", "anthropic/claude-haiku-4-5"
    )
    assert modelo == "anthropic/claude-haiku-4-5"
    assert "api_base" not in extra
