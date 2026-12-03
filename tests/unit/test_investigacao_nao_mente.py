"""A investigação não confunde "o motor falhou" com "rodou e não achou".

Era o mesmo contrato do silêncio (.claude/rules/60), agora no loop agêntico e não num
adapter: com o agente LIGADO, o loop é o motor pedido. Se ele estourava — litellm
1.106+ importando `mcp.types.CacheableResult`, que não existe no mcp 1.x da imagem — o
`investigate_finding` engolia a exceção e devolvia um parecer sem ferramenta como se
fosse sucesso (200, `final_assessment` vazio, zero comando). Em produção isso quer
dizer que a investigação ao vivo nunca rodou e ninguém via.

Estes testes provam os dois lados: motor pedido que falha SOBE (vira HTTP 500 no
router); agente desligado de propósito usa o fallback narrativo. Teste de mutação:
religar o antigo `try/except … fallback` faz o primeiro teste reprovar.
"""

from __future__ import annotations

import pytest

from orchestrator.ai.agentic import cai_expert


class _BoomError(RuntimeError):
    pass


async def test_loop_agentico_que_falha_nao_vira_fallback_silencioso(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(cai_expert.settings, "AGENT_ENABLED", True)

    async def _boom(*_a: object, **_k: object) -> dict[str, object]:
        raise _BoomError("litellm.APIConnectionError: cannot import name 'CacheableResult'")

    chamou_fallback = False

    async def _fallback(*_a: object, **_k: object) -> dict[str, object]:
        nonlocal chamou_fallback
        chamou_fallback = True
        return {"transcript": [], "final_assessment": ""}

    monkeypatch.setattr(cai_expert, "_investigate_with_cai", _boom)
    monkeypatch.setattr(cai_expert, "_investigate_fallback", _fallback)

    with pytest.raises(_BoomError):
        await cai_expert.investigate_finding(object(), dry_run=True)  # type: ignore[arg-type]

    # A mutação (religar o except + fallback) quebra exatamente aqui: a falha do motor
    # pedido não pode ser mascarada por um 200 vazio.
    assert chamou_fallback is False


async def test_agente_desligado_usa_o_fallback_narrativo(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(cai_expert.settings, "AGENT_ENABLED", False)

    async def _nao_deveria(*_a: object, **_k: object) -> dict[str, object]:
        raise AssertionError("não devia chamar o loop agêntico com o agente desligado")

    async def _fallback(*_a: object, **_k: object) -> dict[str, object]:
        return {"transcript": [{"role": "assistant", "content": "ok"}], "final_assessment": "ok"}

    monkeypatch.setattr(cai_expert, "_investigate_with_cai", _nao_deveria)
    monkeypatch.setattr(cai_expert, "_investigate_fallback", _fallback)

    out = await cai_expert.investigate_finding(object(), dry_run=True)  # type: ignore[arg-type]
    assert out["final_assessment"] == "ok"
