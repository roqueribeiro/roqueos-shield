"""A investigação ao vivo e o pedido/resultado da triagem ao vivo.

O agente publica cada tentativa (pensou, pediu comando, coleira decidiu, veredito)
enquanto o loop roda; a triagem publica o que foi pedido ao modelo e o que ele decidiu
para cada achado. Os dois lados que importam: a tela vê o caminho inteiro, e nada sai
sem passar pelo scrubber.
"""

from __future__ import annotations

import json
from collections.abc import AsyncIterator
from types import SimpleNamespace
from typing import Any
from uuid import uuid4

import pytest
from litellm.types.utils import (
    ChatCompletionDeltaToolCall,
    Delta,
    Function,
    ModelResponseStream,
    StreamingChoices,
)

from orchestrator.ai import agente_ao_vivo, analyzer, ao_vivo, gateway
from orchestrator.ai.agentic import cai_expert
from orchestrator.config import settings
from orchestrator.domain.schemas import AssetType, Finding, Severity, Target

SEGREDO = "Authorization: Bearer abcdefghijklmnopqrstuvwxyz0123456789"


class _Docs:
    def __init__(self) -> None:
        self.docs: list[dict[str, Any]] = []

    async def __call__(self, finding_id: str, inv_id: str, doc: dict[str, Any]) -> None:
        # Cópia: o documento é reescrito a cada passo, como no Redis.
        self.docs.append(json.loads(json.dumps(doc)))


class _Finding:
    id = "f1"
    scan_id = None
    source_tool = "zap"
    title = "SQL injection no login"
    severity = "high"
    payload = {"target": {"value": "juice-shop", "asset_type": "host"}}


def _call(name: str, args: dict, cid: str = "c1") -> SimpleNamespace:
    return SimpleNamespace(id=cid, function=SimpleNamespace(name=name, arguments=json.dumps(args)))


def _msg(content: str = "", calls: list | None = None) -> SimpleNamespace:
    return SimpleNamespace(content=content, tool_calls=calls or [])


@pytest.fixture
def docs(monkeypatch: pytest.MonkeyPatch) -> _Docs:
    d = _Docs()
    monkeypatch.setattr(agente_ao_vivo, "_publicar_no_redis", d)
    monkeypatch.setattr(settings, "LAB_ONLY", True)
    monkeypatch.setattr(settings, "TARGET_ALLOWLIST", "juice-shop,dvwa")
    monkeypatch.setattr(settings, "AGENT_ENABLED", True)
    monkeypatch.setattr(settings, "AGENT_LIVE_EXECUTION", True)
    return d


def _turnos(monkeypatch: pytest.MonkeyPatch, turnos: list[SimpleNamespace]) -> list[dict]:
    it = iter(turnos)
    chamadas: list[dict] = []

    async def fake_llm(messages: Any, **kw: Any) -> SimpleNamespace:
        chamadas.append(kw)
        return next(it)

    monkeypatch.setattr("orchestrator.ai.gateway.complete_with_tools", fake_llm)
    return chamadas


async def test_cada_tentativa_aparece_em_ordem_com_a_decisao_da_coleira(
    monkeypatch: pytest.MonkeyPatch, docs: _Docs
) -> None:
    chamadas = _turnos(
        monkeypatch,
        [
            _msg(
                "vou tentar força bruta",
                [_call("run_command", {"command": ["hydra", "juice-shop"], "phase": "exploit"})],
            ),
            _msg(
                "recusado; recon primeiro",
                [
                    _call(
                        "run_command",
                        {
                            "command": ["curl", "-sI", "http://juice-shop"],
                            "phase": "recon",
                            "rationale": "ver cabeçalhos",
                        },
                        "c2",
                    )
                ],
            ),
            _msg(
                "",
                [
                    _call(
                        "conclude",
                        {
                            "confirmed": True,
                            "assessment": "cabeçalho confirma",
                            "false_positive_likelihood": 0.1,
                        },
                        "c3",
                    )
                ],
            ),
        ],
    )

    async def runner(argv: list[str]) -> tuple[int, str, str]:
        return 0, f"HTTP/1.1 200 OK\n{SEGREDO}", ""

    monkeypatch.setattr("orchestrator.ai.agentic.executor._docker_exec", runner)
    monkeypatch.setattr("orchestrator.ai.agentic.executor._local_exec", runner)

    await cai_expert.investigate_finding(_Finding(), dry_run=False, max_steps=5)

    final = docs.docs[-1]
    assert final["estado"] == "concluida"
    assert "juice-shop" in final["pedido"]
    tipos = [p["tipo"] for p in final["passos"]]
    assert tipos == ["pensamento", "comando", "pensamento", "comando", "veredito"]
    recusado, executado = [p for p in final["passos"] if p["tipo"] == "comando"]
    assert recusado["decisao"]["estado"] == "recusado" and recusado["volta"] == 1
    assert executado["decisao"]["estado"] == "executado" and executado["volta"] == 2
    assert executado["fase"] == "recon" and executado["racional"] == "ver cabeçalhos"
    assert "200 OK" in executado["decisao"]["saida"]
    # A saída do alvo é o lugar mais provável de vazar credencial.
    assert "abcdefghijklmnopqrstuvwxyz0123456789" not in json.dumps(final)
    assert final["veredito"]["confirmado"] is True
    assert final["veredito"]["falso_positivo"] == 0.1
    # Cada volta pede o texto do modelo ao vivo, marcada com a investigação.
    assert [c["ao_vivo"]["volta"] for c in chamadas] == [1, 2, 3]
    assert {c["ao_vivo"]["investigacao"] for c in chamadas} == {final["id"]}
    # Entre o pedido ao modelo e a resposta a tela via "pensando", e o comando
    # aparecia como pendente antes da coleira decidir.
    assert any(d["estado"] == "pensando" and d["volta"] == 2 for d in docs.docs)
    assert any(
        p["tipo"] == "comando" and p["decisao"]["estado"] == "pendente"
        for d in docs.docs
        for p in d["passos"]
    )


async def test_dry_run_mostra_o_comando_como_planejado(
    monkeypatch: pytest.MonkeyPatch, docs: _Docs
) -> None:
    _turnos(
        monkeypatch,
        [
            _msg(
                "",
                [
                    _call(
                        "run_command", {"command": ["nmap", "-sV", "juice-shop"], "phase": "recon"}
                    )
                ],
            ),
            _msg("", [_call("conclude", {"confirmed": False, "assessment": "plano"}, "c2")]),
        ],
    )
    await cai_expert.investigate_finding(_Finding(), dry_run=True, max_steps=5)
    final = docs.docs[-1]
    (cmd,) = [p for p in final["passos"] if p["tipo"] == "comando"]
    assert cmd["decisao"]["estado"] == "planejado"
    assert cmd["decisao"]["saida"] == ""
    assert final["dry_run"] is True


async def test_falha_do_modelo_vira_estado_falhou_e_nao_some(
    monkeypatch: pytest.MonkeyPatch, docs: _Docs
) -> None:
    async def quebra(messages: Any, **kw: Any) -> None:
        raise RuntimeError("modelo fora do ar")

    async def narrativa(*a: Any, **kw: Any) -> str:
        return "parecer"

    monkeypatch.setattr("orchestrator.ai.gateway.complete_with_tools", quebra)
    monkeypatch.setattr(cai_expert, "complete", narrativa)
    await cai_expert.investigate_finding(_Finding(), dry_run=True, max_steps=3)
    # Primeiro a investigação do agente falha e diz por quê; depois o parecer assume.
    falhas = [d for d in docs.docs if d["estado"] == "falhou"]
    assert falhas and "modelo fora do ar" in falhas[-1]["erro"]
    assert docs.docs[-1]["motor"] == "narrative"
    assert docs.docs[-1]["estado"] == "concluida"


async def test_parecer_vazio_do_fallback_nao_vira_200_vazio(
    monkeypatch: pytest.MonkeyPatch, docs: _Docs
) -> None:
    # O caso real da produção: o loop agêntico caía (litellm 1.106+ importando
    # mcp.types.CacheableResult, ausente no mcp 1.x da imagem) E o parecer narrativo
    # voltava em branco. Isso NÃO pode sair como sucesso vazio — "não rodou" disfarçado
    # de "rodou e não achou". Levanta, e o ao vivo termina em "falhou".
    async def quebra(messages: Any, **kw: Any) -> None:
        raise RuntimeError("litellm/mcp fora")

    async def vazio(*a: Any, **kw: Any) -> str:
        return "   "

    monkeypatch.setattr("orchestrator.ai.gateway.complete_with_tools", quebra)
    monkeypatch.setattr(cai_expert, "complete", vazio)
    # Mutação: remover a guarda de parecer vazio em _investigate_fallback faz isto
    # devolver um 200 com final_assessment em branco, e o pytest.raises quebra.
    with pytest.raises(RuntimeError, match="sem parecer"):
        await cai_expert.investigate_finding(_Finding(), dry_run=True, max_steps=3)
    assert docs.docs[-1]["estado"] == "falhou"


async def test_limite_de_voltas_e_dito(monkeypatch: pytest.MonkeyPatch, docs: _Docs) -> None:
    _turnos(
        monkeypatch,
        [
            _msg(
                "",
                [
                    _call(
                        "run_command",
                        {"command": ["nmap", "juice-shop"], "phase": "recon"},
                        f"c{i}",
                    )
                ],
            )
            for i in range(2)
        ],
    )
    await cai_expert.investigate_finding(_Finding(), dry_run=True, max_steps=2)
    assert docs.docs[-1]["passos"][-1]["tipo"] == "limite"


async def test_parar_a_investigacao_fecha_como_cancelada(
    monkeypatch: pytest.MonkeyPatch, docs: _Docs
) -> None:
    # O operador pediu para parar: o loop vê a marca na 1ª volta, sai sem chamar o
    # modelo e a tela fica `cancelada` — parar uma execução sem derrubar o pentest.
    class _R:
        async def get(self, k: str) -> bytes | None:
            return b"1" if ":cancelar:" in k else None

    monkeypatch.setattr(ao_vivo, "_cliente", lambda: _R())

    async def nunca(messages: Any, **kw: Any) -> None:
        raise AssertionError("o modelo não devia ser chamado após o cancelamento")

    monkeypatch.setattr("orchestrator.ai.gateway.complete_with_tools", nunca)
    await cai_expert.investigate_finding(_Finding(), dry_run=True, max_steps=5)
    final = docs.docs[-1]
    assert final["estado"] == "cancelada"
    assert final["passos"][-1]["tipo"] == "cancelado"


async def test_pedir_cancelamento_sem_investigacao_recente_diz_nao(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    class _R:
        async def get(self, k: str) -> None:
            return None

    monkeypatch.setattr(ao_vivo, "_cliente", lambda: _R())
    assert await agente_ao_vivo.pedir_cancelamento("fX") is None


async def test_pedir_cancelamento_marca_a_investigacao_mais_recente(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    store: dict[str, bytes] = {agente_ao_vivo.chave_do_achado("fX"): b"inv123"}

    class _R:
        async def get(self, k: str) -> bytes | None:
            return store.get(k)

        async def set(self, k: str, v: str, ex: int) -> None:
            store[k] = v.encode() if isinstance(v, str) else v

    monkeypatch.setattr(ao_vivo, "_cliente", lambda: _R())
    assert await agente_ao_vivo.pedir_cancelamento("fX") == "inv123"
    assert store[agente_ao_vivo.chave_cancelar("inv123")] == b"1"


async def test_sem_redis_a_investigacao_segue(monkeypatch: pytest.MonkeyPatch) -> None:
    async def fora(*a: Any) -> None:
        raise ConnectionError("redis fora")

    vivo = agente_ao_vivo.InvestigacaoAoVivo(
        "f1", scan_id=None, titulo="t", alvo="a", dry_run=True, max_voltas=1, publicar=fora
    )
    await vivo.iniciar()
    await vivo.pensamento("x")  # não levanta, e não tenta de novo
    assert vivo.passos[0]["texto"] == "x"


async def test_ler_do_achado_sem_redis_diz_indisponivel(monkeypatch: pytest.MonkeyPatch) -> None:
    class _R:
        async def get(self, k: str) -> None:
            raise ConnectionError("fora")

    monkeypatch.setattr(ao_vivo, "_cliente", lambda: _R())
    r = await agente_ao_vivo.ler_do_achado("f1")
    assert r["disponivel"] is False and r["investigacao"] is None


async def test_ler_do_achado_devolve_a_mais_recente(monkeypatch: pytest.MonkeyPatch) -> None:
    guardado: dict[str, Any] = {}

    class _R:
        async def set(self, k: str, v: str, ex: int) -> None:
            guardado[k] = v.encode()

        async def get(self, k: str) -> bytes | None:
            return guardado.get(k)

    monkeypatch.setattr(ao_vivo, "_cliente", lambda: _R())
    vivo = agente_ao_vivo.InvestigacaoAoVivo(
        "f9", scan_id=None, titulo="t", alvo="a", dry_run=True, max_voltas=1
    )
    await vivo.iniciar()
    r = await agente_ao_vivo.ler_do_achado("f9")
    assert r["disponivel"] is True and r["investigacao"]["id"] == vivo.id
    assert (await agente_ao_vivo.ler_do_achado("outro"))["investigacao"] is None


# ── a volta do agente em streaming remonta os tool_calls ─────────────────────


async def test_complete_with_tools_ao_vivo_remonta_a_chamada_de_ferramenta(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    retratos: list[dict] = []

    async def pub(scan_id: str, cid: str, retrato: dict) -> None:
        retratos.append(retrato)

    async def persist(**kw: Any) -> None:
        return None

    monkeypatch.setattr(ao_vivo, "_publicar_no_redis", pub)
    monkeypatch.setattr(gateway, "_persist_ai_run", persist)
    monkeypatch.setattr(gateway.settings, "LLM_API_BASE", "")
    pedidos: list[dict] = []

    def _tc(args: str, first: bool) -> ModelResponseStream:
        return ModelResponseStream(
            choices=[
                StreamingChoices(
                    delta=Delta(
                        content=None,
                        tool_calls=[
                            ChatCompletionDeltaToolCall(
                                id="t1" if first else None,
                                index=0,
                                type="function",
                                function=Function(
                                    name="run_command" if first else None, arguments=args
                                ),
                            )
                        ],
                    )
                )
            ]
        )

    async def fake_acompletion(**kw: Any) -> AsyncIterator[ModelResponseStream]:
        pedidos.append(kw)

        async def gen() -> AsyncIterator[ModelResponseStream]:
            yield ModelResponseStream(
                choices=[StreamingChoices(delta=Delta(content="vou olhar a porta"))]
            )
            yield _tc('{"command": ["nmap",', True)
            yield _tc(' "x"], "phase": "recon"}', False)

        return gen()

    monkeypatch.setattr(gateway, "acompletion", fake_acompletion)
    msg = await gateway.complete_with_tools(
        [{"role": "user", "content": "x"}],
        tools=[],
        model="anthropic/claude-haiku-4-5",
        scan_id=uuid4(),
        ao_vivo={"investigacao": "i1", "volta": 1},
    )
    assert pedidos[0]["stream"] is True and pedidos[0]["tool_choice"] == "auto"
    assert msg.content == "vou olhar a porta"
    assert msg.tool_calls[0].function.name == "run_command"
    assert json.loads(msg.tool_calls[0].function.arguments)["phase"] == "recon"
    assert retratos[-1]["investigacao"] == "i1"
    assert retratos[-1]["resposta"] == "vou olhar a porta"


# ── triagem: o pedido e o resultado ──────────────────────────────────────────


def _achado(titulo: str, sev: Severity = Severity.MEDIUM) -> Finding:
    return Finding(
        scan_id=uuid4(),
        source_tool="zap",
        source_rule_id="1",
        title=titulo,
        description="d",
        severity=sev,
        target=Target(asset_type=AssetType.URL, value="http://juice-shop"),
    )


async def test_triagem_publica_o_pedido_e_o_resultado_por_achado(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    a, b = _achado("XSS refletido"), _achado(f"Cabeçalho vazou {SEGREDO}")
    metas: list[dict] = []
    resultados: list[dict] = []

    async def fake_json(messages: Any, **kw: Any) -> dict:
        metas.append(kw["ao_vivo"])
        return {
            "triages": [
                {"finding_id": str(a.id), "adjusted_severity": "high", "rationale": "confirmado"},
            ]
        }

    async def pub(scan_id: str, rodada: str, resultado: dict) -> None:
        resultados.append({"rodada": rodada, **resultado})

    real = ao_vivo.publicar_resultado

    async def publicar(scan_id: Any, rodada: str, resultado: dict, **kw: Any) -> None:
        await real(scan_id, rodada, resultado, publicar=pub)

    monkeypatch.setattr(analyzer, "complete_json", fake_json)
    monkeypatch.setattr(ao_vivo, "publicar_resultado", publicar)
    monkeypatch.setattr(settings, "LLM_API_BASE", "http://lm:1234/v1")

    await analyzer.triage_batch([a, b], scan_id=uuid4())

    pedido = metas[0]["pedido"]
    assert [x["titulo"] for x in pedido["achados"]][0] == "XSS refletido"
    assert "FINDINGS" in pedido["usuario"] and pedido["sistema"]
    assert "abcdefghijklmnopqrstuvwxyz0123456789" not in json.dumps(pedido)
    (r,) = resultados
    assert r["rodada"] == metas[0]["rodada"]
    xss, outro = r["itens"]
    assert xss["antes"] == "medium" and xss["depois"] == "high"
    assert outro["sem_triagem"] is True
    assert "abcdefghijklmnopqrstuvwxyz0123456789" not in json.dumps(r)


def test_resultado_vai_para_a_chamada_que_respondeu() -> None:
    chamadas = [
        {"id": "1", "rodada": "r1", "estado": "falhou"},
        {"id": "2", "rodada": "r1", "estado": "concluida", "fallback": True},
        {"id": "3", "rodada": "r2", "estado": "falhou"},
    ]
    ao_vivo.juntar_resultados(
        chamadas,
        {
            b"r1": json.dumps({"itens": [1]}),
            b"r2": json.dumps({"itens": [2]}),
            b"rx": "ilegível{",
        },
    )
    assert "resultado" not in chamadas[0]
    assert chamadas[1]["resultado"] == {"itens": [1]}
    assert chamadas[2]["resultado"] == {"itens": [2]}
