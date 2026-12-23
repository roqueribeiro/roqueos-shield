"""O Hermes no teto de tempo e as linhas de continuação dos subagentes (0.7.22).

Medido na 0.7.21, Juice Shop do lab no servidor2: a delegação abriu 3 subagentes, eles
trabalharam 26 minutos, e o teto de 30 min fechou a investigação como `falhou` com
veredito vazio. O laudo saiu só com "TimeoutError". E o grafo ficou congelado: o texto de
várias linhas dos subagentes caía em `live_linha_ilegivel` linha a linha.

Prova, com o runner falso do test_hermes_launcher:
- linha física sem cabeçalho continua o passo anterior do subagente;
- no teto, o alcançado vira relato PARCIAL, resumido no bloco fixo da cadeia quando o
  modelo responde e bruto quando não responde, nunca vazio;
- sem nada alcançado, o teto continua sendo `falhou`;
- o resultado do motor marca `partial` e só diz "explorada" se o relato disser.
"""

from __future__ import annotations

import json
from typing import Any

import pytest

from orchestrator.ai.agentic import hermes_launcher
from orchestrator.ai.agentic.hermes_ao_vivo import AgregadorHermes
from orchestrator.ai.agentic.hermes_cadeia import extrair_cadeia
from orchestrator.config import settings
from tests.unit.test_hermes_launcher import (
    LINHA_SISTEMA,
    LINHA_TOOL_USE,
    MANIFEST,
    _rodar,
    _runner_config,  # noqa: F401  (fixture autouse do runner falso)
)


@pytest.fixture(autouse=True)
def _escopo(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(settings, "LAB_ONLY", True)
    monkeypatch.setattr(settings, "TARGET_ALLOWLIST", "juice-shop")


def _transcript(texto: str) -> dict[str, Any]:
    return {
        "fonte": "transcript",
        "delegation_id": "deleg_a3468a54",
        "task_index": 0,
        "texto": texto,
    }


def _abertura() -> dict[str, Any]:
    return {
        "linhas": [
            {"fonte": "stream", "texto": LINHA_SISTEMA},
            {"fonte": "stream", "texto": LINHA_TOOL_USE},
            {"fonte": "manifesto", "delegation_id": "deleg_a3468a54", "manifest": MANIFEST},
            _transcript("01:07:42 assistant | Testando UNION na busca:"),
            _transcript("GET /rest/products/search?q=')) UNION SELECT id,email,password"),
            _transcript("-> 200, 22 linhas com e-mail e hash MD5"),
        ],
        "cursor": 6,
        "terminado": False,
    }


async def test_continuacao_entra_no_passo_anterior_do_subagente(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    fim = {
        "linhas": [{"fonte": "stream", "texto": json.dumps({"type": "result", "text": "ok"})}],
        "cursor": 7,
        "terminado": True,
    }
    doc = await _rodar(batches=[_abertura(), fim], registro={})
    sub = doc["passos"][0]["subagentes"][0]
    assert len(sub["passos"]) == 1
    texto = sub["passos"][0]["texto"]
    assert "UNION SELECT" in texto and "22 linhas" in texto


async def test_teto_vira_relato_parcial_resumido(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(hermes_launcher, "_teto_segundos", lambda: 0.0)
    pedidos: list[str] = []

    async def resumir(transcricao: str) -> str:
        pedidos.append(transcricao)
        return (
            "CADEIA DE ATAQUE:\n1. SQLi na busca confirmada por UNION\n"
            "2. Extraiu e-mails e hashes da tabela Users\n"
            "ACESSO ALCANÇADO: 22 contas com hash MD5\n"
            "IMPACTO: tomada de conta em massa\nEXPLORADA: sim"
        )

    doc = await _rodar(batches=[_abertura()], registro={}, resumir=resumir)
    assert doc["estado"] == "concluida" and doc["parcial"] is True
    assert "teto de tempo" in doc["erro"]
    assert pedidos and "UNION SELECT" in pedidos[0]
    texto = doc["veredito"]["texto"]
    assert texto.startswith("RELATO PARCIAL")
    cadeia = extrair_cadeia(texto)
    assert cadeia["attack_chain"][0].startswith("SQLi na busca")
    assert "22 contas" in (cadeia["access_gained"] or "")


async def test_teto_sem_resumo_guarda_a_transcricao(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(hermes_launcher, "_teto_segundos", lambda: 0.0)

    async def modelo_fora(transcricao: str) -> str:
        raise TimeoutError("524 do Cloudflare")

    doc = await _rodar(batches=[_abertura()], registro={}, resumir=modelo_fora)
    assert doc["estado"] == "concluida" and doc["parcial"] is True
    assert "UNION SELECT" in doc["veredito"]["texto"]


async def test_teto_sem_nada_alcancado_continua_falhou(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(hermes_launcher, "_teto_segundos", lambda: 0.0)
    vazio = {"linhas": [], "cursor": 0, "terminado": False}
    doc = await _rodar(batches=[vazio], registro={})
    assert doc["estado"] == "falhou"
    assert doc["veredito"] is None


def test_relato_parcial_nao_inventa_explorada_no_motor() -> None:
    agg = AgregadorHermes(
        "f", scan_id=None, titulo="t", alvo="juice-shop", dry_run=False, max_turnos=8
    )
    agg.fechar_parcial(TimeoutError("teto"), resumo="", transcricao="[orquestrador] mapeei /ftp")
    assert agg.doc["parcial"] is True
    cadeia = extrair_cadeia(agg.doc["veredito"]["texto"])
    # Sem "EXPLORADA: sim" no relato, o motor não pode marcar explorada por ter concluído.
    concluida, parcial = agg.doc["estado"] == "concluida", agg.doc["parcial"]
    assert cadeia.get("exploited", concluida and not parcial) is not True


# --- subagentes simultâneos = vagas do modelo -----------------------------------
# Medido em 11/12/2026: a DGX lê ~22 mil tokens em ~20 s e atende 2 pedidos por vez.
# Três subagentes em paralelo: 20,7 / 55,3 / 85,1 s até o primeiro byte; com o pai ou
# contexto maior, o último passava de 100 s e o Cloudflare devolvia 524.


def test_runner_fixa_subagentes_simultaneos_antes_de_lancar() -> None:
    from tests.unit.test_hermes_launcher import _carregar_runner

    r = _carregar_runner()
    cmd = r.comando_interno(8, 2)
    assert cmd.startswith("hermes config set delegation.max_concurrent_children 2 >/dev/null && ")
    assert "exec hermes chat" in cmd and "--max-turns 8" in cmd
    # Sem número, lança como antes; número absurdo vai para a faixa 1..10.
    assert r.comando_interno(8, None).startswith("exec hermes chat")
    assert "max_concurrent_children 10 " in r.comando_interno(8, 99)
    assert "max_concurrent_children 1 " in r.comando_interno(8, 0)
    assert r._inteiro_ou_none("x") is None


async def test_launcher_manda_o_numero_ao_runner(monkeypatch: pytest.MonkeyPatch) -> None:
    corpos: list[dict[str, Any]] = []
    import httpx

    def handler(req: httpx.Request) -> httpx.Response:
        if req.url.path == "/lancar":
            corpos.append(json.loads(req.content))
            return httpx.Response(200, json={"ok": True})
        return httpx.Response(200, json={"linhas": [], "cursor": 0, "terminado": True})

    c = httpx.AsyncClient(transport=httpx.MockTransport(handler))
    try:
        await hermes_launcher.lancar_hermes_ao_vivo(
            finding_id="f",
            alvo="juice-shop",
            objetivo="o",
            titulo="t",
            base_url="http://m/v1",
            model="m",
            api_key="lm-studio",
            max_turns=8,
            asset_type="host",
            publicar=_nada,
            cancelado=_nunca,
            cliente=c,
            max_filhos=2,
        )
    finally:
        await c.aclose()
    assert corpos[0]["max_filhos"] == 2


async def test_objetivo_pede_no_maximo_os_subagentes_do_modelo(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from orchestrator.ai.agentic import cai_expert

    recebido: dict[str, Any] = {}

    async def fake_lancar(**kw: Any) -> dict[str, Any]:
        recebido.update(kw)
        return {"estado": "concluida", "passos": [], "veredito": {"texto": "ok"}}

    monkeypatch.setattr(settings, "HERMES_SUBAGENTES_SIMULTANEOS", 2)
    monkeypatch.setattr(cai_expert.hermes_launcher, "lancar_hermes_ao_vivo", fake_lancar)

    class _F:
        id = "f"
        scan_id = None
        source_tool = "zap"
        title = "SQLi"
        severity = "high"
        payload = {"target": {"value": "juice-shop", "asset_type": "host"}}

    await cai_expert._investigate_com_hermes(_F(), "delegue", False, 8)  # type: ignore[arg-type]
    assert recebido["max_filhos"] == 2
    assert "no máximo 2 subagentes" in recebido["objetivo"]


async def _nada(agg: Any) -> None:
    return None


async def _nunca(agg: Any) -> bool:
    return False


# --- o laudo diz que é parcial, e o resumo cabe inteiro (0.7.23) ------------------
# Prova da 0.7.22: o resumo com max_tokens=1500 parou em "…respondem com o perfil do",
# antes do IMPACTO; e o executivo marcava "confirmada" sem dizer que era parcial.


async def test_resumo_pede_bloco_curto_e_tem_folga_de_tokens(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    pedidos: list[dict[str, Any]] = []

    async def complete(messages: Any, **kw: Any) -> str:
        pedidos.append({"messages": messages, **kw})
        return "CADEIA DE ATAQUE:\n1. x\nACESSO ALCANÇADO: y\nIMPACTO: z\nEXPLORADA: sim"

    monkeypatch.setattr("orchestrator.ai.gateway.complete", complete)
    await hermes_launcher._resumo_pelo_gateway("transcricao")
    assert pedidos[0]["max_tokens"] >= 4000
    assert "no máximo 8" in pedidos[0]["messages"][1]["content"]


def test_laudo_executivo_avisa_relato_parcial(tmp_path: Any) -> None:
    import uuid
    from pathlib import Path

    from orchestrator.ai.agentic.hermes_ao_vivo import MARCA_PARCIAL
    from orchestrator.domain.schemas import AssetType, Finding, Severity, Target
    from orchestrator.jobs.pipelines import ScanResult
    from orchestrator.reporting.renderer import render_executive

    r = ScanResult(
        scan_id=uuid.uuid4(), target=Target(asset_type=AssetType.URL, value="http://juice-shop")
    )
    f = Finding(
        scan_id=r.scan_id,
        target=Target(asset_type=AssetType.URL, value="http://juice-shop/rest/products/search"),
        source_tool="zap",
        source_rule_id="40018",
        title="SQL Injection",
        description="d",
        severity=Severity.HIGH,
    )
    r.findings.append(f)
    exp = {
        "engine": "hermes",
        "dry_run": False,
        "confirmed": True,
        "exploited": True,
        "access_gained": "conta admin",
        "impact": "tomada de conta",
        "attack_chain": ["bypass de login"],
        "assessment": f"{MARCA_PARCIAL}: o teto bateu",
        "partial": True,
    }
    saida = Path(str(tmp_path)) / "exec.html"
    render_executive(r, saida, exploitations={f.deduped_key: [exp]})
    html = saida.read_text(encoding="utf-8")
    assert "relato parcial" in html
    exp["partial"] = False
    render_executive(r, saida, exploitations={f.deduped_key: [exp]})
    assert "relato parcial" not in saida.read_text(encoding="utf-8")
