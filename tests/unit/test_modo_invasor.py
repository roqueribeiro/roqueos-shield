"""Modo invasor — o agente EXPLORA e invade, não só confirma.

O Roque pediu (10/12/2026) que a etapa de IA não ficasse em "confirme se a brecha é
real": tem de explorar o achado, tentar explorá-lo, pivotar e medir até onde um atacante
chega, e o laudo tem de trazer essa cadeia. Estes testes são o gate disso, junto com os
três bugs que andavam na mesma frente:

- o objetivo do Hermes manda EXPLORAR e PIVOTAR (não só confirmar);
- `dry_run=true` nunca cai no Hermes (ele roda em `--yolo`, sem planejar);
- o veredito-objeto do agregador chega ao `final_assessment` (bug do dict x str);
- uma execução do Hermes produz `commands_audit` (a trilha que faltava);
- a ferramenta `conclude` e o resultado carregam a cadeia de ataque;
- `concluir` do ao vivo guarda acesso/impacto/cadeia;
- o laudo executivo renderiza a cadeia de exploração.
"""

from __future__ import annotations

import uuid

import pytest

from orchestrator.ai.agentic import cai_expert
from orchestrator.config import settings


class _Finding:
    id = "f1"
    scan_id = "s1"
    source_tool = "zap"
    title = "SQL injection no login"
    severity = "high"
    deduped_key = "k-sqli"
    payload = {"target": {"value": "juice-shop", "asset_type": "host"}}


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


async def test_objetivo_manda_explorar_e_pivotar_nao_so_confirmar(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    capturado: dict[str, object] = {}

    async def fake_lancar(**kwargs: object) -> dict[str, object]:
        capturado.update(kwargs)
        return {"estado": "concluida", "veredito": {"texto": "ok"}, "passos": []}

    monkeypatch.setattr(cai_expert.hermes_launcher, "lancar_hermes_ao_vivo", fake_lancar)
    await cai_expert.investigate_finding(_Finding(), dry_run=False, max_steps=6)

    objetivo = str(capturado["objetivo"]).lower()
    assert "explore" in objetivo and "pivote" in objetivo
    assert "cadeia de ataque" in objetivo
    # o enquadramento de auditor saiu: não é mais "confirme por evidência se é real"
    assert "confirme por evidência se é real" not in objetivo


async def test_dry_run_nunca_cai_no_hermes(monkeypatch: pytest.MonkeyPatch) -> None:
    """Hermes roda em --yolo, sem modo de planejar: dry_run honra o laço com coleira."""

    async def nao_deveria(**kwargs: object) -> dict[str, object]:
        raise AssertionError("dry_run=true não pode lançar o Hermes (ele executa de verdade)")

    async def fake_loop(*a: object, **k: object) -> dict[str, object]:
        return {"engine": "agent", "transcript": [], "final_assessment": "planejado"}

    monkeypatch.setattr(cai_expert.hermes_launcher, "lancar_hermes_ao_vivo", nao_deveria)
    monkeypatch.setattr(cai_expert, "_investigate_with_cai", fake_loop)

    out = await cai_expert.investigate_finding(_Finding(), dry_run=True, max_steps=6)
    assert out["engine"] == "agent"


async def test_veredito_objeto_chega_ao_final_assessment(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Bug do dict x str: o agregador guarda o veredito como objeto, e o motor lia só str."""

    async def fake_lancar(**kwargs: object) -> dict[str, object]:
        return {
            "estado": "concluida",
            "veredito": {"texto": "Invadi: dump do banco via SQLi no /login.", "exit_code": 0},
            "passos": [],
        }

    monkeypatch.setattr(cai_expert.hermes_launcher, "lancar_hermes_ao_vivo", fake_lancar)
    out = await cai_expert.investigate_finding(_Finding(), dry_run=False, max_steps=6)
    assert out["final_assessment"] == "Invadi: dump do banco via SQLi no /login."
    assert "Hermes concluiu em" not in out["final_assessment"]


async def test_hermes_gera_commands_audit(monkeypatch: pytest.MonkeyPatch) -> None:
    """A execução do Hermes passa a deixar rastro de comando na auditoria."""

    async def fake_lancar(**kwargs: object) -> dict[str, object]:
        return {
            "estado": "concluida",
            "veredito": {"texto": "ok"},
            "passos": [
                {
                    "tipo": "ferramenta",
                    "nome": "curl",
                    "entrada": "curl juice-shop",
                    "estado": "concluida",
                },
                {
                    "tipo": "delegacao",
                    "subagentes": [
                        {
                            "goal": "dump do banco",
                            "estado": "concluida",
                            "passos": [{"tipo": "assistant", "texto": "sqlmap --dump"}],
                        }
                    ],
                },
                {"tipo": "pensamento", "texto": "não é comando"},
            ],
        }

    monkeypatch.setattr(cai_expert.hermes_launcher, "lancar_hermes_ao_vivo", fake_lancar)
    out = await cai_expert.investigate_finding(_Finding(), dry_run=False, max_steps=6)
    audit = out["commands_audit"]
    tipos = {a["kind"] for a in audit}
    assert tipos == {"tool", "delegation", "subagent_step"}
    assert any(a.get("entrada") == "curl juice-shop" for a in audit)
    assert any(a.get("texto") == "sqlmap --dump" for a in audit)
    # o "pensamento" não vira comando
    assert all(a.get("subtipo") != "pensamento" for a in audit)


def test_conclude_tem_a_cadeia_de_ataque() -> None:
    conclude = next(t for t in cai_expert._TOOLS if t["function"]["name"] == "conclude")
    props = conclude["function"]["parameters"]["properties"]
    for campo in ("exploited", "access_gained", "impact", "attack_chain"):
        assert campo in props, f"conclude não oferece {campo}"


def test_agent_result_carrega_o_alcance() -> None:
    r = cai_expert._agent_result(
        [],
        "parecer",
        3,
        2,
        False,
        confirmed=True,
        exploited=True,
        access_gained="admin",
        impact="dump do banco",
        attack_chain=["login", "dump"],
    )
    assert r["exploited"] is True
    assert r["access_gained"] == "admin"
    assert r["attack_chain"] == ["login", "dump"]


async def test_concluir_ao_vivo_guarda_acesso_impacto_cadeia() -> None:
    from orchestrator.ai.agente_ao_vivo import InvestigacaoAoVivo

    vivo = InvestigacaoAoVivo(
        "f1", scan_id=None, titulo="t", alvo="juice-shop", dry_run=False, max_voltas=6
    )
    await vivo.concluir(
        confirmado=True,
        falso_positivo=None,
        avaliacao="invadi",
        proximos=None,
        explorado=True,
        acesso="conta admin",
        impacto="dump",
        cadeia=["login", "escalou"],
    )
    v = vivo.doc["veredito"]
    assert v["explorado"] is True
    assert v["acesso"] == "conta admin"
    assert v["cadeia"] == ["login", "escalou"]


def test_laudo_executivo_mostra_a_cadeia_de_exploracao(tmp_path: object) -> None:
    from pathlib import Path

    from orchestrator.domain.schemas import AssetType, Finding, Severity, Target
    from orchestrator.jobs.pipelines import ScanResult
    from orchestrator.reporting.renderer import render_executive

    r = ScanResult(
        scan_id=uuid.uuid4(), target=Target(asset_type=AssetType.URL, value="https://app.test")
    )
    f = Finding(
        scan_id=r.scan_id,
        target=Target(asset_type=AssetType.URL, value="https://app.test/login"),
        source_tool="zap",
        source_rule_id="1",
        title="SQLi no login",
        description="d",
        severity=Severity.HIGH,
    )
    r.findings.append(f)

    exploitations = {
        f.deduped_key: [
            {
                "engine": "hermes",
                "dry_run": False,
                "confirmed": True,
                "exploited": True,
                "access_gained": "conta admin e dump de usuarios",
                "impact": "acesso total ao banco de clientes",
                "attack_chain": ["bypass de login por SQLi", "dump da tabela users"],
                "assessment": "invadi",
            }
        ]
    }

    saida = Path(str(tmp_path)) / "executivo.html"
    render_executive(r, saida, exploitations=exploitations)
    html = saida.read_text(encoding="utf-8")
    assert "Cadeia de exploração ofensiva" in html
    assert "conta admin e dump de usuarios" in html
    assert "acesso total ao banco de clientes" in html
    assert "dump da tabela users" in html


def test_laudo_sem_exploracao_convida_a_investigar(tmp_path: object) -> None:
    from pathlib import Path

    from orchestrator.domain.schemas import AssetType, Target
    from orchestrator.jobs.pipelines import ScanResult
    from orchestrator.reporting.renderer import render_executive

    r = ScanResult(
        scan_id=uuid.uuid4(), target=Target(asset_type=AssetType.URL, value="https://app.test")
    )
    saida = Path(str(tmp_path)) / "executivo.html"
    render_executive(r, saida)
    html = saida.read_text(encoding="utf-8")
    assert "Cadeia de exploração ofensiva" in html
    assert "Nenhuma exploração registrada" in html
