"""A cadeia INTEIRA do Hermes chega ao laudo.

Medido na 0.7.18, no Juice Shop do lab (10/12/2026): o Hermes explorou a SQLi da busca
em cinco etapas, e o laudo executivo saiu com "explorada" sem acesso, impacto nem
etapas, enquanto o técnico mostrava o relato a partir de ``…g","createdAt"`` (só os
últimos 2 mil caracteres). Estes testes são o gate dos dois defeitos:

- o relato do Hermes guarda o COMEÇO (as primeiras etapas), não só o fim;
- acesso, impacto e etapas saem do relato e chegam ao resultado da investigação,
  pelo bloco fixo que o objetivo pede ou, sem ele, pela estrutura do markdown;
- o laudo executivo e o técnico mostram os três.
"""

from __future__ import annotations

import json
import uuid

import pytest

from orchestrator.ai.agentic import cai_expert
from orchestrator.ai.agentic.hermes_ao_vivo import TETO_DO_VEREDITO, AgregadorHermes
from orchestrator.ai.agentic.hermes_cadeia import extrair_cadeia
from orchestrator.ai.agentic.hermes_stream import parse_linha_stream
from orchestrator.config import settings

# A forma do relato real do Juice Shop (0.7.18), sem o bloco fixo: só markdown livre.
RELATO_LIVRE = """# Exploração da SQL Injection em /rest/products/search

## Etapa 1 — Confirmação com o payload do ZAP
```
GET /rest/products/search?q='(  → 500 SQLITE_ERROR: near "(": syntax error
```
A aplicação concatena o parâmetro na query.

## Etapa 2 — Quebra do filtro LIKE
`q=%'))--` devolve os 46 produtos, inclusive os apagados (soft-delete ignorado).

## Etapa 3 — Contagem de colunas
ORDER BY até 9 funciona, 10 quebra: a query tem 9 colunas.

## Etapa 4 — Linha forjada via UNION
A linha forjada aparece no JSON ao lado dos produtos reais: leitura arbitrária.

## Etapa 5 — Fingerprint via UNION
`UNION SELECT 999, sqlite_version(), ...` → "name": "3.44.2"

## Resumo do acesso
- **Contas/privilégios:** nenhuma necessária — o endpoint de busca é público.
- **Dados alcançados:** 46 produtos com todos os campos; versão do banco (SQLite 3.44.2).
- **Impacto para um banco:** UNION sobre qualquer tabela expõe Users (hashes bcrypt) e Cards.

Veredito: achado **confirmado como real**, severidade high mantida.
"""

RELATO_COM_BLOCO = (
    RELATO_LIVRE
    + """
CADEIA DE ATAQUE:
1. Injeção confirmada com `'(` (500 com erro SQL)
2. UNION com 9 colunas devolve linha forjada
3. Dump de Users: 22 e-mails e hashes bcrypt
4. Login como admin@juice-sh.op com o hash quebrado
ACESSO ALCANÇADO: conta admin da loja e tabela Users inteira
IMPACTO: tomada de conta administrativa e vazamento de todos os clientes
EXPLORADA: sim
"""
)


class _Finding:
    id = "f1"
    scan_id = "s1"
    source_tool = "zap"
    title = "SQL Injection"
    severity = "high"
    deduped_key = "k-sqli"
    payload = {"target": {"value": "juice-shop", "asset_type": "url"}}


@pytest.fixture(autouse=True)
def _lab_e_runner(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(settings, "LAB_ONLY", True)
    monkeypatch.setattr(settings, "TARGET_ALLOWLIST", "juice-shop")
    monkeypatch.setattr(settings, "AGENT_ENABLED", True)
    monkeypatch.setattr(settings, "HERMES_RUNNER_URL", "http://cai-kali-toolbox:8731")
    monkeypatch.setattr(settings, "HERMES_RUNNER_TOKEN", "tok")
    monkeypatch.setattr(settings, "LLM_API_BASE", "http://dgx:4000/v1")
    monkeypatch.setattr(settings, "LLM_MODEL", "custom/qwen3.6-35b")
    monkeypatch.setattr(settings, "LLM_INVESTIGATION_MODEL", "")


def _result(texto: str) -> str:
    return json.dumps(
        {
            "type": "result",
            "session_id": "local-1",
            "exit_code": 0,
            "text": texto,
            "tokens": {"input": 1, "output": 1, "total": 2},
            "duration_ms": 1,
            "timestamp": 1,
        }
    )


def test_veredito_longo_guarda_o_comeco() -> None:
    """Mutação: voltar ao teto de 2 mil guardando o fim faz a Etapa 1 sumir."""
    relato = RELATO_LIVRE + ("\nlinha de evidência " * 400)  # > 2 mil caracteres
    agg = AgregadorHermes(finding_id=uuid.uuid4(), titulo="sqli", alvo="juice-shop", dry_run=False)
    agg.evento(parse_linha_stream(_result(relato)))
    texto = agg.doc["veredito"]["texto"]
    assert "Etapa 1 — Confirmação" in texto
    assert texto.startswith("# Exploração")


def test_veredito_acima_do_teto_guarda_comeco_e_fim() -> None:
    relato = "INICIO\n" + ("x" * (TETO_DO_VEREDITO * 2)) + "\nFIM"
    agg = AgregadorHermes(finding_id=uuid.uuid4(), titulo="t", alvo="juice-shop", dry_run=False)
    agg.evento(parse_linha_stream(_result(relato)))
    texto = agg.doc["veredito"]["texto"]
    assert texto.startswith("INICIO") and texto.endswith("FIM")
    assert "omitido" in texto
    assert len(texto) < TETO_DO_VEREDITO + 100


def test_bloco_fixo_tem_precedencia() -> None:
    c = extrair_cadeia(RELATO_COM_BLOCO)
    assert c["attack_chain"][0].startswith("Injeção confirmada")
    assert c["attack_chain"][-1].startswith("Login como admin")
    assert len(c["attack_chain"]) == 4
    assert c["access_gained"] == "conta admin da loja e tabela Users inteira"
    assert c["impact"].startswith("tomada de conta administrativa")
    assert c["exploited"] is True
    assert c["confirmed"] is True


def test_sem_bloco_a_estrutura_do_markdown_vira_cadeia() -> None:
    """O relato real da 0.7.18 não tinha o bloco: as etapas e o resumo bastam."""
    c = extrair_cadeia(RELATO_LIVRE)
    assert c["attack_chain"] == [
        "Confirmação com o payload do ZAP",
        "Quebra do filtro LIKE",
        "Contagem de colunas",
        "Linha forjada via UNION",
        "Fingerprint via UNION",
    ]
    assert "Contas/privilégios: nenhuma necessária" in c["access_gained"]
    assert "Dados alcançados: 46 produtos" in c["access_gained"]
    assert c["impact"].startswith("UNION sobre qualquer tabela")
    assert c["confirmed"] is True
    assert "exploited" not in c  # o relato não disse: quem chama decide


def test_falso_positivo_nao_vira_confirmado() -> None:
    c = extrair_cadeia("Testei o payload e é um falso positivo: a resposta é estática.")
    assert c["confirmed"] is False
    assert "attack_chain" not in c


def test_texto_vazio_nao_inventa_nada() -> None:
    assert extrair_cadeia("") == {}


async def test_resultado_do_hermes_carrega_acesso_impacto_e_etapas(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Mutação: voltar a `attack_chain: []` no resultado do Hermes reprova aqui."""

    async def fake_lancar(**kwargs: object) -> dict[str, object]:
        return {"estado": "concluida", "veredito": {"texto": RELATO_COM_BLOCO}, "passos": []}

    monkeypatch.setattr(cai_expert.hermes_launcher, "lancar_hermes_ao_vivo", fake_lancar)
    out = await cai_expert.investigate_finding(_Finding(), dry_run=False, max_steps=6)
    assert out["engine"] == "hermes"
    assert out["exploited"] is True
    assert out["confirmed"] is True
    assert out["access_gained"] == "conta admin da loja e tabela Users inteira"
    assert out["impact"].startswith("tomada de conta administrativa")
    assert len(out["attack_chain"]) == 4


async def test_objetivo_pede_o_bloco_fixo(monkeypatch: pytest.MonkeyPatch) -> None:
    capturado: dict[str, object] = {}

    async def fake_lancar(**kwargs: object) -> dict[str, object]:
        capturado.update(kwargs)
        return {"estado": "concluida", "veredito": {"texto": "ok"}, "passos": []}

    monkeypatch.setattr(cai_expert.hermes_launcher, "lancar_hermes_ao_vivo", fake_lancar)
    await cai_expert.investigate_finding(_Finding(), dry_run=False, max_steps=6)
    objetivo = str(capturado["objetivo"])
    for marca in ("CADEIA DE ATAQUE:", "ACESSO ALCANÇADO:", "IMPACTO:", "EXPLORADA:"):
        assert marca in objetivo


async def test_hermes_que_falhou_nao_vira_explorado(monkeypatch: pytest.MonkeyPatch) -> None:
    async def fake_lancar(**kwargs: object) -> dict[str, object]:
        return {"estado": "falhou", "erro": "runner caiu", "passos": []}

    monkeypatch.setattr(cai_expert.hermes_launcher, "lancar_hermes_ao_vivo", fake_lancar)
    out = await cai_expert.investigate_finding(_Finding(), dry_run=False, max_steps=6)
    assert out["exploited"] is False
    assert out["attack_chain"] == []
