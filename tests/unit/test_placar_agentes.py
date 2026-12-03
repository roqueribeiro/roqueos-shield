"""O placar dos agentes não confunde "não mediu" com "não achou".

`scripts/placar_agentes.py` decide se o Hermes entra no lugar do agente atual. Se ele
lesse um placar ilegível, ou um Hermes que caiu no meio, como zero desafios
resolvidos, a decisão sairia de um número falso. Estes testes provam os dois lados:
o que é medível vira número, o que não é vira `PlacarError` ou `ok: False`.
"""

from __future__ import annotations

import importlib.util
import json
import sys
from pathlib import Path

import pytest

RAIZ = Path(__file__).resolve().parents[2]
_spec = importlib.util.spec_from_file_location(
    "placar_agentes", RAIZ / "scripts" / "placar_agentes.py"
)
assert _spec and _spec.loader
placar = importlib.util.module_from_spec(_spec)
sys.modules["placar_agentes"] = placar
_spec.loader.exec_module(placar)


def test_placar_conta_so_os_resolvidos() -> None:
    payload = {
        "status": "success",
        "data": [
            {"key": "scoreBoardChallenge", "solved": True},
            {"key": "loginAdminChallenge", "solved": False},
            {"key": "domXssChallenge", "solved": True},
        ],
    }
    assert placar.resolvidos_do_placar(payload) == {"scoreBoardChallenge", "domXssChallenge"}


@pytest.mark.parametrize(
    "payload",
    [
        {},
        {"data": "nada"},
        {"data": []},
        {"data": [{"key": "x"}]},
        [],
        None,
    ],
)
def test_placar_ilegivel_nao_vira_zero(payload: object) -> None:
    with pytest.raises(placar.PlacarError):
        placar.resolvidos_do_placar(payload)


def _linhas(*eventos: dict) -> list[str]:
    return [json.dumps(e) for e in eventos]


def test_stream_json_completo() -> None:
    resumo = placar.ler_stream_json(
        _linhas(
            {"type": "system", "subtype": "init", "model": "m"},
            {"type": "tool_use", "name": "terminal", "input": {"command": "nmap -sV alvo"}},
            {"type": "tool_result", "name": "terminal"},
            {"type": "tool_use", "name": "terminal"},
            {"type": "tool_use", "name": "web_search"},
            {"type": "text", "text": "achei "},
            {
                "type": "result",
                "exit_code": 0,
                "text": "SQLi no login",
                "tokens": {"total": 1234},
                "duration_ms": 9000,
            },
        )
    )
    assert resumo["ok"] is True
    assert resumo["comandos"] == 2
    assert resumo["ferramentas"] == {"terminal": 2, "web_search": 1}
    assert resumo["tokens"] == 1234
    assert resumo["texto"] == "SQLi no login"


def test_stream_json_sem_result_nao_mede() -> None:
    resumo = placar.ler_stream_json(
        _linhas({"type": "system", "subtype": "init"}, {"type": "tool_use", "name": "terminal"})
        + ["{quebrado"]
    )
    assert resumo["ok"] is False
    assert "result" in resumo["motivo"]
    assert "1 linha" in resumo["motivo"]


def test_stream_json_com_erro_nao_mede() -> None:
    resumo = placar.ler_stream_json(
        _linhas({"type": "result", "exit_code": 1, "error": "provider 401", "tokens": {}})
    )
    assert resumo["ok"] is False
    assert "401" in resumo["motivo"]


def test_chave_do_modelo_nao_vai_na_linha_de_comando() -> None:
    argv = placar.comando_hermes(
        container="cai-kali-toolbox",
        objetivo="testar",
        base_url="http://llm/v1",
        modelo="qwen",
        key_env="PLACAR_LLM_KEY",
        max_turns=10,
    )
    # A chave entra por `-e NOME` (valor copiado do ambiente do host pelo docker) e é
    # expandida dentro do container: o argv do host só carrega o NOME.
    assert argv[argv.index("PLACAR_LLM_KEY") - 1] == "-e"
    assert '"$PLACAR_LLM_KEY"' in argv[-1]
    assert "--yolo" in argv[-1] and "stream-json" in argv[-1]


def test_rodada_que_nao_rodou_aparece_como_nao_medida() -> None:
    md = placar.tabela_markdown(
        [
            placar.Rodada(agente="hermes", rodou=True, resolvidos=["a", "b"], tokens=10),
            placar.Rodada(agente="atual", rodou=False, motivo="investigação recusada (403)"),
        ],
        total_desafios=100,
    )
    assert "| hermes | sim | 2 de 100 |" in md
    assert "não medido" in md
    assert "403" in md


def test_sem_chave_do_modelo_o_hermes_nem_comeca(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("PLACAR_LLM_KEY", raising=False)
    args = placar.argparse.Namespace(
        llm_key_env="PLACAR_LLM_KEY",
        kali_container="x",
        llm_base_url="u",
        llm_model="m",
        max_turns=1,
        tempo_max=1,
    )
    with pytest.raises(placar.PlacarError):
        placar.rodar_hermes(args, "objetivo")
