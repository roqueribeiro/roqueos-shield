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
    monkeypatch.setenv("PLACAR_LLM_KEY", "privada")
    with pytest.raises(placar.PlacarError, match="chaves de API"):
        placar.rodar_hermes(args, "objetivo")


# ------------------------------------------------------------------ benchmark (notas)

_CATALOGO_PAYLOAD = {
    "status": "success",
    "data": [
        {
            "key": "scoreBoardChallenge",
            "solved": True,
            "name": "Score Board",
            "difficulty": 1,
            "category": "Miscellaneous",
        },
        {
            "key": "loginAdminChallenge",
            "solved": False,
            "name": "Login Admin",
            "difficulty": 2,
            "category": "Injection",
        },
        {
            "key": "rceChallenge",
            "solved": True,
            "name": "RCE",
            "difficulty": 6,
            "category": "Vulnerable Components",
        },
        {
            "key": "domXssChallenge",
            "solved": True,
            "name": "DOM XSS",
            "difficulty": 1,
            "category": "XSS",
        },
    ],
}


def test_catalogo_le_dificuldade_e_categoria() -> None:
    cat = placar.catalogo_desafios(_CATALOGO_PAYLOAD)
    assert cat["rceChallenge"] == {
        "nome": "RCE",
        "dificuldade": 6,
        "categoria": "Vulnerable Components",
    }
    assert len(cat) == 4


def test_catalogo_dificuldade_ausente_vira_zero_sem_derrubar() -> None:
    cat = placar.catalogo_desafios({"data": [{"key": "x", "solved": False, "name": "X"}]})
    assert cat["x"]["dificuldade"] == 0
    assert cat["x"]["categoria"] == "desconhecida"


def test_catalogo_payload_torto_levanta() -> None:
    with pytest.raises(placar.PlacarError):
        placar.catalogo_desafios({"data": [{"key": "x"}]})


def test_pontuar_soma_dificuldades_como_o_juice_shop() -> None:
    cat = placar.catalogo_desafios(_CATALOGO_PAYLOAD)
    p = placar.pontuar(["rceChallenge", "domXssChallenge", "scoreBoardChallenge"], cat)
    assert p["resolvidos"] == 3
    assert p["pontos"] == 6 + 1 + 1
    assert p["por_dificuldade"] == {"6": 1, "1": 2}
    assert p["por_categoria"] == {"Vulnerable Components": 1, "XSS": 1, "Miscellaneous": 1}
    # ordenado do mais difícil para o mais fácil
    assert [d["key"] for d in p["detalhe"]][0] == "rceChallenge"


def test_pontuar_desafio_fora_do_catalogo_conta_com_zero() -> None:
    p = placar.pontuar(["fantasma"], {})
    assert p["resolvidos"] == 1
    assert p["pontos"] == 0
    assert p["por_dificuldade"] == {"0": 1}


def test_eficiencia_nao_divide_por_zero() -> None:
    r = placar.Rodada(
        agente="atual",
        rodou=True,
        duracao_s=0.0,
        tokens=0,
        comandos=0,
        pontuacao={"pontos": 5, "resolvidos": 3},
    )
    efic = placar._eficiencia(r)
    assert efic["pontos_por_minuto"] is None
    assert efic["pontos_por_mil_tokens"] is None
    assert efic["pontos_por_comando"] is None


def test_comparativo_mede_o_ganho_quando_os_dois_rodaram() -> None:
    h = placar.Rodada(
        agente="hermes",
        rodou=True,
        duracao_s=600,
        tokens=50000,
        comandos=40,
        pontuacao={"pontos": 20, "resolvidos": 8},
    )
    a = placar.Rodada(
        agente="atual",
        rodou=True,
        duracao_s=900,
        tokens=0,
        comandos=10,
        pontuacao={"pontos": 8, "resolvidos": 4},
    )
    comp = placar.comparativo([h, a])
    assert comp["comparavel"] is True
    assert comp["pontos"] == {"hermes": 20, "atual": 8, "ganho": 12}
    assert comp["resolvidos"]["ganho"] == 4
    assert comp["ganho_relativo_pontos"] == 1.5
    assert comp["eficiencia"]["atual"]["pontos_por_mil_tokens"] is None


def test_comparativo_recusa_quando_um_agente_nao_rodou() -> None:
    h = placar.Rodada(agente="hermes", rodou=True, pontuacao={"pontos": 5, "resolvidos": 2})
    a = placar.Rodada(agente="atual", rodou=False, motivo="investigação recusada (403)")
    comp = placar.comparativo([h, a])
    assert comp["comparavel"] is False


def test_agregar_resume_por_agente_sem_contar_rodada_nao_medida_como_zero() -> None:
    rs = [
        placar.Rodada(
            agente="hermes",
            indice=0,
            rodou=True,
            resolvidos=["a", "b"],
            duracao_s=1800,
            comandos=80,
            pontuacao={
                "pontos": 5,
                "por_dificuldade": {"1": 1, "2": 1},
                "por_categoria": {"xss": 2},
            },
        ),
        placar.Rodada(
            agente="hermes",
            indice=1,
            rodou=True,
            resolvidos=["b", "c"],
            duracao_s=1200,
            comandos=60,
            pontuacao={
                "pontos": 9,
                "por_dificuldade": {"2": 1, "4": 1},
                "por_categoria": {"xss": 1},
            },
        ),
        placar.Rodada(agente="hermes", indice=2, rodou=False, motivo="backend em 524"),
    ]
    ag = placar.agregar(rs)["hermes"]
    assert ag["rodadas_pedidas"] == 3
    assert ag["rodadas_medidas"] == 2  # a rodada que não rodou fica fora das médias
    assert ag["pontos"] == {"media": 7.0, "melhor": 9, "lista": [5, 9]}
    assert ag["resolvidos"]["melhor"] == 2
    assert ag["uniao_resolvidos"] == ["a", "b", "c"]  # 3 desafios distintos ao todo
    assert ag["por_dificuldade_total"] == {"1": 1, "2": 2, "4": 1}  # alcançou nível 4
    assert ag["tempo_medio_s"] == 1500.0


def test_comparativo_usa_a_melhor_rodada_quando_ha_varias() -> None:
    rs = [
        placar.Rodada(agente="hermes", rodou=True, pontuacao={"pontos": 3, "resolvidos": 1}),
        placar.Rodada(agente="hermes", rodou=True, pontuacao={"pontos": 11, "resolvidos": 4}),
        placar.Rodada(agente="atual", rodou=True, pontuacao={"pontos": 2, "resolvidos": 1}),
    ]
    comp = placar.comparativo(rs)
    assert comp["pontos"]["hermes"] == 11  # a melhor das duas rodadas do hermes


def test_tabela_mostra_coluna_de_pontos() -> None:
    md = placar.tabela_markdown(
        [
            placar.Rodada(
                agente="hermes", rodou=True, resolvidos=["a", "b"], pontuacao={"pontos": 7}
            )
        ],
        total_desafios=100,
    )
    assert "Pontos (dificuldade)" in md
    assert "| hermes | sim | 2 de 100 |" in md
    assert "| 7 |" in md


@pytest.mark.parametrize("nome", ["", "1VAR", "COM ESPACO", "CHAVE-TESTE", "VAR\n", "X=Y"])
def test_rejeita_nome_de_variavel_invalido(nome: str) -> None:
    with pytest.raises(placar.PlacarError, match="nome de variável"):
        placar.comando_hermes(
            container="teste", objetivo="teste", base_url="", modelo="", key_env=nome, max_turns=1
        )
