"""O agregador do Hermes ao vivo, contra as mesmas linhas CRUAS do Kali.

Reaproveita as fixtures do run real de 06/12/2026 (ver test_hermes_stream.py): os
eventos entram pelo parser, o agregador monta o doc hierárquico. O que se prova aqui é
que o grafo orquestrador→subagentes sai correto e que o agregador nunca levanta.
"""

from __future__ import annotations

import json

from orchestrator.ai.agentic.hermes_ao_vivo import AgregadorHermes
from orchestrator.ai.agentic.hermes_stream import (
    parse_linha_stream,
    parse_linha_transcript,
    parse_manifest,
)

LINHA_SISTEMA = json.dumps(
    {
        "type": "system",
        "subtype": "init",
        "model": "qwen3.6-35b-a3b-abliterated",
        "session_id": "",
        "timestamp": 1796534681426,
    }
)

LINHA_TOOL_USE = json.dumps(
    {
        "type": "tool_use",
        "name": "delegate_task",
        "tool_call_id": "5f86861b-d607-436a-af16-93e9e5b90fa4",
        "input": {
            "tasks": [
                {
                    "context": "Tarefa trivial: responder com a palavra pong. Não acessar rede nem nenhum alvo.",  # noqa: E501
                    "goal": "Responda apenas com a palavra pong.",
                }
            ]
        },
        "timestamp": 1796534701671,
    }
)

_OUTPUT_DELEGACAO = {
    "results": [
        {
            "task_index": 0,
            "status": "completed",
            "summary": "pong",
            "api_calls": 1,
            "duration_seconds": 3.94,
            "model": "qwen3.6-35b-a3b-abliterated",
            "exit_reason": "completed",
            "truncated": False,
            "tokens": {"input": 8674, "output": 18},
            "tool_trace": [],
            "cost_usd": 0.0,
            "cost_status": "unknown",
            "subagent_id": "sa-0-c7a50a2f",
            "live_transcript": "/home/agente/.hermes/cache/delegation/live/deleg_a3468a54/task-0.log",  # noqa: E501
        }
    ],
    "total_duration_seconds": 4.05,
    "delegation_id": "deleg_a3468a54",
    "live_transcripts": ["/home/agente/.hermes/cache/delegation/live/deleg_a3468a54/task-0.log"],
    "note": "Background delegation is not available in this session — subagents ran synchronously.",
}

LINHA_TOOL_RESULT = json.dumps(
    {
        "type": "tool_result",
        "name": "delegate_task",
        "tool_call_id": "5f86861b-d607-436a-af16-93e9e5b90fa4",
        "output": json.dumps(_OUTPUT_DELEGACAO),
        "duration_ms": 4067,
        "is_error": False,
        "timestamp": 1796534705738,
    }
)

LINHA_RESULT = json.dumps(
    {
        "type": "result",
        "session_id": "local-56184542a2f2367d3b03fa9cb5e7b7dbbeff72bb7ecc310e8cd9812bc03c07dd",
        "exit_code": 0,
        "text": "Subagente concluída com sucesso: resultado **pong**.",
        "tokens": {"input": 20825, "output": 146, "total": 20971},
        "duration_ms": 25132,
        "timestamp": 1796534706559,
    }
)

MANIFEST = {
    "delegation_id": "deleg_a3468a54",
    "started": "2026-12-06T05:25:01Z",
    "task_count": 1,
    "model": "qwen3.6-35b-a3b-abliterated",
    "tasks": [
        {
            "index": 0,
            "goal": "Responda apenas com a palavra pong.",
            "log": "task-0.log",
            "status": "completed",
            "exit_reason": "completed",
            "model": "qwen3.6-35b-a3b-abliterated",
            "completed": True,
        }
    ],
}

TRANSCRITO = [
    "05:25:01 user     | kickoff: Responda apenas com a palavra pong. | context: Tarefa trivial.",
    "05:25:01 start    | Responda apenas com a palavra pong.",
    "05:25:05 think    | pong",
    "05:25:05 assistant| pong",
    "05:25:05 final    | status=completed duration=3.94s summary: pong",
]


def _agg() -> AgregadorHermes:
    return AgregadorHermes(
        finding_id="11111111-1111-1111-1111-111111111111",
        titulo="pong",
        alvo="nenhum",
        dry_run=True,
    )


def test_init_doc_tem_a_forma_do_agente_ao_vivo():
    agg = _agg()
    d = agg.doc
    for campo in (
        "id",
        "finding_id",
        "scan_id",
        "titulo",
        "alvo",
        "dry_run",
        "motor",
        "volta",
        "estado",
        "passos",
        "veredito",
        "erro",
    ):
        assert campo in d
    assert d["motor"] == "hermes"
    assert d["estado"] == "pensando"
    assert d["passos"] == []


def test_system_preenche_model():
    agg = _agg()
    agg.evento(parse_linha_stream(LINHA_SISTEMA))
    assert agg.doc["model"] == "qwen3.6-35b-a3b-abliterated"


def test_texto_vira_passo_pensamento():
    agg = _agg()
    agg.evento(parse_linha_stream(json.dumps({"type": "text", "text": "vou delegar"})))
    assert len(agg.passos) == 1
    assert agg.passos[0]["tipo"] == "pensamento"
    assert agg.passos[0]["texto"] == "vou delegar"


def test_delegacao_abre_subagente_com_goal_e_context():
    agg = _agg()
    agg.evento(parse_linha_stream(LINHA_TOOL_USE))
    assert len(agg.passos) == 1
    passo = agg.passos[0]
    assert passo["tipo"] == "delegacao"
    assert passo["estado"] == "em_andamento"
    assert passo["tool_call_id"] == "5f86861b-d607-436a-af16-93e9e5b90fa4"
    assert passo["delegation_id"] is None  # só vem no tool_result/manifesto
    assert len(passo["subagentes"]) == 1
    sub = passo["subagentes"][0]
    assert sub["task_index"] == 0
    assert sub["goal"] == "Responda apenas com a palavra pong."
    assert "Tarefa trivial" in sub["context"]
    assert sub["estado"] == "em_andamento"
    assert agg.doc["estado"] == "delegando"


def test_tool_result_casa_pelo_tool_call_id_e_preenche_o_subagente():
    agg = _agg()
    agg.evento(parse_linha_stream(LINHA_TOOL_USE))
    agg.evento(parse_linha_stream(LINHA_TOOL_RESULT))
    passo = agg.passos[0]
    assert passo["delegation_id"] == "deleg_a3468a54"
    assert passo["estado"] == "concluida"
    sub = passo["subagentes"][0]
    assert sub["subagent_id"] == "sa-0-c7a50a2f"
    assert sub["status"] == "completed"
    assert sub["exit_reason"] == "completed"
    assert sub["summary"] == "pong"
    assert sub["tokens"] == {"input": 8674, "output": 18}
    assert sub["duration_seconds"] == 3.94
    assert sub["estado"] == "concluida"
    # não criou um segundo passo nem um segundo subagente: casou pelo tool_call_id
    assert len(agg.passos) == 1
    assert len(passo["subagentes"]) == 1


def test_delegacao_aberta_e_a_que_ainda_nao_fechou():
    agg = _agg()
    agg.evento(parse_linha_stream(LINHA_TOOL_USE))
    assert agg.delegacao_aberta() is not None
    agg.evento(parse_linha_stream(LINHA_TOOL_RESULT))
    assert agg.delegacao_aberta() is None


def test_manifesto_carimba_delegation_id_na_delegacao_aberta():
    agg = _agg()
    agg.evento(parse_linha_stream(LINHA_TOOL_USE))
    agg.registrar_manifesto(parse_manifest(MANIFEST))
    assert agg.passos[0]["delegation_id"] == "deleg_a3468a54"
    assert agg.passos[0]["subagentes"][0]["live_transcript"] == "task-0.log"


def test_linhas_de_transcript_viram_passos_internos_do_subagente():
    agg = _agg()
    agg.evento(parse_linha_stream(LINHA_TOOL_USE))
    agg.registrar_manifesto(parse_manifest(MANIFEST))
    for bruto in TRANSCRITO:
        linha = parse_linha_transcript(bruto)
        assert linha is not None
        agg.linha_subagente(0, linha, delegation_id="deleg_a3468a54")
    sub = agg.passos[0]["subagentes"][0]
    assert len(sub["passos"]) == 5
    assert [p["tipo"] for p in sub["passos"]] == [
        "user",
        "start",
        "think",
        "assistant",
        "final",
    ]
    assert sub["passos"][2]["texto"] == "pong"
    assert sub["passos"][0]["n"] == 1


def test_transcript_roteia_pela_delegacao_aberta_sem_delegation_id():
    # Antes de o manifesto/tool_result revelar o delegation_id, a linha ainda acha dono.
    agg = _agg()
    agg.evento(parse_linha_stream(LINHA_TOOL_USE))
    linha = parse_linha_transcript("05:25:05 think    | pong")
    assert linha is not None
    agg.linha_subagente(0, linha)
    assert len(agg.passos[0]["subagentes"][0]["passos"]) == 1


def test_result_fecha_com_veredito_e_session_id_real():
    agg = _agg()
    agg.evento(parse_linha_stream(LINHA_RESULT))
    assert agg.doc["estado"] == "concluida"
    assert agg.doc["veredito"]["exit_code"] == 0
    assert agg.doc["veredito"]["tokens"]["total"] == 20971
    assert agg.doc["session_id"].startswith("local-")
    assert agg.doc["erro"] is None


def test_ferramenta_nao_delegacao_casa_saida_pelo_tool_call_id():
    agg = _agg()
    agg.evento(
        parse_linha_stream(
            json.dumps(
                {
                    "type": "tool_use",
                    "name": "terminal",
                    "tool_call_id": "tc-1",
                    "input": {"cmd": "ls"},
                }
            )
        )
    )
    agg.evento(
        parse_linha_stream(
            json.dumps(
                {
                    "type": "tool_result",
                    "name": "terminal",
                    "tool_call_id": "tc-1",
                    "output": "arquivo.txt",
                    "is_error": False,
                }
            )
        )
    )
    assert len(agg.passos) == 1
    p = agg.passos[0]
    assert p["tipo"] == "ferramenta"
    assert p["nome"] == "terminal"
    assert p["saida"] == "arquivo.txt"
    assert p["estado"] == "concluida"


def test_fluxo_completo_monta_o_grafo_de_ponta_a_ponta():
    agg = _agg()
    agg.evento(parse_linha_stream(LINHA_SISTEMA))
    agg.evento(parse_linha_stream(LINHA_TOOL_USE))
    agg.registrar_manifesto(parse_manifest(MANIFEST))
    for bruto in TRANSCRITO:
        agg.linha_subagente(0, parse_linha_transcript(bruto), delegation_id="deleg_a3468a54")  # type: ignore[arg-type]
    agg.evento(parse_linha_stream(LINHA_TOOL_RESULT))
    agg.evento(parse_linha_stream(LINHA_RESULT))

    assert agg.doc["estado"] == "concluida"
    assert agg.doc["model"] == "qwen3.6-35b-a3b-abliterated"
    assert agg.doc["session_id"].startswith("local-")
    deleg = agg.passos[0]
    assert deleg["tipo"] == "delegacao"
    assert deleg["delegation_id"] == "deleg_a3468a54"
    assert deleg["estado"] == "concluida"
    sub = deleg["subagentes"][0]
    assert sub["subagent_id"] == "sa-0-c7a50a2f"
    assert sub["summary"] == "pong"
    assert len(sub["passos"]) == 5
    # doc serializa sem erro (é o que vai ao Redis)
    assert json.loads(json.dumps(agg.doc, ensure_ascii=False))["id"] == agg.id


def test_evento_torto_nao_levanta():
    agg = _agg()
    agg.evento(None)
    agg.evento(object())
    assert agg.doc["estado"] == "pensando"


def test_tool_result_sem_tool_use_preserva_a_delegacao():
    # Stream cortado: o tool_result chega sem o tool_use. Não se perde o resultado.
    agg = _agg()
    agg.evento(parse_linha_stream(LINHA_TOOL_RESULT))
    assert len(agg.passos) == 1
    passo = agg.passos[0]
    assert passo["tipo"] == "delegacao"
    assert passo["delegation_id"] == "deleg_a3468a54"
    assert passo["subagentes"][0]["subagent_id"] == "sa-0-c7a50a2f"


def test_delegacao_com_output_ilegivel_marca_erro_sem_levantar():
    agg = _agg()
    agg.evento(parse_linha_stream(LINHA_TOOL_USE))
    agg.evento(
        parse_linha_stream(
            json.dumps(
                {
                    "type": "tool_result",
                    "name": "delegate_task",
                    "tool_call_id": "5f86861b-d607-436a-af16-93e9e5b90fa4",
                    "output": "isto não é json",
                    "is_error": False,
                }
            )
        )
    )
    passo = agg.passos[0]
    # o output não parseou: o subagente fica sem resultado, mas a delegação fecha
    assert passo["estado"] == "concluida"
    assert passo["subagentes"][0]["status"] is None


def test_desconhecido_vira_passo_preservado():
    agg = _agg()
    agg.evento(parse_linha_stream(json.dumps({"type": "thinking", "text": "..."})))
    assert agg.passos[0]["tipo"] == "desconhecido"
    assert agg.passos[0]["subtipo"] == "thinking"


# --- 07/12/2026, produção: o manifesto real do Hermes v0.23.6 não tem `completed` ------


def _manifesto_real(status: str, deleg: str = "deleg_a3468a54") -> dict:
    """O manifest.json como o Hermes v0.23.6 escreve: só status/exit_reason."""
    return {
        "delegation_id": deleg,
        "started": "2026-12-07 15:22:19",
        "task_count": 1,
        "model": "qwen3.6-35b-a3b-abliterated",
        "tasks": [
            {
                "index": 0,
                "goal": "Responda apenas com a palavra pong.",
                "log": "task-0.log",
                "status": status,
                "exit_reason": status if status != "running" else None,
                "model": "qwen3.6-35b-a3b-abliterated",
            }
        ],
    }


def test_manifesto_reescrito_fecha_o_subagente_quando_termina():
    # Mutação: ler só `completed` (o campo não existe no manifesto real) deixa o
    # subagente "em_andamento" para sempre, que foi o que a tela mostrou em produção.
    agg = _agg()
    agg.evento(parse_linha_stream(LINHA_TOOL_USE))
    agg.registrar_manifesto(parse_manifest(_manifesto_real("running")))
    sub = agg.passos[0]["subagentes"][0]
    assert sub["estado"] == "em_andamento"
    agg.registrar_manifesto(parse_manifest(_manifesto_real("completed")))
    assert sub["estado"] == "concluida"
    assert sub["status"] == "completed"


def test_manifesto_com_tarefa_que_falhou_marca_erro():
    agg = _agg()
    agg.evento(parse_linha_stream(LINHA_TOOL_USE))
    agg.registrar_manifesto(parse_manifest(_manifesto_real("failed")))
    assert agg.passos[0]["subagentes"][0]["estado"] == "erro"


def test_manifesto_de_outra_delegacao_nao_sequestra_a_aberta():
    # O cache de delegações do Kali guarda as pastas de lançamentos anteriores. Uma
    # delegação aberta que já tem id próprio não pode adotar o manifesto de outra.
    agg = _agg()
    agg.evento(parse_linha_stream(LINHA_TOOL_USE))
    agg.registrar_manifesto(parse_manifest(_manifesto_real("running", "deleg_nova")))
    agg.registrar_manifesto(parse_manifest(_manifesto_real("completed", "deleg_velha")))
    passo = agg.passos[0]
    assert passo["delegation_id"] == "deleg_nova"
    assert passo["subagentes"][0]["estado"] == "em_andamento"
    # e a linha de transcript da pasta velha também não entra na árvore desta
    agg.linha_subagente(0, parse_linha_transcript(TRANSCRITO[2]), delegation_id="deleg_velha")
    assert passo["subagentes"][0]["passos"] == []


# --- 07/12/2026, produção: o Hermes recusou a delegação (limite de filhos) -------------

_RECUSA = (
    "Delegation budget for this one-shot run is exhausted (0/2 subagents used; "
    "delegation.oneshot_max_children). Do the remaining work yourself in this session."
)


def test_delegacao_recusada_mostra_o_motivo_e_fecha_os_subagentes():
    # Mutação: sem isto o grafo dizia só "erro", sem motivo, e os subagentes que
    # nunca rodaram ficavam "em andamento" para sempre.
    agg = _agg()
    agg.evento(parse_linha_stream(LINHA_TOOL_USE))
    linha = json.dumps(
        {
            "type": "tool_result",
            "name": "delegate_task",
            "tool_call_id": "5f86861b-d607-436a-af16-93e9e5b90fa4",
            "output": json.dumps({"error": _RECUSA}),
            "duration_ms": 12,
            "is_error": True,
            "timestamp": 1796534705738,
        }
    )
    agg.evento(parse_linha_stream(linha))
    passo = agg.passos[0]
    assert passo["estado"] == "erro"
    assert "oneshot_max_children" in passo["erro"]
    assert [s["estado"] for s in passo["subagentes"]] == ["erro"]


def test_delegacao_recusada_sem_is_error_tambem_conta_como_erro():
    agg = _agg()
    agg.evento(parse_linha_stream(LINHA_TOOL_USE))
    linha = json.dumps(
        {
            "type": "tool_result",
            "name": "delegate_task",
            "tool_call_id": "5f86861b-d607-436a-af16-93e9e5b90fa4",
            "output": json.dumps({"error": _RECUSA}),
            "is_error": False,
        }
    )
    agg.evento(parse_linha_stream(linha))
    passo = agg.passos[0]
    assert passo["estado"] == "erro"
    assert "oneshot_max_children" in passo["erro"]
