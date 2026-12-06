"""O parser do stream do Hermes, contra as linhas CRUAS capturadas no Kali.

As fixtures abaixo são as linhas reais de um `hermes chat --format stream-json` com
`delegate_task`, rodado no cai-kali-toolbox em 06/12/2026 (Hermes v0.23.6, modelo
qwen3.6-35b-a3b-abliterated). Se o formato do Hermes mudar numa atualização, estes
testes quebram — que é o ponto.
"""

from __future__ import annotations

import json

import pytest

from orchestrator.ai.agentic.hermes_stream import (
    EventoDesconhecido,
    EventoResult,
    EventoSistema,
    EventoTexto,
    EventoToolResult,
    EventoToolUse,
    StreamHermesInvalido,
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

# O `output` do delegate_task é uma STRING JSON (parse duplo): é assim que o Hermes
# emite, e é isso que o parser precisa aguentar.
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
        "tokens": {
            "input": 20825,
            "output": 146,
            "total": 20971,
            "cache_read": 0,
            "cache_write": 0,
        },
        "duration_ms": 25132,
        "timestamp": 1796534706559,
    }
)

TRANSCRITO = [
    "05:25:01 user     | kickoff: Responda apenas com a palavra pong. | context: Tarefa trivial: responder com a palavra pong. Não acessar rede nem nenhum alvo.",  # noqa: E501
    "05:25:01 start    | Responda apenas com a palavra pong.",
    "05:25:05 think    | pong",
    "05:25:05 assistant| pong",
    "05:25:05 final    | status=completed duration=3.94s summary: pong",
    "05:25:05 final    | end status=completed exit_reason=completed",
]


def test_system_init():
    ev = parse_linha_stream(LINHA_SISTEMA)
    assert isinstance(ev, EventoSistema)
    assert ev.model == "qwen3.6-35b-a3b-abliterated"
    assert ev.session_id == ""  # o init vem vazio; o session_id real está no result
    assert ev.timestamp == 1796534681426


def test_text():
    ev = parse_linha_stream(json.dumps({"type": "text", "text": "pong", "timestamp": 1}))
    assert isinstance(ev, EventoTexto)
    assert ev.texto == "pong"


def test_tool_use_delegacao_traz_o_que_vai_ao_subagente():
    ev = parse_linha_stream(LINHA_TOOL_USE)
    assert isinstance(ev, EventoToolUse)
    assert ev.e_delegacao
    assert ev.tool_call_id == "5f86861b-d607-436a-af16-93e9e5b90fa4"
    subs = ev.subtarefas()
    assert len(subs) == 1
    assert subs[0].goal == "Responda apenas com a palavra pong."
    assert "Tarefa trivial" in subs[0].context


def test_tool_use_nao_delegacao_nao_tem_subtarefas():
    ev = parse_linha_stream(
        json.dumps({"type": "tool_use", "name": "terminal", "input": {"cmd": "ls"}})
    )
    assert isinstance(ev, EventoToolUse)
    assert not ev.e_delegacao
    assert ev.subtarefas() == []


def test_tool_result_delegacao_parse_duplo():
    ev = parse_linha_stream(LINHA_TOOL_RESULT)
    assert isinstance(ev, EventoToolResult)
    assert ev.e_delegacao
    assert not ev.is_error
    deleg = ev.delegacao()
    assert deleg is not None
    assert deleg.delegation_id == "deleg_a3468a54"
    assert len(deleg.resultados) == 1
    r = deleg.resultados[0]
    assert r.subagent_id == "sa-0-c7a50a2f"
    assert r.task_index == 0
    assert r.status == "completed"
    assert r.exit_reason == "completed"
    assert r.summary == "pong"
    assert r.duration_seconds == pytest.approx(3.94)
    assert r.tokens == {"input": 8674, "output": 18}
    assert r.live_transcript == (
        "/home/agente/.hermes/cache/delegation/live/deleg_a3468a54/task-0.log"
    )


def test_tool_result_nao_delegacao_nao_tem_delegacao():
    ev = parse_linha_stream(
        json.dumps({"type": "tool_result", "name": "terminal", "output": "ok", "is_error": False})
    )
    assert isinstance(ev, EventoToolResult)
    assert ev.delegacao() is None


def test_result_tem_session_id_real_e_tokens():
    ev = parse_linha_stream(LINHA_RESULT)
    assert isinstance(ev, EventoResult)
    assert ev.exit_code == 0
    assert ev.session_id.startswith("local-")
    assert ev.tokens["total"] == 20971
    assert ev.error is None


def test_tipo_desconhecido_vira_evento_desconhecido_nao_e_descartado():
    # Um tipo que o parser ainda não conhece (ex.: o `thinking` da issue 153244)
    # aparece, não some.
    ev = parse_linha_stream(json.dumps({"type": "thinking", "text": "..."}))
    assert isinstance(ev, EventoDesconhecido)
    assert ev.tipo == "thinking"


def test_linha_vazia_e_none():
    assert parse_linha_stream("") is None
    assert parse_linha_stream("   \n") is None


def test_linha_nao_json_levanta():
    with pytest.raises(StreamHermesInvalido):
        parse_linha_stream("isto não é json")


def test_linha_json_nao_objeto_levanta():
    with pytest.raises(StreamHermesInvalido):
        parse_linha_stream("[1, 2, 3]")


def test_delegacao_com_output_ilegivel_levanta():
    linha = json.dumps(
        {"type": "tool_result", "name": "delegate_task", "output": "isto não é json"}
    )
    ev = parse_linha_stream(linha)
    assert isinstance(ev, EventoToolResult)
    with pytest.raises(StreamHermesInvalido):
        ev.delegacao()


def test_delegacao_com_output_vazio_levanta():
    linha = json.dumps({"type": "tool_result", "name": "delegate_task", "output": ""})
    ev = parse_linha_stream(linha)
    assert isinstance(ev, EventoToolResult)
    with pytest.raises(StreamHermesInvalido):
        ev.delegacao()


def test_transcript_user_preserva_o_context_depois_do_segundo_pipe():
    linha = parse_linha_transcript(TRANSCRITO[0])
    assert linha is not None
    assert linha.hora == "05:25:01"
    assert linha.tipo == "user"
    # O ` | context:` faz parte do texto; só o primeiro `|` separa cabeçalho de texto.
    assert linha.texto.startswith("kickoff: Responda apenas com a palavra pong.")
    assert "| context:" in linha.texto


def test_transcript_tipos():
    tipos = [parse_linha_transcript(linha).tipo for linha in TRANSCRITO]  # type: ignore[union-attr]
    assert tipos == ["user", "start", "think", "assistant", "final", "final"]


def test_transcript_assistant_sem_espaco_antes_do_pipe():
    linha = parse_linha_transcript("05:25:05 assistant| pong")
    assert linha is not None
    assert linha.tipo == "assistant"
    assert linha.texto == "pong"


def test_transcript_vazio_e_none():
    assert parse_linha_transcript("") is None
    assert parse_linha_transcript("  \n") is None


def test_transcript_sem_separador_levanta():
    with pytest.raises(StreamHermesInvalido):
        parse_linha_transcript("05:25:05 isto não tem pipe")


def test_manifest():
    man = parse_manifest(
        {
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
    )
    assert man.delegation_id == "deleg_a3468a54"
    assert man.task_count == 1
    assert len(man.tarefas) == 1
    assert man.tarefas[0].index == 0
    assert man.tarefas[0].completed is True
    assert man.tarefas[0].goal == "Responda apenas com a palavra pong."
