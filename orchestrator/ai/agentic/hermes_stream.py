"""O stream do Hermes, lido sem mentir.

Por que existe. Para o Hermes virar o agente ao vivo (decisão de 03/12/2026), o
orchestrator precisa ler o que ele faz enquanto ele faz. O Hermes v0.23.6, rodado
com ``--format stream-json``, escreve uma linha JSON por evento no stdout; e quando
delega a subagentes (``delegate_task``), escreve um transcript ao vivo por subagente
dentro do Kali, feito para ``tail -f``. Este módulo é só o PARSER desses dois
formatos: linha de stream e linha de transcript viram eventos tipados. Quem lança o
Hermes, acompanha os transcripts e publica no doc ao vivo é de outra camada.

O formato do stream (confirmado num run real no Kali em 06/12/2026):

- ``system`` (``subtype: "init"``): ``model``, ``session_id`` (vem vazio aqui),
  ``timestamp``.
- ``text``: um delta de texto do assistente.
- ``tool_use``: ``name``, ``tool_call_id``, ``input``. Para ``delegate_task`` o
  ``input.tasks[]`` é um array de ``{goal, context}`` — o que o orquestrador manda a
  cada subagente, e pode abrir vários em paralelo.
- ``tool_result``: ``name``, ``tool_call_id``, ``output`` (até 5000 chars),
  ``duration_ms``, ``is_error``. Para ``delegate_task`` o ``output`` é uma STRING
  JSON (parse duplo) com ``results[]`` por subagente (``subagent_id``, ``status``,
  ``exit_reason``, ``summary``, ``tokens``, ``tool_trace``, ``live_transcript``) e o
  ``delegation_id`` do grupo. A ligação pai↔filho é o ``tool_call_id``.
- ``result``: o envelope final, com o ``session_id`` real, ``exit_code``, ``text``,
  ``tokens`` e ``error`` quando falha.

O contrato do silêncio vale aqui como nos adapters: uma linha não-vazia que deveria
ser JSON e não é, ou um ``delegate_task`` cujo ``output`` não parseia, é um defeito,
não um evento a engolir — levanta :class:`StreamHermesInvalido`. Linha vazia é
``None`` (fim de arquivo, keep-alive). Tipo de evento desconhecido vira
:class:`EventoDesconhecido`, preservado e não descartado: um stream que ganha um tipo
novo amanhã aparece, não some.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from typing import Any


class StreamHermesInvalido(ValueError):
    """Uma linha que deveria ser JSON válido do Hermes e não é."""


# --- Eventos do stream (stdout do `hermes chat --format stream-json`) -------------


@dataclass(frozen=True)
class EventoSistema:
    """`type: "system"`, `subtype: "init"`: o começo da conversa."""

    model: str
    session_id: str
    timestamp: int | None


@dataclass(frozen=True)
class EventoTexto:
    """`type: "text"`: um delta de texto do assistente."""

    texto: str
    timestamp: int | None


@dataclass(frozen=True)
class SubtarefaDelegada:
    """Uma entrada de `delegate_task.input.tasks[]`: o que vai a um subagente."""

    goal: str
    context: str


@dataclass(frozen=True)
class EventoToolUse:
    """`type: "tool_use"`: o agente chamou uma ferramenta."""

    name: str
    tool_call_id: str | None
    input: dict[str, Any]
    timestamp: int | None

    @property
    def e_delegacao(self) -> bool:
        return self.name == "delegate_task"

    def subtarefas(self) -> list[SubtarefaDelegada]:
        """As subtarefas delegadas, ou `[]` quando não é um `delegate_task`.

        Uma chamada de `delegate_task` pode abrir vários subagentes em paralelo (o
        `input.tasks` é um array), então devolve uma lista.
        """
        if not self.e_delegacao:
            return []
        tarefas = self.input.get("tasks")
        if not isinstance(tarefas, list):
            return []
        saida: list[SubtarefaDelegada] = []
        for t in tarefas:
            if isinstance(t, dict):
                saida.append(
                    SubtarefaDelegada(
                        goal=str(t.get("goal") or ""),
                        context=str(t.get("context") or ""),
                    )
                )
        return saida


@dataclass(frozen=True)
class ResultadoSubagente:
    """Um item de `delegate_task.output.results[]`: como um subagente terminou."""

    subagent_id: str
    task_index: int | None
    status: str
    exit_reason: str
    summary: str
    tokens: dict[str, Any]
    duration_seconds: float | None
    live_transcript: str | None


@dataclass(frozen=True)
class ResultadoDelegacao:
    """O `output` já parseado de um `tool_result` de `delegate_task`."""

    delegation_id: str | None
    resultados: list[ResultadoSubagente]
    note: str
    # O Hermes recusa a delegação inteira devolvendo `{"error": "..."}` (por exemplo,
    # pedir mais filhos do que `delegation.oneshot_max_children` permite).
    error: str = ""


@dataclass(frozen=True)
class EventoToolResult:
    """`type: "tool_result"`: a ferramenta devolveu."""

    name: str
    tool_call_id: str | None
    output: str
    duration_ms: int | None
    is_error: bool
    timestamp: int | None

    @property
    def e_delegacao(self) -> bool:
        return self.name == "delegate_task"

    def delegacao(self) -> ResultadoDelegacao | None:
        """O resultado da delegação, ou `None` quando não é um `delegate_task`.

        O `output` do `delegate_task` é uma STRING JSON (parse duplo). Se ela não for
        vazia e não parsear, levanta :class:`StreamHermesInvalido`: um resultado de
        delegação ilegível é um defeito, não um "sem subagentes".
        """
        if not self.e_delegacao:
            return None
        bruto = self.output or ""
        if not bruto.strip():
            raise StreamHermesInvalido("tool_result de delegate_task com output vazio")
        try:
            dado = json.loads(bruto)
        except json.JSONDecodeError as e:
            raise StreamHermesInvalido(f"output de delegate_task não é JSON: {bruto[:200]}") from e
        if not isinstance(dado, dict):
            raise StreamHermesInvalido("output de delegate_task não é um objeto JSON")
        resultados: list[ResultadoSubagente] = []
        for r in dado.get("results") or []:
            if not isinstance(r, dict):
                continue
            dur = r.get("duration_seconds")
            resultados.append(
                ResultadoSubagente(
                    subagent_id=str(r.get("subagent_id") or ""),
                    task_index=_inteiro(r.get("task_index")),
                    status=str(r.get("status") or ""),
                    exit_reason=str(r.get("exit_reason") or ""),
                    summary=str(r.get("summary") or ""),
                    tokens=_dict(r.get("tokens")),
                    duration_seconds=float(dur) if isinstance(dur, (int, float)) else None,
                    live_transcript=str(r.get("live_transcript"))
                    if r.get("live_transcript")
                    else None,
                )
            )
        return ResultadoDelegacao(
            delegation_id=str(dado["delegation_id"]) if dado.get("delegation_id") else None,
            resultados=resultados,
            note=str(dado.get("note") or ""),
            error=str(dado.get("error") or ""),
        )


@dataclass(frozen=True)
class EventoResult:
    """`type: "result"`: o envelope final da conversa."""

    session_id: str
    exit_code: int | None
    text: str
    tokens: dict[str, Any]
    duration_ms: int | None
    error: str | None
    timestamp: int | None


@dataclass(frozen=True)
class EventoDesconhecido:
    """Um `type` que este parser ainda não conhece — preservado, não descartado."""

    tipo: str
    bruto: dict[str, Any]


Evento = (
    EventoSistema
    | EventoTexto
    | EventoToolUse
    | EventoToolResult
    | EventoResult
    | EventoDesconhecido
)


def _inteiro(valor: Any) -> int | None:
    return valor if isinstance(valor, int) and not isinstance(valor, bool) else None


def _dict(valor: Any) -> dict[str, Any]:
    return valor if isinstance(valor, dict) else {}


def parse_linha_stream(linha: str) -> Evento | None:
    """Uma linha do stdout do Hermes em `--format stream-json` vira um evento.

    Linha vazia → `None`. Linha não-vazia que não é um objeto JSON →
    :class:`StreamHermesInvalido` (não se engole uma linha ilegível). `type`
    desconhecido → :class:`EventoDesconhecido`.
    """
    texto = linha.strip()
    if not texto:
        return None
    try:
        dado = json.loads(texto)
    except json.JSONDecodeError as e:
        raise StreamHermesInvalido(f"linha não-JSON no stream do Hermes: {texto[:200]}") from e
    if not isinstance(dado, dict):
        raise StreamHermesInvalido(f"linha de stream não é um objeto JSON: {texto[:200]}")

    tipo = dado.get("type")
    ts = _inteiro(dado.get("timestamp"))
    if tipo == "system":
        return EventoSistema(
            model=str(dado.get("model") or ""),
            session_id=str(dado.get("session_id") or ""),
            timestamp=ts,
        )
    if tipo == "text":
        return EventoTexto(texto=str(dado.get("text") or ""), timestamp=ts)
    if tipo == "tool_use":
        return EventoToolUse(
            name=str(dado.get("name") or ""),
            tool_call_id=str(dado["tool_call_id"]) if dado.get("tool_call_id") else None,
            input=_dict(dado.get("input")),
            timestamp=ts,
        )
    if tipo == "tool_result":
        return EventoToolResult(
            name=str(dado.get("name") or ""),
            tool_call_id=str(dado["tool_call_id"]) if dado.get("tool_call_id") else None,
            output=str(dado.get("output") or ""),
            duration_ms=_inteiro(dado.get("duration_ms")),
            is_error=bool(dado.get("is_error")),
            timestamp=ts,
        )
    if tipo == "result":
        return EventoResult(
            session_id=str(dado.get("session_id") or ""),
            exit_code=_inteiro(dado.get("exit_code")),
            text=str(dado.get("text") or ""),
            tokens=_dict(dado.get("tokens")),
            duration_ms=_inteiro(dado.get("duration_ms")),
            error=str(dado["error"]) if dado.get("error") else None,
            timestamp=ts,
        )
    return EventoDesconhecido(tipo=str(tipo), bruto=dado)


# --- Transcript ao vivo de um subagente ------------------------------------------
# `~/.hermes/cache/delegation/live/<delegation_id>/task-<i>.log`, append-only,
# linhas no formato `HH:MM:SS tipo | texto`. O texto pode conter ` | ` (o kickoff do
# subagente traz `goal | context:`), então só o PRIMEIRO `|` separa cabeçalho de texto.


@dataclass(frozen=True)
class LinhaTranscript:
    """Uma linha de `task-<i>.log`: o passo interno de um subagente, ao vivo."""

    hora: str
    tipo: str  # user | start | think | assistant | final
    texto: str


def parse_linha_transcript(linha: str) -> LinhaTranscript | None:
    """Uma linha de `task-<i>.log` vira um passo, ou `None` se vazia.

    Uma linha não-vazia sem o separador `|`, ou sem `HH:MM:SS tipo` no cabeçalho, é um
    formato que não reconhecemos: levanta :class:`StreamHermesInvalido` em vez de
    inventar um passo.
    """
    bruto = linha.rstrip("\n")
    if not bruto.strip():
        return None
    cabecalho, sep, texto = bruto.partition("|")
    if not sep:
        raise StreamHermesInvalido(f"linha de transcript sem separador: {bruto[:200]}")
    partes = cabecalho.split()
    if len(partes) < 2:
        raise StreamHermesInvalido(f"cabeçalho de transcript inesperado: {bruto[:200]}")
    hora, tipo = partes[0], partes[1]
    return LinhaTranscript(hora=hora, tipo=tipo, texto=texto.strip())


# Estados terminais de uma tarefa no `manifest.json`. O Hermes v0.23.6 escreve só
# `status`/`exit_reason` (não há campo `completed`): medido em produção em 07/12/2026,
# o subagente terminava e o grafo o mostrava "em andamento" para sempre.
STATUS_TERMINAIS_OK = frozenset({"completed", "done", "success", "succeeded"})
STATUS_TERMINAIS_ERRO = frozenset(
    {"failed", "error", "errored", "timeout", "timed_out", "cancelled", "canceled", "interrupted"}
)


@dataclass(frozen=True)
class TarefaManifest:
    """Uma entrada de `manifest.json.tasks[]`: um subagente e seu estado."""

    index: int | None
    goal: str
    log: str
    status: str
    exit_reason: str
    model: str
    completed: bool
    failed: bool = False


@dataclass(frozen=True)
class ManifestDelegacao:
    """`manifest.json` da pasta de uma delegação: os filhos e o estado de cada um."""

    delegation_id: str
    started: str
    task_count: int | None
    model: str
    tarefas: list[TarefaManifest]


def parse_manifest(dado: dict[str, Any]) -> ManifestDelegacao:
    """O `manifest.json` de uma delegação vira a lista de subagentes e seus estados."""
    tarefas: list[TarefaManifest] = []
    for t in dado.get("tasks") or []:
        if not isinstance(t, dict):
            continue
        status = str(t.get("status") or "")
        st = status.strip().lower()
        falhou = st in STATUS_TERMINAIS_ERRO
        tarefas.append(
            TarefaManifest(
                index=_inteiro(t.get("index")),
                goal=str(t.get("goal") or ""),
                log=str(t.get("log") or ""),
                status=status,
                exit_reason=str(t.get("exit_reason") or ""),
                model=str(t.get("model") or ""),
                completed=bool(t.get("completed")) or st in STATUS_TERMINAIS_OK or falhou,
                failed=falhou,
            )
        )
    return ManifestDelegacao(
        delegation_id=str(dado.get("delegation_id") or ""),
        started=str(dado.get("started") or ""),
        task_count=_inteiro(dado.get("task_count")),
        model=str(dado.get("model") or ""),
        tarefas=tarefas,
    )
