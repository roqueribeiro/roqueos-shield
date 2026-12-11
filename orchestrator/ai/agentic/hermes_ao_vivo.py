"""O agente do Hermes ao vivo: a conversa do orquestrador e a árvore de subagentes.

Por que existe. O `agente_ao_vivo.py` modela o loop ReAct da coleira: uma coluna por
volta, um passo por comando. O Hermes é outra forma — ele pensa, chama ferramentas e,
quando delega (``delegate_task``), abre subagentes que correm por conta própria e
escrevem o próprio transcript. Para a tela mostrar o grafo orquestrador→subagentes que
o Roque pediu (clicável, com o que foi mandado a cada subagente e os passos internos de
cada um ao vivo), o doc ao vivo precisa carregar essa hierarquia. Este módulo é o
AGREGADOR: recebe os eventos já parseados do stream (de :mod:`hermes_stream`) e as
linhas dos transcripts dos subagentes, e monta o documento. Não fala com o Redis nem
com o Kali — quem lança o Hermes, acompanha e publica é o runner (outra camada).

A forma do documento é a do `agente_ao_vivo` (retrato inteiro a cada passo, não delta),
estendida de modo ADITIVO: os campos que a tela já lê continuam lá, e os `passos`
ganham dois `tipo` novos:

- ``ferramenta``: uma chamada de ferramenta que não é delegação (``name``, ``input``
  redigido, e a ``saida`` quando o ``tool_result`` casar pelo ``tool_call_id``).
- ``delegacao``: um ``delegate_task``. Carrega ``subagentes[]``, um por subtarefa, cada
  um com o ``goal``/``context`` que foi mandado, o resultado quando chega
  (``status``/``exit_reason``/``summary``/``tokens``) e os ``passos`` internos — as
  linhas do transcript daquele subagente, ao vivo. O grafo da tela desenha um nó por
  subagente pendurado no nó da delegação.

Os `tipo` que o `agente_ao_vivo` já emite (``pensamento``, ``veredito``, ``erro``)
continuam valendo; ``desconhecido`` preserva um evento que o parser ainda não nomeia,
em vez de descartá-lo.

O contrato do silêncio vale ao contrário aqui: o parser levanta numa linha ilegível; o
agregador, que recebe o já-parseado, NUNCA levanta — como o `agente_ao_vivo`, uma
janela quebrada não pode derrubar a investigação. O que ele não sabe casar, ele guarda
assim mesmo.

O que sai. Todo texto passa pelo ``scrub()``: a saída de um subagente contra o alvo é o
lugar mais provável de aparecer cabeçalho de autorização, cookie ou chave.
"""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any
from uuid import UUID, uuid4

import structlog

from orchestrator.ai.agentic.hermes_stream import (
    EventoDesconhecido,
    EventoResult,
    EventoSistema,
    EventoTexto,
    EventoToolResult,
    EventoToolUse,
    LinhaTranscript,
    ManifestDelegacao,
)
from orchestrator.domain.scrubber import scrub

log = structlog.get_logger(__name__)

TETO_DE_SAIDA = 6_000
TETO_DE_TEXTO = 8_000
# O veredito é o relato da invasão: a cadeia inteira, do ponto de entrada ao alcance.
# Até a 0.7.18 ele passava pelo teto de 2 mil caracteres guardando o FIM, e o laudo
# técnico mostrava só as últimas etapas (medido no Juice Shop em 10/12/2026: o relato
# começava em "…g\",\"createdAt\"" e as etapas 1 a 4 sumiam). O teto agora é largo,
# e quando estoura guarda o COMEÇO e o fim, nunca só o fim.
TETO_DO_VEREDITO = 60_000
# Abre o veredito de um relato parcial (teto de tempo). O laudo lê este começo para
# avisar que a cadeia é parcial: o executivo saía "confirmada" sem dizer isso (0.7.22).
MARCA_PARCIAL = "RELATO PARCIAL"


def _agora() -> str:
    return datetime.now(UTC).isoformat()


def _fim(texto: str, teto: int) -> str:
    return texto if len(texto) <= teto else "…" + texto[-teto:]


def _inteiro(texto: str, teto: int) -> str:
    """Começo e fim do texto, com o corte no meio marcado: as primeiras etapas ficam."""
    if len(texto) <= teto:
        return texto
    metade = teto // 2
    return texto[:metade] + "\n\n[… trecho do meio omitido …]\n\n" + texto[-metade:]


def _limpo(texto: Any, teto: int = TETO_DE_TEXTO) -> str:
    return scrub(_fim(str(texto or ""), teto))


def _estado_da_tarefa(t: Any) -> str:
    """Estado do subagente no grafo a partir da entrada do manifesto."""
    if getattr(t, "failed", False):
        return "erro"
    return "concluida" if t.completed else "em_andamento"


class AgregadorHermes:
    """Monta o doc ao vivo do Hermes a partir dos eventos e transcripts. Nunca levanta.

    Uso pelo runner::

        agg = AgregadorHermes(finding_id=..., titulo=..., alvo=..., dry_run=...)
        for linha in stream:
            ev = parse_linha_stream(linha)   # pode levantar; o runner trata
            if ev is not None:
                agg.evento(ev)
            publicar(agg.doc)                # retrato inteiro

    E, para os subagentes, conforme o runner descobre a pasta da delegação e tailha os
    ``task-<i>.log``::

        agg.registrar_manifesto(man)                     # alinha os subagentes
        agg.linha_subagente(task_index, linha_parseada)  # um passo interno
    """

    def __init__(
        self,
        finding_id: UUID | str,
        *,
        scan_id: UUID | str | None = None,
        titulo: str,
        alvo: str,
        dry_run: bool,
        max_turnos: int = 0,
    ) -> None:
        self.id = uuid4().hex
        self.finding_id = str(finding_id)
        self._turno = 0
        self.doc: dict[str, Any] = {
            "id": self.id,
            "finding_id": self.finding_id,
            "scan_id": str(scan_id) if scan_id else None,
            "titulo": scrub(titulo or ""),
            "alvo": scrub(alvo or ""),
            "dry_run": dry_run,
            "motor": "hermes",
            "model": None,
            "session_id": None,
            # `max_voltas`/`volta` ficam com os nomes que a tela já lê; para o Hermes a
            # "volta" é o turno (uma chamada de ferramenta do orquestrador).
            "max_voltas": max_turnos,
            "volta": 0,
            "estado": "pensando",
            "iniciada_em": _agora(),
            "atualizada_em": _agora(),
            "passos": [],
            "veredito": None,
            "erro": None,
        }

    # --- leitura interna ----------------------------------------------------------

    @property
    def passos(self) -> list[dict[str, Any]]:
        passos: list[dict[str, Any]] = self.doc["passos"]
        return passos

    def _novo_passo(self, tipo: str, **campos: Any) -> dict[str, Any]:
        p: dict[str, Any] = {
            "n": len(self.passos) + 1,
            "volta": self.doc["volta"],
            "tipo": tipo,
            "em": _agora(),
            **campos,
        }
        self.passos.append(p)
        self.doc["atualizada_em"] = _agora()
        return p

    def _passo_por_tool_call(self, tool_call_id: str | None) -> dict[str, Any] | None:
        if not tool_call_id:
            return None
        for p in reversed(self.passos):
            casa = p.get("tipo") in ("ferramenta", "delegacao")
            if casa and p.get("tool_call_id") == tool_call_id:
                achado: dict[str, Any] = p
                return achado
        return None

    def delegacao_aberta(self) -> dict[str, Any] | None:
        """A delegação ainda em andamento, ou ``None``.

        No modo ``-q`` (síncrono) o ``delegate_task`` bloqueia o orquestrador, então há
        no máximo uma delegação aberta por vez. O runner usa isto para rotear as linhas
        de transcript que chegam antes de o ``tool_result`` revelar o ``delegation_id``.
        """
        for p in reversed(self.passos):
            if p.get("tipo") == "delegacao" and p.get("estado") == "em_andamento":
                aberta: dict[str, Any] = p
                return aberta
        return None

    def _delegacao_por_id(self, delegation_id: str | None) -> dict[str, Any] | None:
        if not delegation_id:
            return None
        for p in reversed(self.passos):
            if p.get("tipo") == "delegacao" and p.get("delegation_id") == delegation_id:
                achado: dict[str, Any] = p
                return achado
        return None

    # --- eventos do stream do orquestrador ----------------------------------------

    def evento(self, ev: Any) -> None:
        """Consome um evento já parseado do stream. Nunca levanta."""
        try:
            if isinstance(ev, EventoSistema):
                self.doc["model"] = ev.model or self.doc["model"]
                if ev.session_id:
                    self.doc["session_id"] = ev.session_id
                self.doc["atualizada_em"] = _agora()
            elif isinstance(ev, EventoTexto):
                if ev.texto and ev.texto.strip():
                    self._novo_passo("pensamento", texto=_limpo(ev.texto))
            elif isinstance(ev, EventoToolUse):
                self._tool_use(ev)
            elif isinstance(ev, EventoToolResult):
                self._tool_result(ev)
            elif isinstance(ev, EventoResult):
                self._result(ev)
            elif isinstance(ev, EventoDesconhecido):
                self._novo_passo("desconhecido", subtipo=str(ev.tipo))
        except Exception as e:  # noqa: BLE001
            # Janela, não resultado: um evento torto não pode derrubar o doc ao vivo.
            log.warning("hermes.live_evento_torto", id=self.id, error=str(e)[:200])

    def _tool_use(self, ev: EventoToolUse) -> None:
        self._turno += 1
        self.doc["volta"] = self._turno
        if ev.e_delegacao:
            subagentes: list[dict[str, Any]] = []
            for i, sub in enumerate(ev.subtarefas()):
                subagentes.append(
                    {
                        "task_index": i,
                        "subagent_id": None,
                        "goal": _limpo(sub.goal, 2000),
                        "context": _limpo(sub.context, 2000),
                        "status": None,
                        "exit_reason": None,
                        "summary": None,
                        "tokens": {},
                        "duration_seconds": None,
                        "live_transcript": None,
                        "estado": "em_andamento",
                        "passos": [],
                    }
                )
            self._novo_passo(
                "delegacao",
                tool_call_id=ev.tool_call_id,
                delegation_id=None,
                estado="em_andamento",
                subagentes=subagentes,
            )
            self.doc["estado"] = "delegando"
        else:
            self._novo_passo(
                "ferramenta",
                tool_call_id=ev.tool_call_id,
                nome=ev.name,
                entrada=_limpo(ev.input, 2000),
                estado="pendente",
                saida=None,
                is_error=None,
            )
            self.doc["estado"] = "agindo"

    def _tool_result(self, ev: EventoToolResult) -> None:
        passo = self._passo_por_tool_call(ev.tool_call_id)
        if ev.e_delegacao:
            # O output é string JSON (parse duplo); o parser levanta se ilegível, aqui
            # o agregador engole e marca o que deu para marcar.
            try:
                deleg = ev.delegacao()
            except Exception:  # noqa: BLE001
                deleg = None
            if passo is None:
                # tool_result sem o tool_use correspondente (stream cortado): preserva.
                passo = self._novo_passo(
                    "delegacao",
                    tool_call_id=ev.tool_call_id,
                    delegation_id=None,
                    estado="em_andamento",
                    subagentes=[],
                )
            if deleg is not None:
                passo["delegation_id"] = deleg.delegation_id
                passo["note"] = _limpo(deleg.note, 1000)
                self._casar_resultados(passo, deleg.resultados)
            recusada = bool(ev.is_error) or bool(deleg is not None and deleg.error)
            if recusada:
                # O motivo da recusa vai para o grafo (antes só o "erro" chegava, e o
                # operador não tinha como saber por quê), e o subagente que nunca rodou
                # não fica "em andamento" para sempre.
                motivo = deleg.error if deleg is not None and deleg.error else ev.output
                passo["erro"] = _limpo(motivo, 1000)
                for sub in passo["subagentes"]:
                    if sub.get("estado") == "em_andamento":
                        sub["estado"] = "erro"
            passo["estado"] = "erro" if recusada else "concluida"
            self.doc["estado"] = "pensando"
        else:
            saida = _limpo(ev.output, TETO_DE_SAIDA)
            if passo is None:
                passo = self._novo_passo(
                    "ferramenta",
                    tool_call_id=ev.tool_call_id,
                    nome=ev.name,
                    entrada=None,
                    estado="pendente",
                    saida=None,
                    is_error=None,
                )
            passo["saida"] = saida
            passo["is_error"] = bool(ev.is_error)
            passo["estado"] = "erro" if ev.is_error else "concluida"
            self.doc["estado"] = "pensando"

    def _casar_resultados(self, passo: dict[str, Any], resultados: list[Any]) -> None:
        subagentes: list[dict[str, Any]] = passo["subagentes"]
        for r in resultados:
            alvo = self._subagente_por_indice(subagentes, r.task_index)
            if alvo is None:
                # O resultado trouxe um subagente que o tool_use não tinha: cria.
                alvo = {
                    "task_index": r.task_index,
                    "subagent_id": None,
                    "goal": "",
                    "context": "",
                    "status": None,
                    "exit_reason": None,
                    "summary": None,
                    "tokens": {},
                    "duration_seconds": None,
                    "live_transcript": None,
                    "estado": "em_andamento",
                    "passos": [],
                }
                subagentes.append(alvo)
            alvo["subagent_id"] = r.subagent_id or alvo.get("subagent_id")
            alvo["status"] = r.status
            alvo["exit_reason"] = r.exit_reason
            alvo["summary"] = _limpo(r.summary, 2000)
            alvo["tokens"] = r.tokens
            alvo["duration_seconds"] = r.duration_seconds
            alvo["live_transcript"] = r.live_transcript
            alvo["estado"] = "concluida"

    @staticmethod
    def _subagente_por_indice(
        subagentes: list[dict[str, Any]], task_index: int | None
    ) -> dict[str, Any] | None:
        if task_index is None:
            return None
        for s in subagentes:
            if s.get("task_index") == task_index:
                return s
        return None

    def _result(self, ev: EventoResult) -> None:
        if ev.session_id:
            self.doc["session_id"] = ev.session_id
        if ev.error:
            texto = _limpo(ev.error, 2000)
            self._novo_passo("erro", texto=texto)
            self.doc["erro"] = texto
            self.doc["estado"] = "falhou"
        else:
            veredito = {
                "texto": scrub(_inteiro(str(ev.text or ""), TETO_DO_VEREDITO)),
                "exit_code": ev.exit_code,
                "tokens": ev.tokens,
            }
            self._novo_passo("veredito", **veredito)
            self.doc["veredito"] = veredito
            self.doc["estado"] = "concluida"

    def cancelar(self) -> None:
        """Fecha o doc como parado pelo operador (estado terminal). Espelha o agente_ao_vivo."""
        self._novo_passo("cancelado", texto="investigação parada pelo operador")
        self.doc["estado"] = "cancelada"

    def falhar(self, erro: BaseException) -> None:
        """Fecha o doc como falho (estado terminal), sem levantar."""
        texto = _limpo(f"{type(erro).__name__}: {erro}", 500)
        self._novo_passo("erro", texto=texto)
        self.doc["erro"] = texto
        self.doc["estado"] = "falhou"

    # --- subagentes: manifesto e transcript ao vivo -------------------------------

    def registrar_manifesto(self, man: ManifestDelegacao) -> None:
        """Alinha a delegação aberta com o ``manifest.json`` daquela pasta.

        O runner descobre a pasta ``live/<delegation_id>/`` e lê o manifesto antes de
        tailhar os logs: é aqui que o ``delegation_id`` entra no passo (o ``tool_use``
        não o traz; só o ``tool_result``, que no modo síncrono só vem no fim). Com o
        ``delegation_id`` no passo, as linhas de transcript roteiam por ele.
        """
        try:
            passo = self._delegacao_por_id(man.delegation_id)
            if passo is None:
                aberta = self.delegacao_aberta()
                # Só adota a delegação aberta que ainda não tem id: uma pasta de outra
                # delegação (de um lançamento anterior, no mesmo cache) não pode
                # sequestrar a árvore desta.
                if aberta is not None and not aberta.get("delegation_id"):
                    passo = aberta
            if passo is None:
                return
            passo["delegation_id"] = man.delegation_id
            subagentes: list[dict[str, Any]] = passo["subagentes"]
            for t in man.tarefas:
                alvo = self._subagente_por_indice(subagentes, t.index)
                if alvo is None:
                    alvo = {
                        "task_index": t.index,
                        "subagent_id": None,
                        "goal": _limpo(t.goal, 2000),
                        "context": "",
                        "status": t.status or None,
                        "exit_reason": t.exit_reason or None,
                        "summary": None,
                        "tokens": {},
                        "duration_seconds": None,
                        "live_transcript": t.log or None,
                        "estado": _estado_da_tarefa(t),
                        "passos": [],
                    }
                    subagentes.append(alvo)
                else:
                    if t.goal and not alvo.get("goal"):
                        alvo["goal"] = _limpo(t.goal, 2000)
                    if t.log and not alvo.get("live_transcript"):
                        alvo["live_transcript"] = t.log
                    if t.status:
                        alvo["status"] = t.status
                    if t.exit_reason:
                        alvo["exit_reason"] = t.exit_reason
                    if t.completed:
                        alvo["estado"] = _estado_da_tarefa(t)
        except Exception as e:  # noqa: BLE001
            log.warning("hermes.live_manifesto_torto", id=self.id, error=str(e)[:200])

    def linha_subagente(
        self,
        task_index: int | None,
        linha: LinhaTranscript,
        *,
        delegation_id: str | None = None,
    ) -> None:
        """Acrescenta um passo interno a um subagente, a partir de uma linha do log.

        Roteia pela ``delegation_id`` quando conhecida, senão pela delegação aberta (no
        modo síncrono há uma só). Nunca levanta: uma linha que não acha dono é
        descartada com silêncio, porque ela já vive no arquivo append-only do Kali — a
        perda aqui é de eco ao vivo, não de registro.
        """
        try:
            passo = self._delegacao_por_id(delegation_id)
            if passo is None:
                aberta = self.delegacao_aberta()
                if aberta is not None and not (delegation_id and aberta.get("delegation_id")):
                    passo = aberta
            if passo is None:
                return
            alvo = self._subagente_por_indice(passo["subagentes"], task_index)
            if alvo is None:
                return
            passos_sub: list[dict[str, Any]] = alvo["passos"]
            passos_sub.append(
                {
                    "n": len(passos_sub) + 1,
                    "hora": linha.hora,
                    "tipo": linha.tipo,
                    "texto": _limpo(linha.texto, 2000),
                }
            )
            self.doc["atualizada_em"] = _agora()
        except Exception as e:  # noqa: BLE001
            log.warning("hermes.live_linha_torta", id=self.id, error=str(e)[:200])

    def _subagente_do_log(
        self, task_index: int | None, delegation_id: str | None
    ) -> dict[str, Any] | None:
        passo = self._delegacao_por_id(delegation_id)
        if passo is None:
            aberta = self.delegacao_aberta()
            if aberta is not None and not (delegation_id and aberta.get("delegation_id")):
                passo = aberta
        if passo is None:
            return None
        return self._subagente_por_indice(passo["subagentes"], task_index)

    def continuar_subagente(
        self, task_index: int | None, texto: str, *, delegation_id: str | None = None
    ) -> bool:
        """Uma linha física sem cabeçalho continua o passo anterior do subagente.

        Devolve ``False`` quando não há a quem anexar (aí a linha é ilegível de fato e o
        chamador loga). Nunca levanta.
        """
        try:
            alvo = self._subagente_do_log(task_index, delegation_id)
            if alvo is None:
                return False
            passos_sub: list[dict[str, Any]] = alvo["passos"]
            linha = texto.rstrip("\n")
            if not passos_sub:
                passos_sub.append(
                    {"n": 1, "hora": "", "tipo": "texto", "texto": _limpo(linha, 2000)}
                )
            else:
                ultimo = passos_sub[-1]
                ultimo["texto"] = _limpo(f"{ultimo.get('texto') or ''}\n{linha}", 2000)
            self.doc["atualizada_em"] = _agora()
            return True
        except Exception as e:  # noqa: BLE001
            log.warning("hermes.live_continuacao_torta", id=self.id, error=str(e)[:200])
            return False

    def relato_parcial(self, teto: int = 24_000) -> str:
        """O que a investigação alcançou até agora, em texto, para fechar no teto.

        O orquestrador (pensamentos e ferramentas) e, por subagente, o objetivo, o
        resumo quando já houver e os últimos passos. Já redigido (``scrub`` na entrada).
        """
        partes: list[str] = []
        for p in self.passos:
            tipo = p.get("tipo")
            if tipo == "pensamento" and p.get("texto"):
                partes.append(f"[orquestrador] {p['texto']}")
            elif tipo == "ferramenta":
                saida = str(p.get("saida") or "")[-1500:]
                partes.append(f"[ferramenta {p.get('nome')}] {p.get('entrada') or ''}\n{saida}")
            elif tipo == "delegacao":
                for sub in p.get("subagentes") or []:
                    cab = f"### Subagente {sub.get('task_index')}: {sub.get('goal') or ''}"
                    corpo = [cab]
                    if sub.get("summary"):
                        corpo.append(f"Resumo: {sub['summary']}")
                    for ps in (sub.get("passos") or [])[-12:]:
                        corpo.append(f"- {ps.get('tipo')}: {ps.get('texto') or ''}")
                    partes.append("\n".join(corpo))
        return _inteiro("\n\n".join(partes), teto)

    def fechar_parcial(self, erro: BaseException, *, resumo: str, transcricao: str) -> None:
        """Fecha com relato PARCIAL: o teto bateu, mas o alcançado vai para o laudo.

        Estado ``concluida`` com ``parcial: true`` e o erro registrado: o laudo e a tela
        dizem que é parcial, e a cadeia sai do resumo (ou da transcrição, se o modelo
        não resumiu). Nunca é o silêncio de um veredito vazio.
        """
        aviso = (
            f"{MARCA_PARCIAL}: o teto de tempo da investigação bateu antes de o Hermes "
            "fechar o veredito. O que segue é o que os subagentes já tinham alcançado."
        )
        corpo = resumo.strip() or transcricao
        if resumo.strip():
            corpo += "\n\n---\nTranscrição alcançada:\n\n" + transcricao
        texto = scrub(_inteiro(f"{aviso}\n\n{corpo}", TETO_DO_VEREDITO))
        erro_txt = _limpo(f"{type(erro).__name__}: {erro}", 500)
        self._novo_passo("erro", texto=erro_txt)
        veredito = {"texto": texto, "parcial": True, "exit_code": None, "tokens": {}}
        self._novo_passo("veredito", **veredito)
        self.doc["veredito"] = veredito
        self.doc["erro"] = erro_txt
        self.doc["parcial"] = True
        self.doc["estado"] = "concluida"
