"""O agente ao vivo: cada tentativa da investigação, enquanto ela acontece.

Por que existe. O loop ReAct de `agentic/cai_expert.py` (o modelo pensa, pede um
comando, a coleira decide, o modelo lê a saída e tenta de novo) só devolvia o
transcript inteiro no fim do `POST /investigate`. Até lá a tela não sabia o que o
agente estava tentando, se a coleira tinha recusado, nem em que volta ele estava. Numa
investigação de dez voltas num modelo local, eram minutos de tela parada.

O que publica. Um documento por investigação, reescrito inteiro a cada passo (retrato,
não delta, como o `ao_vivo` da triagem: quem abre no meio vê tudo):

- `passos`: em ordem, cada um com a `volta` do modelo em que nasceu e o `tipo`:
  `pensamento` (o texto que o modelo escreveu antes de agir), `comando` (argv, fase,
  hipótese e a decisão da coleira: `pendente`, `recusado`, `planejado` em dry_run ou
  `executado`, com código de saída e a saída redigida), `veredito`, `limite` (acabaram
  as voltas sem `conclude`) e `erro`.
- `estado`: `pensando` (esperando o modelo), `agindo` (comando na coleira),
  `concluida`, `falhou`.

Onde mora. Redis, como o `ao_vivo`: `rs:agente_ao_vivo:<id>` e um ponteiro
`rs:agente_ao_vivo:achado:<finding_id>` para a investigação mais recente do achado,
ambos com TTL. A tela lê por `GET /ui/api/findings/{id}/agent-live`. Não é o registro
da investigação: o que vale para auditoria continua sendo o `audit_log`
(`investigate.run` e `investigate.commands`).

O que sai. Todo texto passa pelo `scrub()`: a saída de um comando contra o alvo é o
lugar mais provável de aparecer cabeçalho de autorização, cookie ou chave.

Nunca levanta. Sem Redis a investigação segue e `ler_do_achado()` diz
`disponivel=False`, para a tela não mostrar um agente calado.
"""

from __future__ import annotations

import json
from collections.abc import Awaitable, Callable, Sequence
from datetime import UTC, datetime
from typing import Any
from uuid import UUID, uuid4

import structlog

from orchestrator.domain.scrubber import scrub

log = structlog.get_logger(__name__)

TTL_SEGUNDOS = 6 * 3600
# A saída de um nmap -sV cabe; a de um nikto inteiro não precisa caber. Fica o FIM,
# que é onde a ferramenta resume.
TETO_DE_SAIDA = 6_000
TETO_DE_TEXTO = 8_000

Publicador = Callable[[str, str, dict[str, Any]], Awaitable[None]]


def chave(investigacao_id: str) -> str:
    return f"rs:agente_ao_vivo:{investigacao_id}"


def chave_do_achado(finding_id: UUID | str) -> str:
    return f"rs:agente_ao_vivo:achado:{finding_id}"


def chave_cancelar(investigacao_id: str) -> str:
    return f"rs:agente_ao_vivo:cancelar:{investigacao_id}"


async def pedir_cancelamento(finding_id: UUID | str) -> str | None:
    """Pede o cancelamento da investigação mais recente de um achado.

    Grava uma marca no Redis que o loop lê a cada volta. Devolve o id da investigação
    marcada, ou ``None`` se não há investigação ao vivo recente (ou o Redis não
    respondeu) — a rota traduz isso num 404 em vez de fingir que parou algo.
    """
    from orchestrator.ai.ao_vivo import _cliente

    try:
        r = _cliente()
        inv_id = await r.get(chave_do_achado(finding_id))
        if not inv_id:
            return None
        inv = inv_id.decode() if isinstance(inv_id, bytes) else str(inv_id)
        await r.set(chave_cancelar(inv), "1", ex=TTL_SEGUNDOS)
        return inv
    except Exception as e:  # noqa: BLE001
        log.warning("agent.cancel_request_failed", finding_id=str(finding_id), error=str(e)[:200])
        return None


def _agora() -> str:
    return datetime.now(UTC).isoformat()


def _fim(texto: str, teto: int) -> str:
    return texto if len(texto) <= teto else "…" + texto[-teto:]


def _limpo(texto: Any, teto: int = TETO_DE_TEXTO) -> str:
    return scrub(_fim(str(texto or ""), teto))


async def _publicar_no_redis(finding_id: str, investigacao_id: str, doc: dict[str, Any]) -> None:
    from orchestrator.ai.ao_vivo import _cliente

    r = _cliente()
    await r.set(chave(investigacao_id), json.dumps(doc, ensure_ascii=False), ex=TTL_SEGUNDOS)
    await r.set(chave_do_achado(finding_id), investigacao_id, ex=TTL_SEGUNDOS)


async def ler_do_achado(finding_id: UUID | str) -> dict[str, Any]:
    """A investigação mais recente de um achado, ou `investigacao=None` se não houve."""
    from orchestrator.ai.ao_vivo import _cliente

    try:
        r = _cliente()
        inv_id = await r.get(chave_do_achado(finding_id))
        bruto = (
            await r.get(chave(inv_id.decode() if isinstance(inv_id, bytes) else inv_id))
            if inv_id
            else None
        )
    except Exception as e:  # noqa: BLE001
        log.warning("agent.live_read_failed", finding_id=str(finding_id), error=str(e)[:200])
        return {
            "disponivel": False,
            "motivo": "redis indisponível",
            "agora": _agora(),
            "investigacao": None,
        }
    investigacao: dict[str, Any] | None = None
    if bruto:
        try:
            investigacao = json.loads(bruto)
        except (TypeError, ValueError):
            # Documento ilegível é dito, não escondido: a tela mostra o motivo.
            return {
                "disponivel": False,
                "motivo": "registro ao vivo ilegível",
                "agora": _agora(),
                "investigacao": None,
            }
    return {"disponivel": True, "agora": _agora(), "investigacao": investigacao}


async def id_atual_do_achado(finding_id: UUID | str) -> str | None:
    """O id da investigação mais recente do achado, ou ``None``. Nunca levanta.

    Sem Redis devolve ``None``: quem chama usa só para separar a investigação nova da
    anterior, e sem Redis não há tela acompanhando de qualquer forma.
    """
    from orchestrator.ai.ao_vivo import _cliente

    try:
        bruto = await _cliente().get(chave_do_achado(finding_id))
    except Exception as e:  # noqa: BLE001
        log.warning("agent.live_pointer_failed", finding_id=str(finding_id), error=str(e)[:200])
        return None
    if not bruto:
        return None
    return bruto.decode() if isinstance(bruto, bytes) else str(bruto)


async def fechar_como_falha(
    finding_id: UUID | str,
    *,
    anterior: str | None,
    erro: BaseException,
    scan_id: UUID | str | None,
    titulo: str,
    alvo: str,
    dry_run: bool,
    max_voltas: int,
    publicar: Publicador | None = None,
) -> None:
    """A investigação em segundo plano morreu: a tela precisa saber, e saber por quê.

    Se o motor chegou a publicar a investigação nova e ela ficou aberta, ela vira
    ``falhou`` com o erro. Se nada foi publicado (morreu antes, por exemplo na trava de
    escopo), nasce um documento ``falhou`` só para dizer isso. Investigação que já
    terminou (concluída, cancelada, falhou) fica como está. Nunca levanta.
    """
    pub = publicar or _publicar_no_redis
    try:
        atual = await ler_do_achado(finding_id)
        doc = atual.get("investigacao")
        if doc and doc.get("id") != anterior:
            if doc.get("estado") in {"concluida", "falhou", "cancelada"}:
                return
            texto = _limpo(f"{type(erro).__name__}: {erro}", 500)
            doc.setdefault("passos", []).append(
                {
                    "n": len(doc.get("passos") or []) + 1,
                    "volta": doc.get("volta", 0),
                    "tipo": "erro",
                    "em": _agora(),
                    "texto": texto,
                }
            )
            doc["erro"] = texto
            doc["estado"] = "falhou"
            doc["atualizada_em"] = _agora()
            await pub(str(finding_id), str(doc["id"]), doc)
            return
        vivo = InvestigacaoAoVivo(
            finding_id,
            scan_id=scan_id,
            titulo=titulo,
            alvo=alvo,
            dry_run=dry_run,
            max_voltas=max_voltas,
            publicar=pub,
        )
        await vivo.falhar(erro)
    except Exception as e:  # noqa: BLE001
        log.warning(
            "agent.live_fail_publish_failed", finding_id=str(finding_id), error=str(e)[:200]
        )


class InvestigacaoAoVivo:
    """Uma investigação do agente, publicada passo a passo. Nunca levanta."""

    def __init__(
        self,
        finding_id: UUID | str,
        *,
        scan_id: UUID | str | None,
        titulo: str,
        alvo: str,
        dry_run: bool,
        max_voltas: int,
        motor: str = "agent",
        publicar: Publicador | None = None,
    ) -> None:
        self.id = uuid4().hex
        self.finding_id = str(finding_id)
        self._publicar = publicar or _publicar_no_redis
        self._desligada = False
        self.doc: dict[str, Any] = {
            "id": self.id,
            "finding_id": self.finding_id,
            "scan_id": str(scan_id) if scan_id else None,
            "titulo": scrub(titulo or ""),
            "alvo": scrub(alvo or ""),
            "dry_run": dry_run,
            "motor": motor,
            "max_voltas": max_voltas,
            "volta": 0,
            "estado": "pensando",
            "iniciada_em": _agora(),
            "atualizada_em": _agora(),
            "passos": [],
            "veredito": None,
            "erro": None,
        }

    @property
    def passos(self) -> list[dict[str, Any]]:
        passos: list[dict[str, Any]] = self.doc["passos"]
        return passos

    async def _enviar(self) -> None:
        if self._desligada:
            return
        self.doc["atualizada_em"] = _agora()
        try:
            await self._publicar(self.finding_id, self.id, self.doc)
        except Exception as e:  # noqa: BLE001
            # Janela, não resultado: sem Redis a investigação segue, com um aviso só.
            self._desligada = True
            log.warning("agent.live_unavailable", finding_id=self.finding_id, error=str(e)[:200])

    def _passo(self, tipo: str, **campos: Any) -> dict[str, Any]:
        p = {
            "n": len(self.passos) + 1,
            "volta": self.doc["volta"],
            "tipo": tipo,
            "em": _agora(),
            **campos,
        }
        self.passos.append(p)
        return p

    async def iniciar(self) -> None:
        await self._enviar()

    async def pensando(self, volta: int) -> None:
        """O modelo foi chamado para a volta `volta` e ainda não respondeu."""
        self.doc["volta"] = volta
        self.doc["estado"] = "pensando"
        await self._enviar()

    async def pensamento(self, texto: str | None) -> None:
        if texto and texto.strip():
            self._passo("pensamento", texto=_limpo(texto))
            await self._enviar()

    async def comando(self, argv: Sequence[str], fase: str, racional: str | None) -> dict[str, Any]:
        p = self._passo(
            "comando",
            comando=_limpo(" ".join(str(a) for a in argv), 1000),
            fase=fase,
            racional=_limpo(racional or "", 1000),
            decisao={"estado": "pendente"},
        )
        self.doc["estado"] = "agindo"
        await self._enviar()
        return p

    async def decisao(self, passo: dict[str, Any], d: Any) -> None:
        """A coleira decidiu: recusou, planejou (dry_run) ou executou."""
        if not d.allowed:
            estado = "recusado"
        elif not d.executed:
            estado = "planejado"
        else:
            estado = "executado"
        saida = ""
        if d.executed:
            saida = (d.stdout or "") + (("\n" + d.stderr) if d.stderr else "")
        passo["decisao"] = {
            "estado": estado,
            "motivo": _limpo(d.reason, 1000),
            "exit_code": d.exit_code,
            "saida": _limpo(saida, TETO_DE_SAIDA),
        }
        await self._enviar()

    async def concluir(
        self,
        *,
        confirmado: bool | None,
        falso_positivo: Any,
        avaliacao: str,
        proximos: Any,
        explorado: bool | None = None,
        acesso: str | None = None,
        impacto: str | None = None,
        cadeia: list[str] | None = None,
    ) -> None:
        veredito = {
            "confirmado": confirmado,
            "falso_positivo": falso_positivo if isinstance(falso_positivo, (int, float)) else None,
            "avaliacao": _limpo(avaliacao),
            "proximos": _limpo(proximos or "", 2000),
            # Modo invasor: o que a exploração alcançou, para a tela ao vivo mostrar a
            # cadeia e o alcance, não só "confirmado/não".
            "explorado": explorado,
            "acesso": _limpo(acesso or "", 2000) if acesso else None,
            "impacto": _limpo(impacto or "", 2000) if impacto else None,
            "cadeia": [_limpo(e, 1000) for e in (cadeia or [])],
        }
        self._passo("veredito", **veredito)
        self.doc["veredito"] = veredito
        self.doc["estado"] = "concluida"
        await self._enviar()

    async def limite(self) -> None:
        self._passo("limite", texto="limite de voltas atingido sem conclusão")
        self.doc["estado"] = "concluida"
        await self._enviar()

    async def falhar(self, erro: BaseException) -> None:
        texto = _limpo(f"{type(erro).__name__}: {erro}", 500)
        self._passo("erro", texto=texto)
        self.doc["erro"] = texto
        self.doc["estado"] = "falhou"
        await self._enviar()

    async def cancelado(self) -> bool:
        """O operador pediu para parar esta investigação? Lê a marca no Redis.

        Nunca levanta: sem Redis devolve ``False`` (a investigação segue, como já
        seguia antes de existir cancelamento — o botão de parar é um extra, não um
        ponto de falha).
        """
        from orchestrator.ai.ao_vivo import _cliente

        try:
            return bool(await _cliente().get(chave_cancelar(self.id)))
        except Exception as e:  # noqa: BLE001
            log.warning("agent.cancel_check_failed", investigacao=self.id, error=str(e)[:200])
            return False

    async def cancelar(self) -> None:
        """Fecha a investigação como parada pelo operador (estado terminal)."""
        self._passo("cancelado", texto="investigação parada pelo operador")
        self.doc["estado"] = "cancelada"
        await self._enviar()
