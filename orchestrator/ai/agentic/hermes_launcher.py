"""Lança o Hermes ao vivo e traz a árvore de subagentes para o doc do Redis.

Por que existe. O parser (:mod:`hermes_stream`) e o agregador
(:mod:`hermes_ao_vivo`) são puros: um lê o stream, o outro monta o documento. Falta
quem ponha o Hermes para rodar no Kali, acompanhe o que sai e publique. É este módulo.

O perímetro manda o desenho. O Hermes roda sem coleira dentro do kali-toolbox; o que o
limita é o perímetro do operador, não uma trava de comando. Então o segredo (a chave do
modelo) e o Redis NÃO entram no container do operador: o runner lá dentro é o mais fino
possível — lança o Hermes, tailha os transcripts dos subagentes e devolve as linhas
CRUAS. Quem parseia, agrega, redige (``scrub``) e publica no Redis é aqui, no
orchestrator, que já tem o pacote inteiro.

A trava de escopo é a porta de entrada. Antes de pedir qualquer lançamento ao runner, o
alvo passa por :func:`validate_target_value` — o mesmo coração do compliance gate que
todo scan atravessa. Alvo fora da allowlist levanta :class:`TargetValidationError` /
:class:`AlvoForaDoEscopo` e o Hermes nunca é lançado. O runner nem é contatado.

O stop reusa o mecanismo do agente ao vivo (PR #66): a marca
``rs:agente_ao_vivo:cancelar:<id>`` no Redis é lida a cada volta do laço; quando
aparece, o launcher manda ``/parar`` ao runner (que mata o processo no Kali) e fecha o
doc como cancelado. O ponteiro do achado aponta para esta investigação, então
``pedir_cancelamento(finding_id)`` alcança.

Nunca derruba por uma linha torta. Uma linha do stream que deveria ser JSON e não é
seria um defeito no parser (contrato do silêncio); aqui, no eco ao vivo, ela é logada e
pulada — a linha ainda vive no arquivo append-only do Kali, a perda é de eco, não de
registro. É a mesma escolha do `agente_ao_vivo`.
"""

from __future__ import annotations

import asyncio
from typing import Any
from uuid import UUID

import httpx
import structlog

from orchestrator.ai.agentic.hermes_ao_vivo import AgregadorHermes
from orchestrator.ai.agentic.hermes_stream import (
    StreamHermesInvalido,
    parse_linha_stream,
    parse_linha_transcript,
    parse_manifest,
)
from orchestrator.config import settings
from orchestrator.domain.target_validator import validate_target_value

log = structlog.get_logger(__name__)

# Entre uma leitura de /eventos e a próxima. O runner acumula as linhas, então o
# intervalo não perde nada: só decide com que rapidez o eco chega à tela.
INTERVALO_POLL = 0.8
# Teto de uma investigação do Hermes ao vivo. O --max-turns limita o Hermes; isto é o
# teto de parede do launcher, para um runner mudo não segurar a corrotina para sempre.
TETO_SEGUNDOS = 30 * 60


class RunnerIndisponivel(RuntimeError):
    """O runner do Hermes não está configurado ou não respondeu ao lançamento."""


def _configurado() -> bool:
    return bool(settings.HERMES_RUNNER_URL and settings.HERMES_RUNNER_TOKEN)


def _url(caminho: str) -> str:
    return settings.HERMES_RUNNER_URL.rstrip("/") + caminho


def _cabecalho() -> dict[str, str]:
    return {"X-Runner-Token": settings.HERMES_RUNNER_TOKEN}


def _aplicar_linha(agg: AgregadorHermes, linha: dict[str, Any]) -> None:
    """Uma linha crua do runner entra no agregador. Nunca levanta (eco, não registro)."""
    fonte = linha.get("fonte")
    try:
        if fonte == "stream":
            ev = parse_linha_stream(str(linha.get("texto") or ""))
            if ev is not None:
                agg.evento(ev)
        elif fonte == "manifesto":
            man = linha.get("manifest")
            if isinstance(man, dict):
                agg.registrar_manifesto(parse_manifest(man))
        elif fonte == "transcript":
            lt = parse_linha_transcript(str(linha.get("texto") or ""))
            if lt is not None:
                idx = linha.get("task_index")
                agg.linha_subagente(
                    idx if isinstance(idx, int) else None,
                    lt,
                    delegation_id=(
                        str(linha["delegation_id"]) if linha.get("delegation_id") else None
                    ),
                )
    except StreamHermesInvalido as e:
        # Linha ilegível no eco ao vivo: loga e segue. A linha está no arquivo do Kali.
        log.warning("hermes.live_linha_ilegivel", fonte=fonte, error=str(e)[:200])
    except Exception as e:  # noqa: BLE001
        log.warning("hermes.live_linha_falhou", fonte=fonte, error=str(e)[:200])


async def lancar_hermes_ao_vivo(
    *,
    finding_id: UUID | str,
    alvo: str,
    objetivo: str,
    titulo: str,
    base_url: str,
    model: str,
    api_key: str,
    max_turns: int,
    scan_id: UUID | str | None = None,
    dry_run: bool = True,
    asset_type: str | None = None,
    publicar: Any | None = None,
    cancelado: Any | None = None,
    cliente: httpx.AsyncClient | None = None,
) -> dict[str, Any]:
    """Lança o Hermes no Kali e publica a árvore de subagentes, passo a passo.

    Valida o escopo ANTES de tocar no runner: ``validate_target_value`` levanta se o
    alvo está fora da allowlist, e o Hermes não é lançado. Devolve o doc final.

    ``publicar`` e ``cancelado`` são injetáveis para teste; por padrão usam o Redis do
    `agente_ao_vivo` (o mesmo doc e a mesma marca de cancelamento do PR #66).
    """
    if not _configurado():
        raise RunnerIndisponivel("HERMES_RUNNER_URL/HERMES_RUNNER_TOKEN não configurados")

    # Porta de entrada: a trava de escopo. Fora da allowlist, nem lança.
    alvo_norm = validate_target_value(alvo, asset_type=asset_type)

    agg = AgregadorHermes(
        finding_id,
        scan_id=scan_id,
        titulo=titulo,
        alvo=alvo_norm,
        dry_run=dry_run,
        max_turnos=max_turns,
    )

    if publicar is None or cancelado is None:
        from orchestrator.ai.agente_ao_vivo import _publicar_no_redis, chave_cancelar

        async def _pub_padrao(a: AgregadorHermes) -> None:
            await _publicar_no_redis(a.finding_id, a.id, a.doc)

        async def _canc_padrao(a: AgregadorHermes) -> bool:
            from orchestrator.ai.ao_vivo import _cliente

            try:
                return bool(await _cliente().get(chave_cancelar(a.id)))
            except Exception as e:  # noqa: BLE001
                log.warning("hermes.live_cancel_check_falhou", id=a.id, error=str(e)[:200])
                return False

        publicar = publicar or _pub_padrao
        cancelado = cancelado or _canc_padrao

    async def _publicar() -> None:
        try:
            await publicar(agg)
        except Exception as e:  # noqa: BLE001
            # Janela, não resultado: sem Redis a investigação segue, com um aviso só.
            log.warning("hermes.live_publish_falhou", id=agg.id, error=str(e)[:200])

    await _publicar()

    fecha_cliente = cliente is None
    c = cliente or httpx.AsyncClient(timeout=httpx.Timeout(30.0, read=60.0))
    try:
        corpo = {
            "id": agg.id,
            "objetivo": objetivo,
            "base_url": base_url,
            "model": model,
            "api_key": api_key,
            "max_turns": int(max_turns),
        }
        try:
            r = await c.post(_url("/lancar"), headers=_cabecalho(), json=corpo)
            r.raise_for_status()
        except httpx.HTTPError as e:
            raise RunnerIndisponivel(f"runner recusou /lancar: {str(e)[:200]}") from e

        cursor = 0
        laco = asyncio.get_event_loop()
        comeco = laco.time()
        while True:
            if await cancelado(agg):
                try:
                    await c.post(_url("/parar"), headers=_cabecalho(), json={"id": agg.id})
                except httpx.HTTPError as e:
                    log.warning("hermes.live_parar_falhou", id=agg.id, error=str(e)[:200])
                agg.cancelar()
                await _publicar()
                break

            try:
                resp = await c.get(
                    _url("/eventos"),
                    headers=_cabecalho(),
                    params={"id": agg.id, "cursor": cursor},
                )
                resp.raise_for_status()
                dados = resp.json()
            except (httpx.HTTPError, ValueError) as e:
                log.warning("hermes.live_eventos_falhou", id=agg.id, error=str(e)[:200])
                agg.falhar(RunnerIndisponivel("runner parou de responder /eventos"))
                await _publicar()
                break

            for linha in dados.get("linhas") or []:
                if isinstance(linha, dict):
                    _aplicar_linha(agg, linha)
            cursor = int(dados.get("cursor") or cursor)
            await _publicar()

            if dados.get("terminado"):
                break
            if laco.time() - comeco > TETO_SEGUNDOS:
                try:
                    await c.post(_url("/parar"), headers=_cabecalho(), json={"id": agg.id})
                except httpx.HTTPError:
                    pass
                agg.falhar(TimeoutError("teto de tempo do Hermes ao vivo atingido"))
                await _publicar()
                break
            await asyncio.sleep(INTERVALO_POLL)
    finally:
        if fecha_cliente:
            await c.aclose()

    return agg.doc
