"""Investigate router — agentic deep-dive em finding individual.

POST /investigate/{finding_id} dispara investigação usando CAI framework / fallback Claude
sob HITL (dry_run=true por padrão).

SEC-05: é o endpoint mais perigoso (onde a Onda 2 pluga o agente ofensivo). Exige a
permissão `scans:run` (não só estar autenticado, como antes) e grava no audit_log
ANTES de executar — o threat-model lista este fluxo como crítico a auditar.
"""

from __future__ import annotations

import asyncio
from typing import Any
from uuid import UUID

import structlog
from fastapi import APIRouter, Depends, HTTPException, Response
from pydantic import BaseModel

from orchestrator.api.deps import Principal, SessionDep, require_permission
from orchestrator.api.ratelimit import rate_limit
from orchestrator.audit import log_audit_event
from orchestrator.config import settings
from orchestrator.domain.roles import Permission, has_permission
from orchestrator.persistence.models import ExploitationRow, FindingRow

log = structlog.get_logger(__name__)

router = APIRouter(prefix="/investigate", tags=["investigate"])

_RUN = Depends(require_permission(Permission.SCANS_RUN))


class InvestigationIn(BaseModel):
    instructions: str | None = None
    dry_run: bool = True
    max_steps: int = 10


class InvestigationOut(BaseModel):
    finding_id: UUID
    transcript: list[dict[str, Any]]
    final_assessment: str
    dry_run: bool
    trace_url: str | None = None
    # Modo invasor: o que a exploração alcançou. Campos novos ADITIVOS (default), para
    # não quebrar o proxy pass-through do roqueos-server nem a tela antiga do front.
    confirmed: bool | None = None
    exploited: bool | None = None
    access_gained: str | None = None
    impact: str | None = None
    attack_chain: list[str] = []


class InvestigationAccepted(BaseModel):
    """Resposta do ``POST /investigate/{id}`` sem ``aguardar``: a investigação começou.

    O andamento e o resultado saem do documento ao vivo
    (``GET /ui/api/findings/{id}/agent-live``); o que a exploração alcançou fica em
    ``exploitations`` e no laudo.
    """

    finding_id: UUID
    estado: str = "aceita"
    dry_run: bool
    acompanhar: str


# Referência forte às investigações em segundo plano: o event loop só guarda referência
# fraca de uma Task, e uma Task sem dono pode ser coletada no meio da execução.
_EM_SEGUNDO_PLANO: set[asyncio.Task[None]] = set()


@router.post(
    "/{finding_id}",
    response_model=InvestigationOut | InvestigationAccepted,
    status_code=202,
    dependencies=[Depends(rate_limit("investigate"))],
    responses={200: {"model": InvestigationOut, "description": "Com `aguardar=true`"}},
)
async def investigate(
    finding_id: UUID,
    body: InvestigationIn,
    session: SessionDep,
    response: Response,
    principal: Principal = _RUN,
    aguardar: bool = False,
) -> InvestigationOut | InvestigationAccepted:
    """Começa a investigação do achado e responde na hora (202).

    A investigação do modo invasor leva minutos (o Hermes explorando, pivotando e
    delegando a subagentes). Segurar a request esse tempo fazia o proxy do RoqueOS
    desistir antes do fim e a tela dizer que a investigação não começou, com o motor
    ainda rodando. Agora a rota valida, audita e solta a execução em segundo plano no
    processo da API; a tela acompanha pelo documento ao vivo, que já existia para isso.
    ``aguardar=true`` mantém o contrato antigo (200 com o resultado) para scripts.
    """
    # Executar de verdade (dry_run=false) é o modo ofensivo, e no container único os
    # comandos nascem ao lado dos segredos: só quem pode mudar o escopo pode ligar.
    # O operator continua planejando (dry_run=true), que não executa nada.
    if not body.dry_run and not settings.AGENT_LIVE_EXECUTION:
        raise HTTPException(
            403,
            "execução real do agente desligada (AGENT_LIVE_EXECUTION=false): "
            "use dry_run=true para ver os comandos planejados",
        )
    if not body.dry_run and not has_permission(principal.role, Permission.CONFIG_MANAGE):
        raise HTTPException(403, "executar a investigação (dry_run=false) exige um admin")

    finding = await session.get(FindingRow, finding_id)
    if finding is None:
        raise HTTPException(404, "finding não encontrado")

    # SEC-05: registra a intenção ANTES de executar — o comando perigoso fica no
    # trilho mesmo que a execução falhe. dry_run=false é o modo ofensivo.
    await log_audit_event(
        session,
        action="investigate.run",
        actor=principal.email,
        resource_type="finding",
        resource_id=finding_id,
        metadata={
            "dry_run": body.dry_run,
            "max_steps": body.max_steps,
            "has_instructions": bool(body.instructions),
            "aguardar": aguardar,
        },
    )
    await session.commit()

    if aguardar:
        try:
            result = await _executar(finding, body)
        except Exception as e:  # noqa: BLE001
            raise HTTPException(500, f"investigação falhou: {e}") from e
        chain = await _registrar_resultado(session, finding, finding_id, body, principal, result)
        response.status_code = 200
        return _saida(finding_id, body, result, chain)

    from orchestrator.ai import agente_ao_vivo

    # O id da investigação anterior separa "o motor publicou a nova" de "nada saiu":
    # se a execução morrer antes de publicar, a tela recebe um documento `falhou` em vez
    # de esperar por uma investigação que nunca vai aparecer (contrato do silêncio).
    anterior = await agente_ao_vivo.id_atual_do_achado(finding_id)
    tarefa = asyncio.create_task(
        _em_segundo_plano(finding, finding_id, body, principal, anterior),
        name=f"investigate:{finding_id}",
    )
    _EM_SEGUNDO_PLANO.add(tarefa)
    tarefa.add_done_callback(_EM_SEGUNDO_PLANO.discard)
    return InvestigationAccepted(
        finding_id=finding_id,
        dry_run=body.dry_run,
        acompanhar=f"/ui/api/findings/{finding_id}/agent-live",
    )


async def _executar(finding: FindingRow, body: InvestigationIn) -> dict[str, Any]:
    from orchestrator.ai.agentic.cai_expert import investigate_finding

    return await investigate_finding(
        finding,
        extra_instructions=body.instructions,
        dry_run=body.dry_run,
        max_steps=body.max_steps,
    )


async def _em_segundo_plano(
    finding: FindingRow,
    finding_id: UUID,
    body: InvestigationIn,
    principal: Principal,
    anterior: str | None,
) -> None:
    """Roda a investigação fora da request e grava o que ela fez. Nunca levanta."""
    from orchestrator.ai import agente_ao_vivo
    from orchestrator.persistence.db import session as nova_sessao

    try:
        result = await _executar(finding, body)
    except Exception as e:  # noqa: BLE001
        log.warning("investigate.background_failed", finding_id=str(finding_id), error=str(e)[:300])
        target = (finding.payload or {}).get("target") or {}
        await agente_ao_vivo.fechar_como_falha(
            finding_id,
            anterior=anterior,
            erro=e,
            scan_id=getattr(finding, "scan_id", None),
            titulo=getattr(finding, "title", "") or "",
            alvo=str(target.get("value") or ""),
            dry_run=body.dry_run,
            max_voltas=body.max_steps,
        )
        try:
            async with nova_sessao() as s:
                await log_audit_event(
                    s,
                    action="investigate.failed",
                    actor=principal.email,
                    resource_type="finding",
                    resource_id=finding_id,
                    metadata={"dry_run": body.dry_run, "error": f"{type(e).__name__}: {e}"[:500]},
                )
                await s.commit()
        except Exception as audit_err:  # noqa: BLE001
            log.error("investigate.failed_audit_lost", error=str(audit_err)[:300])
        return
    try:
        async with nova_sessao() as s:
            await _registrar_resultado(s, finding, finding_id, body, principal, result)
    except Exception as e:  # noqa: BLE001
        # A investigação terminou e o documento ao vivo tem o veredito; o que se perdeu
        # foi a gravação no banco. Fica no log de erro, que é onde o operador procura.
        log.error("investigate.persist_failed", finding_id=str(finding_id), error=str(e)[:300])


async def _registrar_resultado(
    session: Any,
    finding: FindingRow,
    finding_id: UUID,
    body: InvestigationIn,
    principal: Principal,
    result: dict[str, Any],
) -> list[str]:
    # SEC-05 (2ª metade): o que o agente REALMENTE fez também vai pra trilha —
    # cada comando, se rodou ou foi recusado, e por quê.
    # O loop próprio marca cada comando com `decision` no transcript; o Hermes narra em
    # `passos` e entrega o que fez em `commands_audit`. Os dois vão para a trilha.
    commands = [t["decision"] for t in result.get("transcript", []) if "decision" in t]
    commands += result.get("commands_audit", [])
    if commands:
        await log_audit_event(
            session,
            action="investigate.commands",
            actor=principal.email,
            resource_type="finding",
            resource_id=finding_id,
            metadata={
                "engine": result.get("engine", "narrative"),
                "dry_run": body.dry_run,
                "tool_calls": result.get("tool_calls", 0),
                "commands_executed": result.get("commands_executed", 0),
                "commands": commands[:20],
            },
        )
        await session.commit()

    # O que a exploração alcançou sobrevive ao fim da execução ao vivo: persiste para
    # o laudo montar a cadeia de todas as brechas (Finding é write-once; a exploração
    # é um evento posterior, por isso tabela própria).
    chain = [str(e) for e in (result.get("attack_chain") or [])]
    session.add(
        ExploitationRow(
            finding_id=finding_id,
            scan_id=getattr(finding, "scan_id", None),
            deduped_key=getattr(finding, "deduped_key", "") or "",
            engine=str(result.get("engine") or "narrative"),
            dry_run=body.dry_run,
            confirmed=result.get("confirmed"),
            exploited=result.get("exploited"),
            access_gained=result.get("access_gained"),
            impact=result.get("impact"),
            attack_chain=chain,
            assessment=result.get("final_assessment", ""),
            actor=principal.email,
        )
    )
    await session.commit()
    return chain


def _saida(
    finding_id: UUID, body: InvestigationIn, result: dict[str, Any], chain: list[str]
) -> InvestigationOut:
    return InvestigationOut(
        finding_id=finding_id,
        transcript=result.get("transcript", []),
        final_assessment=result.get("final_assessment", ""),
        dry_run=body.dry_run,
        trace_url=result.get("trace_url"),
        confirmed=result.get("confirmed"),
        exploited=result.get("exploited"),
        access_gained=result.get("access_gained"),
        impact=result.get("impact"),
        attack_chain=chain,
    )


class StopOut(BaseModel):
    finding_id: UUID
    cancelado: bool
    investigacao_id: str | None = None


@router.post("/{finding_id}/stop", response_model=StopOut)
async def stop_investigation(
    finding_id: UUID,
    session: SessionDep,
    principal: Principal = _RUN,
) -> StopOut:
    """Para a investigação em andamento DESTE achado, sem tocar no pentest.

    Marca o cancelamento no Redis; o loop do agente sai na volta seguinte e a tela
    passa a `cancelada`. Não é o botão de parar o scan inteiro (esse é
    `POST /scans/{id}/cancel`) — é parar uma execução sozinha, que era o que faltava.
    """
    from orchestrator.ai import agente_ao_vivo

    inv_id = await agente_ao_vivo.pedir_cancelamento(finding_id)
    await log_audit_event(
        session,
        action="investigate.cancel",
        actor=principal.email,
        resource_type="finding",
        resource_id=finding_id,
        metadata={"investigacao_id": inv_id, "atendido": inv_id is not None},
    )
    await session.commit()
    if inv_id is None:
        raise HTTPException(404, "nenhuma investigação ao vivo recente para este achado")
    return StopOut(finding_id=finding_id, cancelado=True, investigacao_id=inv_id)
