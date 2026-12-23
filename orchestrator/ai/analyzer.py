"""AIAnalyzer — triagem contextual de Findings com LLM.

Recebe lote de Findings, devolve lote de AITriage (1:1).
"""

from __future__ import annotations

import asyncio
import json
from pathlib import Path
from typing import Any
from uuid import uuid4

import structlog

from orchestrator.ai import ao_vivo
from orchestrator.ai.gateway import complete_json
from orchestrator.config import settings
from orchestrator.domain.schemas import AITriage, AssetType, Finding, Severity
from orchestrator.domain.scrubber import scrub

log = structlog.get_logger(__name__)

PROMPTS_DIR = Path(__file__).parent / "prompts"


def _load_system_prompt() -> str:
    return (PROMPTS_DIR / "system_pentester.md").read_text(encoding="utf-8")


_TRIAGE_INSTRUCTIONS = """\
Você receberá uma LISTA DE FINDINGS em JSON. Retorne JSON estrito no formato:

{
  "triages": [
    {
      "finding_id": "<uuid>",
      "adjusted_severity": "info|low|medium|high|critical",
      "rationale": "explicação curta em PT-BR",
      "is_likely_false_positive": false,
      "business_impact": "impacto técnico/operacional resumido",
      "suggested_remediation": "passos práticos de correção",
      "suggested_poc": "como reproduzir (curl/burp/payload), opcional",
      "owasp_top10": "A03:2021-Injection"
    }
  ]
}

Regras:
- Retorne UMA entrada por finding, na mesma ordem.
- finding_id deve bater com o do input.
- Não invente CVEs. Se não souber, omita.
- Se o finding parece falso positivo claro, marque is_likely_false_positive=true E \
ajuste severity pra "info".
- owasp_top10 quando aplicável (web/API). Para infra/CVE/secret, pode ser null.
- Justificativa curta e objetiva — sem floreios. Pentester recebe relatório, não palestra.
"""


def _finding_to_compact(f: Finding) -> dict[str, Any]:
    """Versão compacta do finding pro prompt — economiza tokens.

    Aplica `scrub()` em campos free-text (description, evidence) que tipicamente
    carregam dados sensíveis vindos dos scanners (Bearer tokens em headers ZAP,
    PAN em respostas Trivy, emails em achados Trufflehog/Gitleaks). target.value
    pode ser uma URL real do escopo do engagement — preservamos. LGPD Art. 46
    e PCI DSS Req. 3.
    """
    return {
        "finding_id": str(f.id),
        "tool": f.source_tool,
        "rule_id": f.source_rule_id,
        "vuln_id": f.vuln_id,
        "cwe": f.cwe,
        "title": scrub(f.title),
        "description": scrub(f.description[:600]),
        "severity": f.severity,
        "confidence": f.confidence,
        "target": {
            "asset_type": f.target.asset_type,
            "value": f.target.value,
            "criticality": f.target.criticality,
            "contains_pii": f.target.contains_pii,
            "repository": f.target.label if f.target.asset_type is AssetType.REPO else None,
            "public": f.target.public,
        },
        "evidence_snippets": [scrub(e.snippet or e.description[:200]) for e in f.evidence[:3]],
    }


_TRIAGE_BATCH_SIZE = 6
_TRIAGE_MAX_TOKENS = 8192
_SKIPPABLE_SEVERITIES_DEFAULT = {Severity.INFO}


async def triage_batch(
    findings: list[Finding],
    *,
    model: str | None = None,
    batch_size: int = _TRIAGE_BATCH_SIZE,
    skip_severities: set[Severity] | None = None,
    scan_id: Any = None,
) -> list[Finding]:
    """Adiciona AITriage a cada Finding. Modifica e devolve a lista.

    Por default pula severity=info (ruído, alto custo de triage). Configurável via
    `skip_severities=set()` se quiser tratar tudo. Divide em batches de `batch_size`
    pra caber no context window de modelos locais (LM Studio default ~50k, Qwen 27B
    com prompt + 25 findings ≈ 6-8k tokens).
    """

    if not findings:
        return findings

    skip = _SKIPPABLE_SEVERITIES_DEFAULT if skip_severities is None else skip_severities
    eligible = [f for f in findings if f.severity not in skip]
    skipped = len(findings) - len(eligible)

    used_model = model or settings.LLM_MODEL
    if eligible and not ia_tem_credencial(used_model):
        # Sem chave e sem servidor local, cada lote falhava com erro de autenticação e a
        # aba de IA ficava vermelha em todo scan de quem só quer usar os scanners. Não
        # chamar é a resposta honesta: o evento diz por quê, e a tela mostra "IA não
        # configurada" com o atalho para configurar, em vez de "a triagem falhou". Antes do
        # `ai.triage_start`, que anunciaria os achados indo para um modelo que não é chamado.
        log.warning(
            "ai.triage_skipped_no_credentials",
            eligible=len(eligible),
            model=used_model,
            scan_id=str(scan_id) if scan_id else None,
        )
        for f in eligible:
            f.ai_triage = _triagem_deterministica(f, "IA não configurada")
        return findings

    log.info(
        "ai.triage_start",
        total=len(findings),
        eligible=len(eligible),
        skipped=skipped,
        batch_size=batch_size,
        model=used_model,
    )

    if not eligible:
        log.warning(
            "ai.triage_skipped_no_eligible",
            total=len(findings),
            reason="all findings have severity in skip_severities",
        )
        return findings

    system = _load_system_prompt()
    triages_by_id: dict[str, dict[str, Any]] = {}
    falhas: list[str] = []

    total_de_lotes = (len(eligible) + batch_size - 1) // batch_size
    # Lotes em paralelo, com teto. Em série, 346 achados (58 lotes) no shield central em
    # 19/11/2026 passaram do job_timeout de 3600 s do arq e o scan morreu na triagem.
    # O teto é por provedor: endpoint local costuma ter um slot só (ver
    # `concorrencia_da_triagem`). Cada lote grava o seu resultado; a junção é na ordem.
    teto = concorrencia_da_triagem(used_model)
    log.info("ai.triage_concurrency", lotes=total_de_lotes, teto=teto)

    limite = asyncio.Semaphore(teto)
    # Credencial recusada não melhora no lote seguinte. Sem este corte, 54 lotes iam ao
    # gateway, cada um falhava em 0,1 s com o mesmo 401 e a tela enchia de cartão
    # vermelho (shield do RoqueOS, 08/12/2026). O primeiro 401 para os que ainda não
    # saíram; os achados deles recebem a triagem determinística com o motivo.
    interrompida: list[str] = []

    async def um_lote(i: int) -> dict[str, dict[str, Any]]:
        batch = eligible[i : i + batch_size]
        lote = i // batch_size + 1
        async with limite:
            if interrompida:
                return {}
            return await _triar_lote(
                batch,
                lote=lote,
                total_de_lotes=total_de_lotes,
                system=system,
                used_model=used_model,
                scan_id=scan_id,
                falhas=falhas,
                interrompida=interrompida,
            )

    for parcial in await asyncio.gather(*(um_lote(i) for i in range(0, len(eligible), batch_size))):
        triages_by_id.update(parcial)

    por_ia = 0
    sem_ia: list[Finding] = []
    for f in eligible:
        t = triages_by_id.get(str(f.id))
        if t is None:
            sem_ia.append(f)
            continue
        por_ia += 1
        try:
            f.ai_triage = AITriage(
                adjusted_severity=Severity(t.get("adjusted_severity", f.severity)),
                rationale=t.get("rationale", ""),
                is_likely_false_positive=bool(t.get("is_likely_false_positive", False)),
                business_impact=t.get("business_impact"),
                suggested_remediation=t.get("suggested_remediation"),
                suggested_poc=t.get("suggested_poc"),
                owasp_top10=t.get("owasp_top10"),
                model_used=used_model,
            )
        except (ValueError, KeyError) as e:
            log.error("ai.triage_parse_failed", finding_id=str(f.id), error=str(e))
            por_ia -= 1
            sem_ia.append(f)

    motivo = (
        interrompida[0]
        if interrompida
        else falhas[0]
        if falhas
        else "a IA não devolveu triagem para estes achados"
    )
    for f in sem_ia:
        f.ai_triage = _triagem_deterministica(f, motivo)
    if sem_ia:
        # Um aviso por scan, com o motivo, no lugar de um `ai.triage_missing` por
        # achado (559 linhas no acemagic) que não dizia por quê.
        log.warning(
            "ai.triage_incomplete",
            eligible=len(eligible),
            by_ai=por_ia,
            deterministic=len(sem_ia),
            reason=motivo,
        )

    log.info("ai.triage_done", triaged=por_ia, deterministic=len(sem_ia), skipped=skipped)
    return findings


async def _triar_lote(
    batch: list[Finding],
    *,
    lote: int,
    total_de_lotes: int,
    system: str,
    used_model: str,
    scan_id: Any,
    falhas: list[str],
    interrompida: list[str] | None = None,
) -> dict[str, dict[str, Any]]:
    """Um lote ao modelo. Falha vai para `falhas` e o lote volta vazio: os achados dele
    recebem a triagem determinística com o motivo, nunca somem."""
    log.info("ai.triage_batch", batch=lote, size=len(batch))
    rodada = uuid4().hex
    try:
        compactos = [_finding_to_compact(f) for f in batch]
        user = _TRIAGE_INSTRUCTIONS + "\n\nFINDINGS:\n" + json.dumps(compactos, ensure_ascii=False)
        response = await complete_json(
            [
                {"role": "system", "content": system},
                {"role": "user", "content": user},
            ],
            model=used_model,
            cache_system=True,
            max_tokens=_TRIAGE_MAX_TOKENS,
            purpose="triage",
            scan_id=scan_id,
            finding_count=len(batch),
            # A tela acompanha o lote enquanto o modelo escreve (ai/ao_vivo.py).
            ao_vivo={
                "lote": lote,
                "lotes": total_de_lotes,
                "achados": len(batch),
                "rodada": rodada,
                # O que foi pedido: a tela mostra antes da primeira palavra do modelo.
                "pedido": ao_vivo.pedido(
                    system,
                    user,
                    [
                        {
                            "finding_id": c["finding_id"],
                            "titulo": c["title"],
                            "ferramenta": c["tool"],
                            "severidade": str(c["severity"]),
                        }
                        for c in compactos
                    ],
                ),
            },
        )
    except Exception as e:  # noqa: BLE001  vira triagem determinística com o motivo
        log.error(
            "ai.triage_batch_failed",
            batch=lote,
            error=str(e),
            scan_id=str(scan_id) if scan_id else None,
        )
        falhas.append(str(e).splitlines()[0][:200])
        orientacao = ao_vivo.orientacao_de_credencial(e)
        if orientacao and interrompida is not None and not interrompida:
            interrompida.append(orientacao)
            log.error(
                "ai.triage_stopped_bad_credential",
                batch=lote,
                lotes=total_de_lotes,
                scan_id=str(scan_id) if scan_id else None,
            )
        return {}
    casados = _reconciliar(batch, response.get("triages") or [])
    if scan_id is not None:
        await ao_vivo.publicar_resultado(scan_id, rodada, _resultado_do_lote(batch, casados))
    return casados


def _resultado_do_lote(batch: list[Finding], casados: dict[str, dict[str, Any]]) -> dict[str, Any]:
    """O que a triagem decidiu, achado a achado, para a tela ler sem parsear o JSON do
    modelo. Achado sem item casado aparece como `sem_triagem`: ele vai receber a
    triagem determinística, e a tela diz isso em vez de omitir."""
    itens: list[dict[str, Any]] = []
    for f in batch:
        t = casados.get(str(f.id))
        base = {
            "finding_id": str(f.id),
            "titulo": scrub(f.title),
            "ferramenta": f.source_tool,
            "antes": str(f.severity),
        }
        if t is None:
            itens.append({**base, "sem_triagem": True})
            continue
        itens.append(
            {
                **base,
                "depois": str(t.get("adjusted_severity") or f.severity),
                "falso_positivo": bool(t.get("is_likely_false_positive", False)),
                "owasp": t.get("owasp_top10"),
                "motivo": scrub(str(t.get("rationale") or ""))[:400],
            }
        )
    return {"itens": itens}


_PREFIXOS_LOCAIS = ("ollama/", "ollama_chat/", "lm_studio/")
CONCORRENCIA_NUVEM = 4


def concorrencia_da_triagem(model: str) -> int:
    """Quantos lotes de triagem vão ao modelo ao mesmo tempo.

    `AI_TRIAGE_CONCURRENCY` > 0 manda. Em 0 (padrão): 1 para endpoint local (LM Studio
    e Ollama atendem um pedido por vez por padrão, e mandar mais só enfileira no
    servidor, contando o tempo de espera contra o timeout de cada chamada) e
    `CONCORRENCIA_NUVEM` para provedor de nuvem. Gateway local com vários slots (o
    LiteLLM das DGX, LM Studio com parallel) declara o seu número.
    """
    if settings.AI_TRIAGE_CONCURRENCY > 0:
        return settings.AI_TRIAGE_CONCURRENCY
    local = bool(settings.LLM_API_BASE) or model.startswith(_PREFIXOS_LOCAIS)
    return 1 if local else CONCORRENCIA_NUVEM


TRIAGEM_DETERMINISTICA = "deterministico (IA indisponível)"

# Provedor cuja chave o shield conhece pelo nome. Modelo de outro provedor (gemini/,
# bedrock/...) lê a chave do próprio ambiente via litellm, que o shield não enxerga:
# nesse caso a chamada é tentada e o erro, se houver, vira `ai_run` de falha.
_CHAVE_DO_PROVEDOR = {
    "anthropic": "ANTHROPIC_API_KEY",
    "openai": "OPENAI_API_KEY",
    "openrouter": "OPENROUTER_API_KEY",
}


def ia_tem_credencial(modelo: str | None = None) -> bool:
    """True se a chamada ao modelo tem com que se autenticar (ou não precisa)."""
    if settings.LLM_API_BASE or settings.LLM_API_KEY:
        return True
    provedor = (modelo or settings.LLM_MODEL or "").split("/", 1)[0].lower()
    env = _CHAVE_DO_PROVEDOR.get(provedor)
    if env is None:
        return True
    return bool(getattr(settings, env, ""))


def _reconciliar(batch: list[Finding], triages: list[Any]) -> dict[str, dict[str, Any]]:
    """Casa cada item devolvido pela LLM com um achado do lote.

    Pelo `finding_id` exato; senão, sem diferenciar maiúsculas e aceitando o UUID
    truncado que modelo local às vezes devolve (prefixo de 8+ caracteres que só
    um achado do lote tem). Se nada casar mas a LLM devolveu um item por achado,
    vale a ordem: o prompt pede "na mesma ordem".
    """
    ids = [str(f.id) for f in batch]
    itens = [t for t in triages if isinstance(t, dict)]
    casados: dict[str, dict[str, Any]] = {}
    for t in itens:
        fid = str(t.get("finding_id") or "").strip().lower()
        if fid in ids:
            casados[fid] = t
            continue
        candidatos = [i for i in ids if len(fid) >= 8 and i.startswith(fid)]
        if len(candidatos) == 1:
            casados[candidatos[0]] = t
    if not casados and len(itens) == len(batch):
        casados = dict(zip(ids, itens, strict=True))
    return casados


def _triagem_deterministica(f: Finding, motivo: str) -> AITriage:
    """Triagem sem IA, e dizendo isso: severidade e remediação do próprio scanner."""
    return AITriage(
        adjusted_severity=f.severity,
        rationale=(
            f"Triagem por IA indisponível ({motivo}). Severidade e remediação vêm do "
            f"scanner {f.source_tool}, sem análise contextual."
        ),
        suggested_remediation=f.remediation,
        model_used=TRIAGEM_DETERMINISTICA,
    )
