"""LLM gateway via litellm.

Wraps litellm.acompletion with:
  - Anthropic prompt caching (system prompt marcado como ephemeral cache)
  - Fallback automático: se o backend "primário" (local) falhar, cai pro modelo de API
  - Telemetria persistida via `AIRun` (latência, tokens, sucesso, fallback)

litellm aceita o mesmo dict OpenAI-compat para Claude, OpenAI, Ollama, LM Studio,
OpenRouter, Azure. Trocar provider é só mudar `model=`.
"""

from __future__ import annotations

import json
import os
import time
from collections.abc import Mapping, Sequence
from typing import Any
from uuid import UUID

# Cost map do litellm local, ANTES do import: sem isto cada processo tenta baixar o
# JSON do GitHub no boot e, sem DNS de saída (acemagic, 21/10/2026), espera o timeout
# a cada job. O mapa embarcado no pacote basta para a telemetria de custo.
os.environ.setdefault("LITELLM_LOCAL_MODEL_COST_MAP", "True")

import litellm  # noqa: E402
import structlog  # noqa: E402
from litellm import acompletion  # noqa: E402
from litellm.exceptions import (  # noqa: E402
    APIConnectionError,
    APIError,
    BadRequestError,
    ServiceUnavailableError,
)

from orchestrator.ai.ao_vivo import ChamadaAoVivo  # noqa: E402
from orchestrator.config import settings  # noqa: E402

# Reasoning models (claude-opus-4-*, OpenAI o-series) reject params like
# `temperature` ≠ 1. Let litellm silently DROP any param the selected model
# doesn't support instead of raising UnsupportedParamsError — otherwise AI
# triage fails for the whole batch (seen live: opus-4-7 + temperature=0.2).
litellm.drop_params = True

log = structlog.get_logger(__name__)


_CACHEABLE_MARK = {"cache_control": {"type": "ephemeral"}}


def _wrap_cacheable(text: str) -> list[dict[str, Any]]:
    """Marca um bloco de texto como cacheable (Anthropic prompt caching)."""
    return [{"type": "text", "text": text, **_CACHEABLE_MARK}]


def _normalize_messages(
    messages: Sequence[dict[str, Any]], cache_system: bool
) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    for m in messages:
        if cache_system and m.get("role") == "system" and isinstance(m.get("content"), str):
            out.append({"role": "system", "content": _wrap_cacheable(m["content"])})
        else:
            out.append(dict(m))
    return out


async def complete(
    messages: Sequence[dict[str, Any]],
    *,
    model: str | None = None,
    response_format: dict[str, Any] | None = None,
    cache_system: bool = True,
    max_tokens: int = 4096,
    temperature: float = 0.2,
    api_base: str | None = None,
    purpose: str = "unknown",
    scan_id: UUID | None = None,
    finding_count: int = 0,
    ao_vivo: Mapping[str, Any] | None = None,
) -> str:
    """Chama LLM. Tenta `model` (default `settings.LLM_MODEL`); cai pro fallback se quebrar.

    Args:
        purpose: rótulo da chamada — `triage`/`investigation`/`dedup`/`narrative`/...
        scan_id: associação opcional pra telemetria por scan.
        finding_count: nº de findings nesse batch (telemetria).
        ao_vivo: com `scan_id`, pede a resposta em streaming e publica o que chega
            (raciocínio e texto) para a tela, com estes metadados (lote, total...).
            Ver `orchestrator.ai.ao_vivo`. O retorno é o mesmo do modo sem stream.

    Returns:
        O texto da resposta (o `.choices[0].message.content`).
    """
    primary = model or settings.LLM_MODEL
    fallback = settings.LLM_FALLBACK_MODEL
    msg_list = _normalize_messages(messages, cache_system)

    extra = _build_extra(response_format, api_base, primary)
    primary_api_base = extra.get("api_base")
    primary = _routable_model(primary, primary_api_base)

    # tentativa primária
    t0 = time.perf_counter()
    try:
        log.debug("llm.call", model=primary, api_base=primary_api_base, purpose=purpose)
        r = await _chamar(
            model=primary,
            messages=msg_list,
            max_tokens=max_tokens,
            temperature=temperature,
            extra=extra,
            purpose=purpose,
            scan_id=scan_id,
            ao_vivo=ao_vivo,
        )
        latency_ms = int((time.perf_counter() - t0) * 1000)
        text = _extract_text(r)
        await _persist_ai_run(
            scan_id=scan_id,
            purpose=purpose,
            model=primary,
            api_base=primary_api_base,
            response=r,
            latency_ms=latency_ms,
            finding_count=finding_count,
            success=True,
            error=None,
        )
        return text
    except (APIConnectionError, ServiceUnavailableError, APIError, TimeoutError) as e:
        latency_ms = int((time.perf_counter() - t0) * 1000)
        log.warning(
            "llm.primary_failed",
            error=str(e),
            model=primary,
            fallback=fallback,
            latency_ms=latency_ms,
        )
        # grava AIRun do primário como falha
        await _persist_ai_run(
            scan_id=scan_id,
            purpose=purpose,
            model=primary,
            api_base=primary_api_base,
            response=None,
            latency_ms=latency_ms,
            finding_count=finding_count,
            success=False,
            error=str(e)[:500],
        )

        fallback_extra: dict[str, Any] = {}
        if fallback:
            fallback, fallback_extra = _fallback_route(response_format, primary_api_base, fallback)
        if fallback and fallback != primary:
            # SEC-03: se o primário era LOCAL e o fallback é cloud, mandar os
            # findings pro provider externo fura a soberania de dados. Só cruza
            # essa fronteira com ALLOW_CLOUD_FALLBACK=true, e sempre logando.
            crosses_sovereignty = bool(primary_api_base) and not fallback_extra.get("api_base")
            if crosses_sovereignty and not settings.ALLOW_CLOUD_FALLBACK:
                log.error(
                    "llm.cloud_fallback_blocked",
                    primary=primary,
                    fallback=fallback,
                    reason="modelo local falhou e ALLOW_CLOUD_FALLBACK=false; "
                    "não enviando findings pro cloud (soberania).",
                )
                raise
            if crosses_sovereignty:
                log.warning(
                    "llm.cloud_fallback_crossing_sovereignty",
                    fallback=fallback,
                    detail="modelo local falhou; findings indo pro provider CLOUD "
                    "(o scrubber é a única barreira). ALLOW_CLOUD_FALLBACK=false proíbe.",
                )
            t1 = time.perf_counter()
            r = await _chamar(
                model=fallback,
                messages=msg_list,
                max_tokens=max_tokens,
                temperature=temperature,
                extra=fallback_extra,
                purpose=f"{purpose}.fallback",
                scan_id=scan_id,
                ao_vivo=ao_vivo,
                fallback=True,
            )
            fallback_latency = int((time.perf_counter() - t1) * 1000)
            text = _extract_text(r)
            await _persist_ai_run(
                scan_id=scan_id,
                purpose=f"{purpose}.fallback",
                model=fallback,
                api_base=fallback_extra.get("api_base"),
                response=r,
                latency_ms=fallback_latency,
                finding_count=finding_count,
                success=True,
                error=None,
            )
            return text
        raise
    except Exception as e:
        # Erro que não é de rede/serviço (chave ausente ou recusada, modelo
        # desconhecido) também precisa virar AIRun de falha. Sem isso a falha só ia
        # para o log, que é efêmero: depois de um restart a aba de IA dizia "a IA não
        # foi chamada" para um scan cuja triagem tinha falhado (medido em 07/11/2026,
        # "Missing Anthropic API Key"). Não tenta o fallback: credencial errada não
        # se resolve trocando de modelo, e o fallback de nuvem tem regra própria acima.
        await _persist_ai_run(
            scan_id=scan_id,
            purpose=purpose,
            model=primary,
            api_base=primary_api_base,
            response=None,
            latency_ms=int((time.perf_counter() - t0) * 1000),
            finding_count=finding_count,
            success=False,
            error=f"{type(e).__name__}: {e}"[:500],
        )
        raise


async def _chamar(
    *,
    model: str,
    messages: list[dict[str, Any]],
    max_tokens: int,
    temperature: float,
    extra: dict[str, Any],
    purpose: str,
    scan_id: UUID | None,
    ao_vivo: Mapping[str, Any] | None,
    fallback: bool = False,
) -> Any:
    """Uma chamada ao litellm; em streaming quando há para onde publicar.

    Sem `ao_vivo` (ou sem scan), é o `acompletion` de sempre. Com, a resposta vem em
    pedaços, cada pedaço alimenta a `ChamadaAoVivo`, e no fim o
    `stream_chunk_builder` remonta a mesma `ModelResponse` que o modo sem stream
    devolveria (texto, `reasoning_content` e `usage`), para o resto do gateway não
    saber a diferença. `include_usage` pede os tokens no último pedaço; servidor que
    não aceita o parâmetro o perde pelo `drop_params`, e o litellm estima a contagem.
    """
    if ao_vivo is None or scan_id is None:
        return await acompletion(
            model=model,
            messages=messages,
            max_tokens=max_tokens,
            temperature=temperature,
            **extra,
        )
    chamada = ChamadaAoVivo(scan_id, purpose=purpose, model=model, meta=ao_vivo, fallback=fallback)
    await chamada.iniciar()
    try:
        stream = await acompletion(
            model=model,
            messages=messages,
            max_tokens=max_tokens,
            temperature=temperature,
            stream=True,
            stream_options={"include_usage": True},
            **extra,
        )
        pedacos: list[Any] = []
        async for pedaco in stream:
            pedacos.append(pedaco)
            await chamada.receber(pedaco)
        resposta = litellm.stream_chunk_builder(pedacos, messages=messages)
        if resposta is None:
            # Stream que fecha sem um pedaço é falha, não resposta vazia: sem isto o
            # lote virava "a IA não devolveu triagem" sem dizer que o modelo não falou.
            raise APIError(
                status_code=502,
                message="o modelo encerrou o stream sem enviar nada",
                llm_provider="",
                model=model,
            )
    except BaseException as e:
        await chamada.falhar(e)
        raise
    await chamada.concluir(_extract_usage(resposta))
    return resposta


def _routable_model(model: str, api_base: str | None) -> str:
    """O id que o litellm sabe rotear.

    Endpoint OpenAI-compat próprio (LM Studio, vLLM, DGX) costuma servir o modelo
    pelo nome cru, ex. `qwen3.6-35b-200k`. Sem prefixo de provedor o litellm recusa
    a chamada ("LLM Provider NOT provided") e a triagem inteira caía: medido no
    acemagic em 16/10/2026, 9 lotes e 0 achados triados. Com `api_base`, nome sem
    provedor reconhecido vira `openai/<nome>`, que é como esses servidores falam.
    """
    if not api_base:
        return model
    try:
        litellm.get_llm_provider(model)
        return model
    except (BadRequestError, ValueError):
        return f"openai/{model}"


def _fallback_route(
    response_format: dict[str, Any] | None,
    primary_api_base: str | None,
    fallback: str,
) -> tuple[str, dict[str, Any]]:
    """Para onde vai o fallback: o mesmo endpoint local do primário, ou a nuvem.

    Fallback com provedor que o litellm reconhece (`anthropic/...`, `openai/gpt-...`)
    vai para a nuvem sem o `api_base` local. Passar "" (não None) força isso:
    `_build_extra` com None reaplicaria o `settings.LLM_API_BASE`.

    Fallback com nome cru (`qwen3.6-35b-200k`) é outro modelo do MESMO servidor
    OpenAI-compat do primário (LM Studio, vLLM, DGX). Antes ele ia sem `api_base`
    e sem prefixo, o litellm recusava com "LLM Provider NOT provided" e o fallback
    nunca funcionava, calado até o dia em que o primário caísse (medido no
    servidor2 em 04/12/2026, fallback `no2-qwen3.6-35b-200k`). Agora ele herda o
    endpoint do primário e vira `openai/<nome>`. Continua local: não cruza a
    soberania de dados.
    """
    if primary_api_base:
        try:
            litellm.get_llm_provider(fallback)
        except (BadRequestError, ValueError):
            extra = _build_extra(response_format, primary_api_base, fallback)
            return _routable_model(fallback, primary_api_base), extra
    return fallback, _build_extra(response_format, "", fallback)


def _build_extra(
    response_format: dict[str, Any] | None,
    api_base: str | None,
    model: str,
) -> dict[str, Any]:
    """Monta kwargs extras pro acompletion.

    Para LM Studio / Ollama (OpenAI-compat local), aplica api_base +
    api_key dummy. Também ajusta `response_format`: LM Studio rejeita
    `json_object`; confiamos no parser de fallback em `complete_json`.
    """
    extra: dict[str, Any] = {}

    effective_base = api_base if api_base is not None else (settings.LLM_API_BASE or None)
    is_local_backend = bool(effective_base)

    if effective_base:
        extra["api_base"] = effective_base
        # LM Studio ignora a chave; litellm exige uma string. Usar configurada ou dummy.
        extra["api_key"] = settings.LLM_API_KEY or "lm-studio"

    if response_format is not None:
        # LM Studio (até 0.4.x) só aceita 'json_schema'/'text'; pular se for local.
        # `complete_json` faz parsing tolerante via regex de fallback.
        if is_local_backend and response_format.get("type") == "json_object":
            log.debug("llm.response_format_skipped_for_local_backend", model=model)
        else:
            extra["response_format"] = response_format

    return extra


async def complete_with_tools(
    messages: Sequence[dict[str, Any]],
    *,
    tools: list[dict[str, Any]],
    model: str | None = None,
    max_tokens: int = 4096,
    temperature: float = 0.2,
    purpose: str = "investigation",
    scan_id: UUID | None = None,
    ao_vivo: Mapping[str, Any] | None = None,
) -> Any:
    """Uma volta do loop ReAct: devolve a MENSAGEM do modelo (com tool_calls, se houver).

    `complete()` devolve só texto, o que basta pra triagem mas não pra um agente —
    é por isto que a investigação nunca teve tool use. Aqui o modelo pode pedir a
    execução de uma ferramenta; QUEM decide se ela roda é o executor
    (`orchestrator.ai.agentic.executor`), nunca o prompt.

    Com `ao_vivo` e `scan_id`, a volta vem em streaming e o texto do modelo aparece no
    "Modelo ao vivo" do scan enquanto ele decide o próximo passo; o
    `stream_chunk_builder` remonta os `tool_calls` como no modo sem stream.
    """
    primary = model or settings.LLM_MODEL
    extra = _build_extra(None, None, primary)
    primary = _routable_model(primary, extra.get("api_base"))
    t0 = time.perf_counter()
    r = await _chamar(
        model=primary,
        messages=list(messages),
        max_tokens=max_tokens,
        temperature=temperature,
        extra={**extra, "tools": tools, "tool_choice": "auto"},
        purpose=purpose,
        scan_id=scan_id,
        ao_vivo=ao_vivo,
    )
    await _persist_ai_run(
        scan_id=scan_id,
        purpose=purpose,
        model=primary,
        api_base=extra.get("api_base"),
        response=r,
        latency_ms=int((time.perf_counter() - t0) * 1000),
        finding_count=0,
        success=True,
        error=None,
    )
    return r.choices[0].message


async def complete_json(
    messages: Sequence[dict[str, Any]],
    *,
    model: str | None = None,
    cache_system: bool = True,
    max_tokens: int = 4096,
    purpose: str = "unknown",
    scan_id: UUID | None = None,
    finding_count: int = 0,
    ao_vivo: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """Como complete(), mas força JSON e parseia."""
    text = await complete(
        messages,
        model=model,
        response_format={"type": "json_object"},
        cache_system=cache_system,
        max_tokens=max_tokens,
        purpose=purpose,
        scan_id=scan_id,
        finding_count=finding_count,
        ao_vivo=ao_vivo,
    )
    try:
        dados: dict[str, Any] = json.loads(text)
        return dados
    except json.JSONDecodeError:
        # tentativa 1: extrair primeiro objeto JSON balanceado
        start = text.find("{")
        end = text.rfind("}")
        if start >= 0 and end > start:
            try:
                recortado: dict[str, Any] = json.loads(text[start : end + 1])
                return recortado
            except json.JSONDecodeError:
                pass
        # tentativa 2: output truncado de modelo de reasoning. Recortar
        # array `triages` e fechar manualmente o último objeto incompleto.
        recovered = _recover_truncated_triages(text)
        if recovered is not None:
            log.warning(
                "llm.json_recovered_from_truncation", items=len(recovered.get("triages", []))
            )
            return recovered
        raise


def _recover_truncated_triages(text: str) -> dict[str, Any] | None:
    """Tenta recuperar `{"triages": [...]}` de resposta cortada por max_tokens.

    Estratégia: localiza `"triages": [`, varre objetos completos até encontrar
    um incompleto e descarta o último. Falha silenciosa retorna None.
    """
    key_idx = text.find('"triages"')
    if key_idx < 0:
        return None
    arr_idx = text.find("[", key_idx)
    if arr_idx < 0:
        return None
    depth = 0
    in_str = False
    escape = False
    items: list[dict[str, Any]] = []
    obj_start = -1
    i = arr_idx + 1
    while i < len(text):
        c = text[i]
        if escape:
            escape = False
        elif c == "\\":
            escape = True
        elif c == '"':
            in_str = not in_str
        elif not in_str:
            if c == "{":
                if depth == 0:
                    obj_start = i
                depth += 1
            elif c == "}":
                depth -= 1
                if depth == 0 and obj_start >= 0:
                    chunk = text[obj_start : i + 1]
                    try:
                        items.append(json.loads(chunk))
                    except json.JSONDecodeError:
                        pass
                    obj_start = -1
            elif c == "]" and depth == 0:
                break
        i += 1
    if not items:
        return None
    return {"triages": items}


def _extract_text(response: Any) -> str:
    """litellm retorna ModelResponse OpenAI-compat."""
    try:
        return response.choices[0].message.content or ""
    except (AttributeError, IndexError, KeyError):
        return str(response)


async def _persist_ai_run(
    *,
    scan_id: UUID | None,
    purpose: str,
    model: str,
    api_base: str | None,
    response: Any,
    latency_ms: int,
    finding_count: int,
    success: bool,
    error: str | None,
) -> None:
    """Best-effort: grava telemetria. Falha não impacta a chamada LLM."""
    try:
        from orchestrator.persistence.db import session
        from orchestrator.persistence.models import AIRun

        usage = _extract_usage(response) if response is not None else {}
        run = AIRun(
            scan_id=scan_id,
            purpose=purpose,
            model=model,
            prompt_tokens=usage.get("prompt_tokens", 0),
            completion_tokens=usage.get("completion_tokens", 0),
            cache_creation_tokens=usage.get("cache_creation_tokens", 0),
            cache_read_tokens=usage.get("cache_read_tokens", 0),
            latency_ms=latency_ms,
            finding_count=finding_count,
            success=success,
            error=error,
        )
        async with session() as s:
            s.add(run)
            await s.commit()
        log.debug(
            "ai_run.persisted",
            purpose=purpose,
            model=model,
            api_base=api_base,
            latency_ms=latency_ms,
            tokens=usage.get("prompt_tokens", 0) + usage.get("completion_tokens", 0),
            success=success,
        )
    except Exception as e:  # noqa: BLE001
        log.warning("ai_run.persist_failed", error=str(e))


def _extract_usage(response: Any) -> dict[str, int]:
    """Extrai tokens do litellm response. Robusto a variações entre providers."""
    try:
        u = response.usage
        # `u` pode ser CompletionUsage ou dict-like
        out = {
            "prompt_tokens": int(getattr(u, "prompt_tokens", 0) or 0),
            "completion_tokens": int(getattr(u, "completion_tokens", 0) or 0),
        }
        # Anthropic via litellm expõe cache tokens em prompt_tokens_details
        details = getattr(u, "prompt_tokens_details", None)
        if details is not None:
            out["cache_creation_tokens"] = int(getattr(details, "cached_tokens", 0) or 0)
        # alguns providers não retornam cache_*; ok zero
        return out
    except (AttributeError, TypeError, ValueError):
        return {}
