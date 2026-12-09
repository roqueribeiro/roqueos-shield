"""A triagem ao vivo: o que o modelo está escrevendo, enquanto escreve.

Por que existe. A triagem de um lote leva um minuto num modelo local, e a tela só via
"lote enviado" e, sessenta segundos depois, o `ai_run` gravado. No meio, nada: não dava
para saber se o modelo estava processando o prompt, pensando, respondendo ou parado. O
gateway agora pede a resposta em streaming e cada chamada publica aqui um retrato do
que já chegou: o raciocínio (o `reasoning_content` do provedor, ou o `<think>` que o
Qwen e o DeepSeek escrevem dentro do texto), a resposta, quantos pedaços chegaram, o
tempo até o primeiro token e o estado.

Onde mora. A triagem roda no WORKER e a tela lê a API, que é outro processo; o buffer
do SSE é por processo e não atravessa. O Redis já está nos dois lados (é a fila do
arq), então cada chamada vira um campo de um hash `rs:ia_ao_vivo:<scan_id>` que expira
em `TTL_SEGUNDOS`. Nada disto vai para o log do container nem para o banco: é
efêmero de propósito, porque a resposta do modelo fala dos achados do alvo.

O que sai. O texto passa pelo `scrub()` antes de ser publicado. O prompt já foi
redigido, mas o modelo pode reescrever um dado do alvo, e esta é uma saída nova.

O que este módulo NÃO é. Não é o resultado da triagem: quem decide o que vira
`AITriage` continua sendo o `complete_json` sobre a resposta inteira. Se o Redis
cair, a triagem segue e a tela diz que o ao vivo está indisponível
(`ler()` devolve `disponivel=False`), em vez de mostrar um painel vazio como se o
modelo estivesse calado.
"""

from __future__ import annotations

import json
import time
from collections.abc import Awaitable, Callable, Mapping
from datetime import UTC, datetime
from typing import Any
from uuid import UUID, uuid4

import structlog

from orchestrator.config import settings
from orchestrator.domain.scrubber import scrub

log = structlog.get_logger(__name__)

TTL_SEGUNDOS = 6 * 3600
# Teto por campo. Um lote de seis achados responde em ~8 mil tokens; o raciocínio de um
# modelo de reasoning pode passar disso. Fica o FIM, que é o que a pessoa está lendo.
TETO_DE_TEXTO = 24_000
INTERVALO_DE_PUBLICACAO = 0.5

_ABRE = "<think>"
_FECHA = "</think>"

Publicador = Callable[[str, str, dict[str, Any]], Awaitable[None]]

_redis: Any = None


def _cliente() -> Any:
    global _redis
    if _redis is None:
        from redis.asyncio import Redis

        _redis = Redis.from_url(settings.REDIS_URL, socket_connect_timeout=1, socket_timeout=2)
    return _redis


def chave(scan_id: UUID | str) -> str:
    return f"rs:ia_ao_vivo:{scan_id}"


def chave_dos_resultados(scan_id: UUID | str) -> str:
    return f"rs:ia_ao_vivo:{scan_id}:resultados"


TETO_DO_PEDIDO = 16_000


def pedido(sistema: str, usuario: str, achados: list[dict[str, Any]]) -> dict[str, Any]:
    """O que foi ao modelo, para a tela mostrar antes da resposta chegar.

    `achados` é a lista curta (id, título, ferramenta, severidade) que vira os chips do
    lote. `sistema` e `usuario` são as mensagens inteiras, já redigidas pelo
    `_finding_to_compact` e redigidas de novo aqui, porque esta é uma saída nova. O
    COMEÇO é o que fica quando passa do teto: é onde está a instrução.
    """

    def _cabeca(texto: str) -> tuple[str, bool]:
        if len(texto) <= TETO_DO_PEDIDO:
            return texto, False
        return texto[:TETO_DO_PEDIDO], True

    sis, c1 = _cabeca(sistema)
    usu, c2 = _cabeca(usuario)
    return {
        "sistema": scrub(sis),
        "usuario": scrub(usu),
        "cortado": c1 or c2,
        "achados": [
            {k: scrub(v) if isinstance(v, str) else v for k, v in a.items()} for a in achados
        ],
    }


async def publicar_resultado(
    scan_id: UUID | str,
    rodada: str,
    resultado: dict[str, Any],
    *,
    publicar: Callable[[str, str, dict[str, Any]], Awaitable[None]] | None = None,
) -> None:
    """O que a triagem fez com cada achado do lote: severidade antes e depois, falso
    positivo. Vai ao lado das chamadas (a rodada pode ter primário e reserva) e o
    `ler()` junta na chamada que respondeu. Nunca levanta."""
    try:
        if publicar is not None:
            await publicar(str(scan_id), rodada, resultado)
            return
        r = _cliente()
        k = chave_dos_resultados(scan_id)
        await r.hset(k, rodada, json.dumps(resultado, ensure_ascii=False))
        await r.expire(k, TTL_SEGUNDOS)
    except Exception as e:  # noqa: BLE001
        log.warning("ai.live_result_failed", scan_id=str(scan_id), error=str(e)[:200])


async def _publicar_no_redis(scan_id: str, chamada_id: str, retrato: dict[str, Any]) -> None:
    r = _cliente()
    k = chave(scan_id)
    await r.hset(k, chamada_id, json.dumps(retrato, ensure_ascii=False))
    await r.expire(k, TTL_SEGUNDOS)


async def ler(scan_id: UUID | str) -> dict[str, Any]:
    """As chamadas ao vivo de um scan, da mais antiga para a mais nova."""
    try:
        bruto = await _cliente().hgetall(chave(scan_id))
    except Exception as e:  # noqa: BLE001
        log.warning("ai.live_read_failed", scan_id=str(scan_id), error=str(e)[:200])
        return {
            "disponivel": False,
            "motivo": "redis indisponível",
            "agora": _agora(),
            "chamadas": [],
        }
    chamadas: list[dict[str, Any]] = []
    for v in bruto.values():
        try:
            chamadas.append(json.loads(v))
        except (TypeError, ValueError):
            continue  # campo corrompido não derruba os outros
    chamadas.sort(key=lambda c: (c.get("iniciada_em") or "", c.get("id") or ""))
    try:
        resultados = await _cliente().hgetall(chave_dos_resultados(scan_id))
    except Exception as e:  # noqa: BLE001
        log.warning("ai.live_result_read_failed", scan_id=str(scan_id), error=str(e)[:200])
        resultados = {}
    juntar_resultados(chamadas, resultados)
    # `agora` é o relógio do servidor: a tela conta o "há quanto tempo" da chamada que
    # ainda espera o primeiro token sem depender do relógio de quem está olhando.
    return {"disponivel": True, "agora": _agora(), "chamadas": chamadas}


def juntar_resultados(chamadas: list[dict[str, Any]], resultados: Mapping[Any, Any]) -> None:
    """Põe cada resultado na chamada da rodada que respondeu (a última concluída; sem
    nenhuma concluída, a última da rodada)."""
    for rodada_bruta, bruto in resultados.items():
        rodada = rodada_bruta.decode() if isinstance(rodada_bruta, bytes) else str(rodada_bruta)
        try:
            resultado = json.loads(bruto)
        except (TypeError, ValueError):
            continue  # campo corrompido não derruba os outros
        da_rodada = [c for c in chamadas if c.get("rodada") == rodada]
        if not da_rodada:
            continue
        concluidas = [c for c in da_rodada if c.get("estado") == "concluida"]
        (concluidas or da_rodada)[-1]["resultado"] = resultado


def separar_pensamento(texto: str) -> tuple[str, str]:
    """Divide `texto` em (raciocínio, resposta) pelo `<think>...</think>` embutido.

    Qwen 3.x e DeepSeek-R1 servidos por LM Studio/vLLM costumam escrever o raciocínio
    dentro do `content`. Com a tag aberta e ainda não fechada, tudo depois dela é
    raciocínio em andamento.
    """
    i = texto.find(_ABRE)
    if i < 0:
        # Alguns servidores cortam a tag de abertura e entregam só o fechamento.
        j = texto.find(_FECHA)
        if j < 0:
            return "", texto
        return texto[:j], texto[j + len(_FECHA) :]
    j = texto.find(_FECHA, i)
    if j < 0:
        return texto[i + len(_ABRE) :], texto[:i]
    return texto[i + len(_ABRE) : j], texto[:i] + texto[j + len(_FECHA) :]


def _fim(texto: str) -> tuple[str, bool]:
    if len(texto) <= TETO_DE_TEXTO:
        return texto, False
    return texto[-TETO_DE_TEXTO:], True


def _agora() -> str:
    return datetime.now(UTC).isoformat()


def _delta(chunk: Any) -> tuple[str, str]:
    """(conteúdo, raciocínio) de um pedaço do stream do litellm."""
    try:
        d = chunk.choices[0].delta
    except (AttributeError, IndexError, TypeError):
        return "", ""
    conteudo = getattr(d, "content", None) or ""
    raciocinio = getattr(d, "reasoning_content", None) or getattr(d, "reasoning", None) or ""
    return str(conteudo), str(raciocinio)


_ERROS_DE_CREDENCIAL = frozenset({"AuthenticationError", "PermissionDeniedError"})


def orientacao_de_credencial(e: BaseException) -> str | None:
    """Se o erro é credencial recusada, o que dizer a quem lê. Senão, None.

    401/403 do provedor não passa trocando de lote nem de modelo: é configuração. O
    LiteLLM Proxy (gateway das DGX) tem um caso próprio, a chave que não é chave
    virtual ("LiteLLM Virtual Key expected ... start with 'sk-'"): a chave vazia vira o
    `lm-studio` de reserva do gateway, que o LM Studio aceita e o LiteLLM recusa.
    """
    # Pelo nome da classe, e não por isinstance: importar o litellm aqui, antes do
    # gateway, faria ele baixar o mapa de custo no boot (ver gateway.py).
    if type(e).__name__ not in _ERROS_DE_CREDENCIAL:
        return None
    texto = str(e)
    if "Virtual Key expected" in texto:
        return (
            "o gateway LiteLLM recusou a chave: ele espera uma chave virtual que começa "
            "com sk-. Configure a chave da conexão de IA (LLM_API_KEY) e rode a análise "
            "de novo"
        )
    return (
        "o provedor de IA recusou a credencial (401/403). Confira a chave da conexão de "
        "IA (LLM_API_KEY ou a chave do provedor) e rode a análise de novo"
    )


class ChamadaAoVivo:
    """Uma chamada ao modelo, publicada enquanto acontece. Nunca levanta."""

    def __init__(
        self,
        scan_id: UUID | str,
        *,
        purpose: str,
        model: str,
        meta: Mapping[str, Any] | None = None,
        fallback: bool = False,
        publicar: Publicador | None = None,
        relogio: Callable[[], float] = time.monotonic,
    ) -> None:
        self.id = uuid4().hex
        self.scan_id = str(scan_id)
        self.purpose = purpose
        self.model = model
        self.meta = dict(meta or {})
        self.fallback = fallback
        self._publicar = publicar or _publicar_no_redis
        self._relogio = relogio
        self._t0 = relogio()
        self._ultima_publicacao = 0.0
        self._primeiro_token_ms: int | None = None
        self._conteudo = ""
        self._raciocinio = ""
        self._pedacos = 0
        self._estado = "aguardando"
        self._iniciada_em = _agora()
        self._uso: dict[str, int] = {}
        self._erro: str | None = None
        self._desligada = False

    def retrato(self) -> dict[str, Any]:
        pensado, resposta = separar_pensamento(self._conteudo)
        raciocinio = self._raciocinio + pensado
        raciocinio, rac_cortado = _fim(raciocinio)
        resposta, resp_cortada = _fim(resposta)
        return {
            "id": self.id,
            "scan_id": self.scan_id,
            "purpose": self.purpose,
            "model": self.model,
            "fallback": self.fallback,
            **self.meta,
            "estado": self._estado,
            "iniciada_em": self._iniciada_em,
            "atualizada_em": _agora(),
            "decorrido_ms": int((self._relogio() - self._t0) * 1000),
            "primeiro_token_ms": self._primeiro_token_ms,
            "pedacos": self._pedacos,
            "raciocinio": scrub(raciocinio),
            "resposta": scrub(resposta),
            "cortado": rac_cortado or resp_cortada,
            "uso": self._uso,
            "erro": self._erro,
        }

    async def _enviar(self) -> None:
        if self._desligada:
            return
        self._ultima_publicacao = self._relogio()
        try:
            await self._publicar(self.scan_id, self.id, self.retrato())
        except Exception as e:  # noqa: BLE001
            # O ao vivo é janela, não resultado: sem Redis a triagem segue. Um aviso só,
            # e `ler()` diz à tela que o painel está indisponível.
            self._desligada = True
            log.warning("ai.live_unavailable", scan_id=self.scan_id, error=str(e)[:200])

    async def iniciar(self) -> None:
        await self._enviar()

    async def receber(self, chunk: Any) -> None:
        conteudo, raciocinio = _delta(chunk)
        if not (conteudo or raciocinio):
            return
        if self._primeiro_token_ms is None:
            self._primeiro_token_ms = int((self._relogio() - self._t0) * 1000)
        self._pedacos += 1
        self._conteudo += conteudo
        self._raciocinio += raciocinio
        self._estado = "gerando"
        if self._relogio() - self._ultima_publicacao >= INTERVALO_DE_PUBLICACAO:
            await self._enviar()

    async def concluir(self, uso: Mapping[str, int] | None = None) -> None:
        self._estado = "concluida"
        self._uso = dict(uso or {})
        await self._enviar()

    async def falhar(self, erro: BaseException) -> None:
        self._estado = "falhou"
        self._erro = f"{type(erro).__name__}: {erro}"[:500]
        # Credencial recusada: o cartão diz o que fazer, não só o que o gateway disse.
        orientacao = orientacao_de_credencial(erro)
        if orientacao:
            self._erro = f"{self._erro}\n\n{orientacao[0].upper()}{orientacao[1:]}."
        await self._enviar()
