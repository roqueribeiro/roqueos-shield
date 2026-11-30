"""A triagem ao vivo: o gateway publica o que o modelo escreve enquanto escreve."""

from __future__ import annotations

from collections.abc import AsyncIterator
from typing import Any
from uuid import uuid4

import pytest
from litellm.exceptions import APIError
from litellm.types.utils import Delta, ModelResponseStream, StreamingChoices, Usage

from orchestrator.ai import ao_vivo, gateway

SCAN = uuid4()


def _pedaco(conteudo: str | None = None, raciocinio: str | None = None) -> ModelResponseStream:
    return ModelResponseStream(
        choices=[StreamingChoices(delta=Delta(content=conteudo, reasoning_content=raciocinio))]
    )


def _ultimo(prompt: int = 10, completion: int = 5) -> ModelResponseStream:
    return ModelResponseStream(
        choices=[StreamingChoices(delta=Delta(content=None), finish_reason="stop")],
        usage=Usage(
            prompt_tokens=prompt, completion_tokens=completion, total_tokens=prompt + completion
        ),
    )


class _Publicados:
    def __init__(self) -> None:
        self.retratos: list[dict[str, Any]] = []

    async def __call__(self, scan_id: str, chamada_id: str, retrato: dict[str, Any]) -> None:
        self.retratos.append(retrato)


class _Relogio:
    def __init__(self) -> None:
        self.t = 0.0

    def __call__(self) -> float:
        return self.t


# ── separar_pensamento ────────────────────────────────────────────────────────


def test_separar_pensamento_sem_tag_e_tudo_resposta() -> None:
    assert ao_vivo.separar_pensamento('{"triages": []}') == ("", '{"triages": []}')


def test_separar_pensamento_tag_fechada() -> None:
    assert ao_vivo.separar_pensamento("<think>avaliar XSS</think>{}") == ("avaliar XSS", "{}")


def test_separar_pensamento_tag_aberta_e_raciocinio_em_andamento() -> None:
    assert ao_vivo.separar_pensamento("<think>ainda pensan") == ("ainda pensan", "")


def test_separar_pensamento_so_o_fechamento() -> None:
    assert ao_vivo.separar_pensamento("pensei</think>{}") == ("pensei", "{}")


# ── ChamadaAoVivo ─────────────────────────────────────────────────────────────


async def test_chamada_publica_no_maximo_a_cada_intervalo() -> None:
    pub, rel = _Publicados(), _Relogio()
    c = ao_vivo.ChamadaAoVivo(SCAN, purpose="triage", model="m", publicar=pub, relogio=rel)
    await c.iniciar()
    assert pub.retratos[-1]["estado"] == "aguardando"
    rel.t = 0.1
    await c.receber(_pedaco("a"))  # dentro do intervalo desde o iniciar: não publica
    assert len(pub.retratos) == 1
    rel.t = 0.7
    await c.receber(_pedaco("b"))
    assert len(pub.retratos) == 2
    r = pub.retratos[-1]
    assert r["estado"] == "gerando"
    assert r["resposta"] == "ab"
    assert r["pedacos"] == 2
    assert r["primeiro_token_ms"] == 100


async def test_chamada_junta_reasoning_do_provedor_e_think_embutido() -> None:
    pub = _Publicados()
    c = ao_vivo.ChamadaAoVivo(SCAN, purpose="triage", model="m", meta={"lote": 2}, publicar=pub)
    await c.receber(_pedaco(raciocinio="campo do provedor. "))
    await c.receber(_pedaco("<think>tag do qwen</think>{}"))
    await c.concluir({"prompt_tokens": 3, "completion_tokens": 4})
    r = pub.retratos[-1]
    assert r["raciocinio"] == "campo do provedor. tag do qwen"
    assert r["resposta"] == "{}"
    assert r["estado"] == "concluida"
    assert r["lote"] == 2
    assert r["uso"] == {"prompt_tokens": 3, "completion_tokens": 4}


async def test_chamada_redige_o_que_o_modelo_escreve() -> None:
    pub = _Publicados()
    c = ao_vivo.ChamadaAoVivo(SCAN, purpose="triage", model="m", publicar=pub)
    await c.receber(_pedaco("contato: fulano@banco.com.br"))
    await c.concluir()
    assert "fulano@banco.com.br" not in pub.retratos[-1]["resposta"]


async def test_chamada_guarda_so_o_fim_de_texto_grande() -> None:
    pub = _Publicados()
    c = ao_vivo.ChamadaAoVivo(SCAN, purpose="triage", model="m", publicar=pub)
    await c.receber(_pedaco("x" * (ao_vivo.TETO_DE_TEXTO + 50) + "FIM"))
    await c.concluir()
    r = pub.retratos[-1]
    assert r["cortado"] is True
    assert r["resposta"].endswith("FIM")
    assert len(r["resposta"]) == ao_vivo.TETO_DE_TEXTO


async def test_chamada_sem_redis_nao_derruba_a_triagem() -> None:
    tentativas = 0

    async def quebrado(*_a: Any) -> None:
        nonlocal tentativas
        tentativas += 1
        raise ConnectionError("redis fora")

    c = ao_vivo.ChamadaAoVivo(SCAN, purpose="triage", model="m", publicar=quebrado)
    await c.iniciar()
    await c.receber(_pedaco("a"))
    await c.concluir()
    assert tentativas == 1  # desliga depois da primeira falha, sem insistir a cada pedaço


async def test_ler_com_redis_fora_diz_indisponivel(monkeypatch: pytest.MonkeyPatch) -> None:
    class _Fora:
        async def hgetall(self, _k: str) -> dict[str, str]:
            raise ConnectionError("redis fora")

    monkeypatch.setattr(ao_vivo, "_cliente", lambda: _Fora())
    out = await ao_vivo.ler(SCAN)
    assert out["disponivel"] is False
    assert out["chamadas"] == []


async def test_ler_ordena_pela_hora_de_inicio(monkeypatch: pytest.MonkeyPatch) -> None:
    class _Hash:
        async def hgetall(self, _k: str) -> dict[bytes, bytes]:
            return {
                b"b": b'{"id": "b", "iniciada_em": "2026-11-30T12:00:02+00:00"}',
                b"a": b'{"id": "a", "iniciada_em": "2026-11-30T12:00:01+00:00"}',
                b"x": b"isto nao e json",
            }

    monkeypatch.setattr(ao_vivo, "_cliente", lambda: _Hash())
    out = await ao_vivo.ler(SCAN)
    assert out["disponivel"] is True
    assert [c["id"] for c in out["chamadas"]] == ["a", "b"]


# ── gateway em streaming ──────────────────────────────────────────────────────


def _gateway_isolado(monkeypatch: pytest.MonkeyPatch) -> tuple[_Publicados, list[dict]]:
    pub = _Publicados()
    gravados: list[dict] = []

    async def persist(**kwargs: object) -> None:
        gravados.append(dict(kwargs))

    monkeypatch.setattr(gateway, "_persist_ai_run", persist)
    monkeypatch.setattr(ao_vivo, "_publicar_no_redis", pub)
    monkeypatch.setattr(gateway.settings, "LLM_API_BASE", "")
    monkeypatch.setattr(gateway.settings, "LLM_FALLBACK_MODEL", "")
    return pub, gravados


async def test_gateway_com_ao_vivo_pede_stream_e_devolve_o_mesmo_texto(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    pub, gravados = _gateway_isolado(monkeypatch)
    pedidos: list[dict] = []

    async def fake_acompletion(**kwargs: object) -> AsyncIterator[ModelResponseStream]:
        pedidos.append(kwargs)

        async def gen() -> AsyncIterator[ModelResponseStream]:
            yield _pedaco(raciocinio="olhando o lote")
            yield _pedaco('{"triages": ')
            yield _pedaco("[]}")
            yield _ultimo(prompt=100, completion=20)

        return gen()

    monkeypatch.setattr(gateway, "acompletion", fake_acompletion)
    texto = await gateway.complete(
        [{"role": "user", "content": "x"}],
        model="anthropic/claude-haiku-4-5",
        purpose="triage",
        scan_id=SCAN,
        ao_vivo={"lote": 1, "lotes": 3, "achados": 6},
    )
    assert texto == '{"triages": []}'
    assert pedidos[0]["stream"] is True
    final = pub.retratos[-1]
    assert final["estado"] == "concluida"
    assert final["raciocinio"] == "olhando o lote"
    assert final["lotes"] == 3
    assert final["uso"]["completion_tokens"] == 20
    # A telemetria persistida continua vindo da resposta remontada.
    assert gravados[0]["success"] is True
    assert gravados[0]["response"].usage.prompt_tokens == 100


async def test_gateway_sem_ao_vivo_nao_pede_stream(monkeypatch: pytest.MonkeyPatch) -> None:
    pub, _ = _gateway_isolado(monkeypatch)
    pedidos: list[dict] = []

    class _Resp:
        def __init__(self) -> None:
            msg = type("M", (), {"content": "ok"})()
            self.choices = [type("C", (), {"message": msg})()]
            self.usage = None

    async def fake_acompletion(**kwargs: object) -> _Resp:
        pedidos.append(kwargs)
        return _Resp()

    monkeypatch.setattr(gateway, "acompletion", fake_acompletion)
    assert await gateway.complete([{"role": "user", "content": "x"}], scan_id=SCAN) == "ok"
    assert "stream" not in pedidos[0]
    assert pub.retratos == []


async def test_gateway_falha_no_meio_do_stream_marca_a_chamada_e_propaga(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    pub, gravados = _gateway_isolado(monkeypatch)

    async def fake_acompletion(**kwargs: object) -> AsyncIterator[ModelResponseStream]:
        async def gen() -> AsyncIterator[ModelResponseStream]:
            yield _pedaco("{")
            raise TimeoutError("servidor parou de responder")

        return gen()

    monkeypatch.setattr(gateway, "acompletion", fake_acompletion)
    with pytest.raises(TimeoutError):
        await gateway.complete(
            [{"role": "user", "content": "x"}],
            model="anthropic/claude-haiku-4-5",
            scan_id=SCAN,
            ao_vivo={"lote": 1},
        )
    assert pub.retratos[-1]["estado"] == "falhou"
    assert "servidor parou" in pub.retratos[-1]["erro"]
    assert gravados[-1]["success"] is False


async def test_gateway_stream_vazio_e_falha_nao_resposta_vazia(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    pub, gravados = _gateway_isolado(monkeypatch)

    async def fake_acompletion(**kwargs: object) -> AsyncIterator[ModelResponseStream]:
        async def gen() -> AsyncIterator[ModelResponseStream]:
            return
            yield  # pragma: no cover

        return gen()

    monkeypatch.setattr(gateway, "acompletion", fake_acompletion)
    with pytest.raises(APIError):
        await gateway.complete(
            [{"role": "user", "content": "x"}],
            model="anthropic/claude-haiku-4-5",
            scan_id=SCAN,
            ao_vivo={"lote": 1},
        )
    assert pub.retratos[-1]["estado"] == "falhou"
    assert gravados[-1]["success"] is False
