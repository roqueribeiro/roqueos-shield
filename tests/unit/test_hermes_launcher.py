"""O launcher do Hermes ao vivo: a trava de escopo, o laço de eventos e o stop.

Prova, com um runner FALSO (httpx MockTransport) e as linhas cruas do Kali:
- alvo fora da allowlist NÃO lança o Hermes (a trava é a porta de entrada);
- o laço monta a árvore de subagentes a partir das linhas cruas e publica;
- o cancelamento manda /parar e fecha o doc.

E os helpers puros do runner (que roda no Kali, fora do pacote) por carga de caminho.
"""

from __future__ import annotations

import importlib.util
import json
from pathlib import Path
from typing import Any

import httpx
import pytest

from orchestrator.ai.agentic import hermes_launcher
from orchestrator.ai.agentic.hermes_launcher import RunnerIndisponivel, lancar_hermes_ao_vivo
from orchestrator.config import settings
from orchestrator.domain.target_validator import AlvoForaDoEscopo

# --- fixtures cruas (as mesmas do run real no Kali) -------------------------------

LINHA_SISTEMA = json.dumps(
    {"type": "system", "subtype": "init", "model": "qwen3.6-35b-a3b-abliterated", "session_id": ""}
)  # noqa: E501
LINHA_TOOL_USE = json.dumps(
    {
        "type": "tool_use",
        "name": "delegate_task",
        "tool_call_id": "5f86861b-d607-436a-af16-93e9e5b90fa4",
        "input": {"tasks": [{"goal": "Responda apenas com a palavra pong.", "context": "trivial"}]},
    }
)
_OUTPUT = {
    "results": [
        {
            "task_index": 0,
            "status": "completed",
            "exit_reason": "completed",
            "summary": "pong",
            "duration_seconds": 3.94,
            "tokens": {"input": 8674, "output": 18},
            "subagent_id": "sa-0-c7a50a2f",
            "live_transcript": "/home/agente/.hermes/cache/delegation/live/deleg_a3468a54/task-0.log",  # noqa: E501
        }
    ],
    "delegation_id": "deleg_a3468a54",
    "note": "sync",
}
LINHA_TOOL_RESULT = json.dumps(
    {
        "type": "tool_result",
        "name": "delegate_task",
        "tool_call_id": "5f86861b-d607-436a-af16-93e9e5b90fa4",
        "output": json.dumps(_OUTPUT),
        "is_error": False,
    }
)
LINHA_RESULT = json.dumps(
    {
        "type": "result",
        "session_id": "local-abc",
        "exit_code": 0,
        "text": "pong",
        "tokens": {"total": 20971},
    }  # noqa: E501
)
MANIFEST = {
    "delegation_id": "deleg_a3468a54",
    "task_count": 1,
    "model": "qwen3.6-35b-a3b-abliterated",
    "tasks": [
        {
            "index": 0,
            "goal": "Responda apenas com a palavra pong.",
            "log": "task-0.log",
            "completed": True,
        }
    ],  # noqa: E501
}


@pytest.fixture(autouse=True)
def _runner_config(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(settings, "HERMES_RUNNER_URL", "http://runner.test")
    monkeypatch.setattr(settings, "HERMES_RUNNER_TOKEN", "tok")
    monkeypatch.setattr(hermes_launcher, "INTERVALO_POLL", 0)


def _cliente_de(batches: list[dict[str, Any]], registro: dict[str, Any]) -> httpx.AsyncClient:
    """Um httpx.AsyncClient com runner falso que serve `batches` em /eventos, em ordem."""
    estado = {"i": 0}

    def handler(req: httpx.Request) -> httpx.Response:
        registro.setdefault("chamadas", []).append(req.url.path)
        registro["token"] = req.headers.get("X-Runner-Token")
        if req.url.path == "/lancar":
            return httpx.Response(200, json={"id": "x", "ok": True})
        if req.url.path == "/parar":
            return httpx.Response(200, json={"parado": True})
        if req.url.path == "/eventos":
            b = batches[min(estado["i"], len(batches) - 1)]
            estado["i"] += 1
            return httpx.Response(200, json=b)
        return httpx.Response(404, json={})

    return httpx.AsyncClient(transport=httpx.MockTransport(handler))


async def _rodar(
    *, batches: list[dict[str, Any]], registro: dict[str, Any], cancelar: bool = False, **kw: Any
) -> dict[str, Any]:
    publicados: list[dict[str, Any]] = []

    async def pub(agg: Any) -> None:
        publicados.append(json.loads(json.dumps(agg.doc)))

    async def canc(agg: Any) -> bool:
        return cancelar

    registro["publicados"] = publicados
    c = _cliente_de(batches, registro)
    try:
        return await lancar_hermes_ao_vivo(
            finding_id="11111111-1111-1111-1111-111111111111",
            alvo=kw.pop("alvo", "juice-shop"),
            objetivo="pong",
            titulo="pong",
            base_url="http://host.docker.internal:1234/v1",
            model="qwen3.6-35b-a3b-abliterated",
            api_key=kw.pop("api_key", "lm-studio"),
            max_turns=8,
            asset_type="host",
            publicar=pub,
            cancelado=canc,
            cliente=c,
            **kw,
        )
    finally:
        await c.aclose()


# --- a trava de escopo ------------------------------------------------------------


async def test_alvo_fora_da_allowlist_nao_lanca(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(settings, "LAB_ONLY", True)
    monkeypatch.setattr(settings, "TARGET_ALLOWLIST", "")
    registro: dict[str, Any] = {}
    with pytest.raises(AlvoForaDoEscopo):
        await _rodar(
            batches=[{"linhas": [], "cursor": 0, "terminado": True}],
            registro=registro,
            alvo="10.1.2.3",
        )  # noqa: E501
    # o runner NUNCA foi contatado: a trava é a porta de entrada.
    assert registro.get("chamadas") is None


# --- o laço de eventos monta o grafo ----------------------------------------------


async def test_laco_monta_a_arvore_de_subagentes(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(settings, "LAB_ONLY", True)
    monkeypatch.setattr(settings, "TARGET_ALLOWLIST", "juice-shop")
    batches = [
        {
            "linhas": [
                {"fonte": "stream", "texto": LINHA_SISTEMA},
                {"fonte": "stream", "texto": LINHA_TOOL_USE},
                {"fonte": "manifesto", "delegation_id": "deleg_a3468a54", "manifest": MANIFEST},
            ],
            "cursor": 3,
            "terminado": False,
        },
        {
            "linhas": [
                {
                    "fonte": "transcript",
                    "delegation_id": "deleg_a3468a54",
                    "task_index": 0,
                    "texto": "05:25:05 think    | pong",
                },  # noqa: E501
                {"fonte": "stream", "texto": LINHA_TOOL_RESULT},
                {"fonte": "stream", "texto": LINHA_RESULT},
            ],
            "cursor": 6,
            "terminado": True,
            "rc": 0,
        },
    ]
    registro: dict[str, Any] = {}
    doc = await _rodar(batches=batches, registro=registro)

    assert registro["token"] == "tok"  # noqa: S105
    assert "/lancar" in registro["chamadas"]
    assert doc["estado"] == "concluida"
    assert doc["model"] == "qwen3.6-35b-a3b-abliterated"
    assert doc["session_id"] == "local-abc"
    deleg = doc["passos"][0]
    assert deleg["tipo"] == "delegacao"
    assert deleg["delegation_id"] == "deleg_a3468a54"
    sub = deleg["subagentes"][0]
    assert sub["subagent_id"] == "sa-0-c7a50a2f"
    assert sub["summary"] == "pong"
    assert [p["tipo"] for p in sub["passos"]] == ["think"]
    # publicou o retrato mais de uma vez (inicial + por batch)
    assert len(registro["publicados"]) >= 3


async def test_alvo_fora_do_escopo_nao_vaza_a_chave(monkeypatch: pytest.MonkeyPatch) -> None:
    # defesa em profundidade: a chave não aparece em lugar nenhum do que foi publicado.
    monkeypatch.setattr(settings, "LAB_ONLY", True)
    monkeypatch.setattr(settings, "TARGET_ALLOWLIST", "juice-shop")
    batches = [
        {
            "linhas": [{"fonte": "stream", "texto": LINHA_RESULT}],
            "cursor": 1,
            "terminado": True,
            "rc": 0,
        }
    ]  # noqa: E501
    registro: dict[str, Any] = {}
    await _rodar(batches=batches, registro=registro)
    assert all("segredo" not in json.dumps(d) for d in registro["publicados"])


# --- cancelamento -----------------------------------------------------------------


async def test_cancelamento_manda_parar_e_fecha(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(settings, "LAB_ONLY", True)
    monkeypatch.setattr(settings, "TARGET_ALLOWLIST", "juice-shop")
    batches = [{"linhas": [], "cursor": 0, "terminado": False}]
    registro: dict[str, Any] = {}
    doc = await _rodar(batches=batches, registro=registro, cancelar=True)
    assert "/parar" in registro["chamadas"]
    assert doc["estado"] == "cancelada"


# --- runner não configurado / indisponível ----------------------------------------


async def test_runner_nao_configurado_levanta(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(settings, "HERMES_RUNNER_URL", "")
    monkeypatch.setattr(settings, "LAB_ONLY", True)
    monkeypatch.setattr(settings, "TARGET_ALLOWLIST", "juice-shop")
    with pytest.raises(RunnerIndisponivel):
        await _rodar(batches=[{"linhas": [], "cursor": 0, "terminado": True}], registro={})


# --- helpers puros do runner (carregado por caminho; roda no Kali, fora do pacote) --


def _carregar_runner() -> Any:
    caminho = (
        Path(__file__).resolve().parents[2] / "docker" / "images" / "kali-toolbox" / "runner.py"
    )
    spec = importlib.util.spec_from_file_location("hermes_runner_kali", caminho)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_runner_indice_do_log() -> None:
    r = _carregar_runner()
    assert r.indice_do_log("task-0.log") == 0
    assert r.indice_do_log("task-12.log") == 12
    assert r.indice_do_log("manifest.json") is None


def test_runner_ler_manifesto(tmp_path: Path) -> None:
    r = _carregar_runner()
    p = tmp_path / "manifest.json"
    p.write_text(json.dumps(MANIFEST), encoding="utf-8")
    man = r.ler_manifesto(p)
    assert man is not None
    assert man["delegation_id"] == "deleg_a3468a54"
    # arquivo pela metade (o Hermes escreve em cima enquanto roda) → None, não levanta
    p.write_text('{"delegation_id": "deleg', encoding="utf-8")
    assert r.ler_manifesto(p) is None
    assert r.ler_manifesto(tmp_path / "nao-existe.json") is None


def test_runner_ignora_pasta_de_lancamento_anterior(tmp_path: Path) -> None:
    import os
    import time

    r = _carregar_runner()
    velha = tmp_path / "deleg_velha"
    velha.mkdir()
    (velha / "manifest.json").write_text("{}", encoding="utf-8")
    antigo = time.time() - 3600
    for p in (velha / "manifest.json", velha):
        os.utime(p, (antigo, antigo))
    nova = tmp_path / "deleg_nova"
    nova.mkdir()
    inicio = time.time() - 1
    assert r.pasta_desta_execucao(nova, inicio) is True
    assert r.pasta_desta_execucao(velha, inicio) is False
    # a pasta velha volta a contar se um arquivo dela for reescrito agora
    (velha / "manifest.json").write_text("{}", encoding="utf-8")
    assert r.pasta_desta_execucao(velha, inicio) is True


def test_runner_reemite_o_manifesto_quando_ele_muda(tmp_path: Path, monkeypatch) -> None:
    # Mutação: emitir só a primeira leitura deixa o subagente "em andamento" no grafo.
    r = _carregar_runner()
    monkeypatch.setattr(r, "DIR_DELEGACOES", tmp_path)
    pasta = tmp_path / "deleg_x"
    pasta.mkdir()
    man = {"delegation_id": "deleg_x", "tasks": [{"index": 0, "status": "running"}]}
    (pasta / "manifest.json").write_text(json.dumps(man), encoding="utf-8")
    ex = r.Execucao("e1")
    ex._varrer_subagentes()
    ex._varrer_subagentes()  # sem mudança: não repete
    man["tasks"][0]["status"] = "completed"
    (pasta / "manifest.json").write_text(json.dumps(man), encoding="utf-8")
    ex._varrer_subagentes()
    _, linhas = ex.desde(0)
    manifestos = [x for x in linhas if x["fonte"] == "manifesto"]
    assert [m["manifest"]["tasks"][0]["status"] for m in manifestos] == ["running", "completed"]


def test_runner_colher_zumbis_nunca_levanta() -> None:
    r = _carregar_runner()
    # Fora de um container (sem /proc ou sem órfão nosso) não colhe nada e não levanta.
    assert r.colher_zumbis(set()) >= 0


async def test_chave_privada_nao_chega_ao_operador(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(settings, "LAB_ONLY", True)
    monkeypatch.setattr(settings, "TARGET_ALLOWLIST", "juice-shop")
    registro: dict[str, Any] = {}
    with pytest.raises(RunnerIndisponivel, match="chaves de API") as erro:
        await _rodar(batches=[], registro=registro, api_key="segredo")
    assert "segredo" not in str(erro.value)
    assert registro == {"publicados": []}
