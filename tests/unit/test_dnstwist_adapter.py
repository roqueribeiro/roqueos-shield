"""dnstwist: o vetor de typosquatting do perfil Exposição.

Até a 0.7.23 todo scan de Exposição falhava em 5 s com "dnstwist terminou com status
failed": a imagem levava o dnstwist sem o `ppdeep`, a flag `--ssdeep` fazia ele sair
com código 2 ("missing ssdeep library"), e o adapter lia o stderr e o jogava fora. Os
testes abaixo seguram as três pontas: o motivo chega à tela, a flag é a atual, e o
próprio domínio do alvo não vira "typosquat".
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
import threading
import time
from pathlib import Path

import pytest

from orchestrator.adapters._dnstwist_ritmo import CONSULTAS_POR_SEGUNDO, Ritmo
from orchestrator.adapters.base import ScanIntegrityError
from orchestrator.adapters.dnstwist_adapter import DnstwistAdapter
from orchestrator.domain.schemas import (
    AssetType,
    RawResults,
    ScanHandle,
    ScanStatus,
    Severity,
    Target,
)

RAIZ = Path(__file__).resolve().parents[2]


class _Proc:
    def __init__(self, rc: int, err: bytes) -> None:
        self.returncode = rc
        self._err = err

    async def communicate(self) -> tuple[bytes, bytes]:
        return b"", self._err


def _mock_exec(monkeypatch: pytest.MonkeyPatch, rc: int, err: bytes) -> list[tuple[str, ...]]:
    chamadas: list[tuple[str, ...]] = []

    async def falso(*cmd: str, **_: object) -> _Proc:
        chamadas.append(cmd)
        return _Proc(rc, err)

    monkeypatch.setattr(
        "orchestrator.adapters.dnstwist_adapter.asyncio.create_subprocess_exec", falso
    )
    return chamadas


async def _ate_terminar(ad: DnstwistAdapter, handle: ScanHandle) -> ScanStatus:
    await ad._tasks[handle.native_id]  # noqa: SLF001
    return await ad.poll(handle)


async def test_dnstwist_falha_leva_o_motivo_do_stderr(monkeypatch: pytest.MonkeyPatch) -> None:
    _mock_exec(
        monkeypatch,
        2,
        b"usage: dnstwist [OPTION]... DOMAIN\ndnstwist: error: missing ssdeep library\n",
    )
    ad = DnstwistAdapter()
    h = await ad.start_scan(Target(asset_type=AssetType.DOMAIN, value="exemplo.com.br"), {})
    try:
        with pytest.raises(ScanIntegrityError, match="missing ssdeep library"):
            await _ate_terminar(ad, h)
    finally:
        await ad.cleanup(h)


async def test_dnstwist_usa_lsh_ssdeep_e_nao_a_flag_depreciada(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    chamadas = _mock_exec(monkeypatch, 0, b"")
    ad = DnstwistAdapter()
    h = await ad.start_scan(Target(asset_type=AssetType.DOMAIN, value="exemplo.com.br"), {})
    try:
        assert await _ate_terminar(ad, h) == ScanStatus.DONE
        argv = list(chamadas[0])
        assert "--ssdeep" not in argv
        assert argv[argv.index("--lsh") + 1] == "ssdeep"
        # Pelo limitador, nunca pelo binário direto: sem ele a rajada derruba o DNS da rede.
        assert argv[0] == sys.executable
        assert argv[2].endswith("_dnstwist_ritmo.py")
    finally:
        await ad.cleanup(h)


async def test_dnstwist_o_proprio_dominio_nao_vira_typosquat() -> None:
    raw = RawResults(
        adapter="dnstwist",
        payload=[
            {"domain": "exemplo.com.br", "fuzzer": "*original", "dns_a": ["1.2.3.4"]},
            {"domain": "exemp1o.com.br", "fuzzer": "homoglyph", "dns_a": ["5.6.7.8"]},
        ],
    )
    achados = await DnstwistAdapter().normalize(raw)
    assert [f.target.value for f in achados] == ["exemp1o.com.br"]


_ALVO = {"domain": "exemplo.com.br", "fuzzer": "*original", "dns_a": ["1.2.3.4"]}


async def _resultado(ad: DnstwistAdapter, tmp_path: Path, itens: list[dict]) -> RawResults:
    saida = tmp_path / "out.json"
    saida.write_text(json.dumps(itens), encoding="utf-8")
    ad._outs["x"] = saida  # noqa: SLF001
    return await ad.fetch_results(ScanHandle(adapter="dnstwist", native_id="x"))


async def test_dnstwist_servfail_vira_lacuna_e_nao_typosquat(tmp_path: Path) -> None:
    """O dnstwist conta `!ServFail` como registrado: era um achado de domínio inexistente."""
    ad = DnstwistAdapter()
    raw = await _resultado(
        ad,
        tmp_path,
        [
            _ALVO,
            {"domain": "ex.emplo.com.br", "fuzzer": "subdomain", "dns_a": ["!ServFail"]},
            {"domain": "exemp1o.com.br", "fuzzer": "homoglyph", "dns_a": ["5.6.7.8"]},
        ],
    )
    assert [f.target.value for f in await ad.normalize(raw)] == ["exemp1o.com.br"]
    assert len(raw.coverage_gaps) == 1
    assert "SERVFAIL para 1 permutação" in raw.coverage_gaps[0]


@pytest.mark.parametrize("itens", [[], [{**_ALVO, "dns_a": ["!ServFail"]}]])
async def test_dnstwist_alvo_que_nao_resolve_declara_lacuna(
    tmp_path: Path, itens: list[dict]
) -> None:
    raw = await _resultado(DnstwistAdapter(), tmp_path, itens)
    assert any("nem o próprio domínio do alvo" in g for g in raw.coverage_gaps)


async def test_dnstwist_dns_saudavel_e_zero_achado_sem_lacuna(tmp_path: Path) -> None:
    ad = DnstwistAdapter()
    raw = await _resultado(ad, tmp_path, [_ALVO])
    assert raw.coverage_gaps == []
    assert await ad.normalize(raw) == []


async def test_dnstwist_clone_com_mx_e_pagina_parecida_e_high() -> None:
    """O campo do dnstwist é `ssdeep`; o adapter lia `ssdeep_score` e nunca dava HIGH."""
    clone = {
        "domain": "exemp1o.com.br",
        "fuzzer": "homoglyph",
        "dns_a": ["5.6.7.8"],
        "dns_mx": ["mx.exemp1o.com.br"],
        "ssdeep": 88,
    }
    ad = DnstwistAdapter()
    achados = await ad.normalize(RawResults(adapter="dnstwist", payload=[clone]))
    assert [f.severity for f in achados] == [Severity.HIGH]


def test_dnstwist_imagem_leva_as_dependencias_do_osint() -> None:
    """Catraca da imagem: ppdeep instalado, e o httpx da ProjectDiscovery na frente
    do script homônimo que o pacote Python `httpx` põe em /usr/local/bin."""
    df = (RAIZ / "docker/images/orchestrator/Dockerfile").read_text(encoding="utf-8")
    assert "ppdeep==" in df
    assert "dnspython==" in df
    assert 'ENV PATH="/opt/projectdiscovery/bin:${PATH}"' in df
    assert 'test "$(command -v httpx)" = /opt/projectdiscovery/bin/httpx' in df


def test_ritmo_vale_para_a_soma_das_threads() -> None:
    """Thread não é ritmo: 4 threads num DNS rápido passavam de mil consultas por segundo."""
    ritmo = Ritmo(200)
    vezes: list[float] = []

    def _consulta() -> None:
        for _ in range(5):
            ritmo.esperar()
            vezes.append(time.monotonic())

    threads = [threading.Thread(target=_consulta) for _ in range(4)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert len(vezes) == 20
    assert max(vezes) - min(vezes) >= 19 / 200 * 0.9


async def test_o_comando_do_adapter_limita_o_resolvedor_do_dnstwist(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """De ponta a ponta, com um dnstwist de mentira que consulta sem parar em 4 threads."""
    (tmp_path / "dns").mkdir()
    (tmp_path / "dns" / "__init__.py").write_text("")
    (tmp_path / "dns" / "resolver.py").write_text(
        "class Resolver:\n    def resolve(self, dominio, rdtype=None):\n        return dominio\n"
    )
    (tmp_path / "dnstwist.py").write_text(
        "import sys, threading, time\n"
        "from dns.resolver import Resolver\n"
        "def run():\n"
        "    vezes = []\n"
        "    def consulta():\n"
        "        for _ in range(5):\n"
        "            assert Resolver().resolve('a.test', rdtype='NS') == 'a.test'\n"
        "            vezes.append(time.monotonic())\n"
        "    ts = [threading.Thread(target=consulta) for _ in range(4)]\n"
        "    [t.start() for t in ts]; [t.join() for t in ts]\n"
        "    print(len(vezes), max(vezes) - min(vezes), 'exemplo.com.br' in sys.argv)\n"
    )
    chamadas = _mock_exec(monkeypatch, 0, b"")
    ad = DnstwistAdapter()
    h = await ad.start_scan(Target(asset_type=AssetType.DOMAIN, value="exemplo.com.br"), {})
    await _ate_terminar(ad, h)
    await ad.cleanup(h)

    r = subprocess.run(  # noqa: ASYNC221
        chamadas[0],
        env={**os.environ, "PYTHONPATH": str(tmp_path)},
        capture_output=True,
        text=True,
        timeout=30,
        check=True,
    )
    consultas, duracao, alvo = r.stdout.split()
    assert (consultas, alvo) == ("20", "True")
    assert float(duracao) >= 19 / CONSULTAS_POR_SEGUNDO * 0.9
