"""dnstwist: o vetor de typosquatting do perfil Exposição.

Até a 0.7.23 todo scan de Exposição falhava em 5 s com "dnstwist terminou com status
failed": a imagem levava o dnstwist sem o `ppdeep`, a flag `--ssdeep` fazia ele sair
com código 2 ("missing ssdeep library"), e o adapter lia o stderr e o jogava fora. Os
testes abaixo seguram as três pontas: o motivo chega à tela, a flag é a atual, e o
próprio domínio do alvo não vira "typosquat".
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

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
    ad = DnstwistAdapter(bin_path="dnstwist")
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
    ad = DnstwistAdapter(bin_path="dnstwist")
    h = await ad.start_scan(Target(asset_type=AssetType.DOMAIN, value="exemplo.com.br"), {})
    try:
        assert await _ate_terminar(ad, h) == ScanStatus.DONE
        argv = list(chamadas[0])
        assert "--ssdeep" not in argv
        assert argv[argv.index("--lsh") + 1] == "ssdeep"
        # Sem teto, a rajada de DNS satura o resolvedor da rede do cliente.
        assert int(argv[argv.index("--threads") + 1]) <= 4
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
    achados = await DnstwistAdapter(bin_path="dnstwist").normalize(raw)
    assert [f.target.value for f in achados] == ["exemp1o.com.br"]


_ALVO = {"domain": "exemplo.com.br", "fuzzer": "*original", "dns_a": ["1.2.3.4"]}


async def _resultado(ad: DnstwistAdapter, tmp_path: Path, itens: list[dict]) -> RawResults:
    saida = tmp_path / "out.json"
    saida.write_text(json.dumps(itens), encoding="utf-8")
    ad._outs["x"] = saida  # noqa: SLF001
    return await ad.fetch_results(ScanHandle(adapter="dnstwist", native_id="x"))


async def test_dnstwist_servfail_vira_lacuna_e_nao_typosquat(tmp_path: Path) -> None:
    """O dnstwist conta `!ServFail` como registrado: era um achado de domínio inexistente."""
    ad = DnstwistAdapter(bin_path="dnstwist")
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
    raw = await _resultado(DnstwistAdapter(bin_path="dnstwist"), tmp_path, itens)
    assert any("nem o próprio domínio do alvo" in g for g in raw.coverage_gaps)


async def test_dnstwist_dns_saudavel_e_zero_achado_sem_lacuna(tmp_path: Path) -> None:
    ad = DnstwistAdapter(bin_path="dnstwist")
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
    ad = DnstwistAdapter(bin_path="dnstwist")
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
