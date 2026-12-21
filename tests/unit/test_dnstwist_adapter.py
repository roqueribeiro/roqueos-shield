"""dnstwist: o vetor de typosquatting do perfil Exposição.

Até a 0.7.23 todo scan de Exposição falhava em 5 s com "dnstwist terminou com status
failed": a imagem levava o dnstwist sem o `ppdeep`, a flag `--ssdeep` fazia ele sair
com código 2 ("missing ssdeep library"), e o adapter lia o stderr e o jogava fora. Os
testes abaixo seguram as três pontas: o motivo chega à tela, a flag é a atual, e o
próprio domínio do alvo não vira "typosquat".
"""

from __future__ import annotations

from pathlib import Path

import pytest

from orchestrator.adapters.base import ScanIntegrityError
from orchestrator.adapters.dnstwist_adapter import DnstwistAdapter
from orchestrator.domain.schemas import (
    AssetType,
    RawResults,
    ScanHandle,
    ScanStatus,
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


def test_dnstwist_imagem_leva_as_dependencias_do_osint() -> None:
    """Catraca da imagem: ppdeep instalado, e o httpx da ProjectDiscovery na frente
    do script homônimo que o pacote Python `httpx` põe em /usr/local/bin."""
    df = (RAIZ / "docker/images/orchestrator/Dockerfile").read_text(encoding="utf-8")
    assert "ppdeep==" in df
    assert 'ENV PATH="/opt/projectdiscovery/bin:${PATH}"' in df
    assert 'test "$(command -v httpx)" = /opt/projectdiscovery/bin/httpx' in df
