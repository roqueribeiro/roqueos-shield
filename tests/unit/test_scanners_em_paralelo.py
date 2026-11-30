"""Scanners de um scan rodam juntos, com teto, sem perder a cobertura nem a ordem.

Em série, um scan de REPO somava cinco scanners com teto de 1800 s cada contra o
job_timeout de 3600 s do arq. Estes testes provam: o teto (`SCAN_ADAPTER_CONCURRENCY`)
segura quantos rodam de uma vez; um scanner que falha vai para `scanners_skipped` sem
derrubar os outros; o resultado sai na ordem pedida, não na de chegada; e a fase que
a tela vê só anda para a frente.
"""

from __future__ import annotations

import asyncio
import uuid
from typing import Any
from unittest.mock import AsyncMock, patch

import pytest

from orchestrator.domain.schemas import (
    AssetType,
    Confidence,
    Finding,
    RawResults,
    ScanHandle,
    ScanStatus,
    Severity,
    Target,
)
from orchestrator.jobs import pipelines


def _alvo() -> Target:
    return Target(asset_type=AssetType.REPO, value="https://example.com/r.git")


class _Medidor:
    def __init__(self) -> None:
        self.agora = 0
        self.pico = 0


class _Falso:
    def __init__(
        self,
        name: str,
        medidor: _Medidor,
        *,
        demora: float = 0.05,
        falha: BaseException | None = None,
    ) -> None:
        self.name = name
        self.medidor = medidor
        self.demora = demora
        self.falha = falha

    async def health(self) -> bool:
        return True

    async def start_scan(self, target: Target, options: dict[str, Any]) -> ScanHandle:
        return ScanHandle(adapter=self.name, native_id=self.name)

    async def poll(self, handle: ScanHandle) -> ScanStatus:
        return ScanStatus.DONE

    async def fetch_results(self, handle: ScanHandle) -> RawResults:
        self.medidor.agora += 1
        self.medidor.pico = max(self.medidor.pico, self.medidor.agora)
        try:
            await asyncio.sleep(self.demora)
        finally:
            self.medidor.agora -= 1
        if self.falha is not None:
            raise self.falha
        return RawResults(adapter=self.name, payload=self.name)

    async def normalize(self, raw: RawResults) -> list[Finding]:
        return [
            Finding(
                scan_id=uuid.uuid4(),
                target=_alvo(),
                source_tool=self.name,
                source_rule_id=f"{self.name}-r1",
                title=f"achado do {self.name}",
                description="achado de teste",
                severity=Severity.LOW,
                confidence=Confidence.FIRM,
            )
        ]


@pytest.fixture
def isolado(tmp_path: Any) -> Any:
    fases: list[str] = []
    ps = [
        patch.object(pipelines, "_ensure_scan_row", new=AsyncMock()),
        patch.object(pipelines, "_update_phase", new=AsyncMock()),
        patch.object(pipelines, "_persist_findings", new=AsyncMock()),
        patch.object(pipelines, "emit_phase", new=lambda _sid, f, *_a: fases.append(f)),
        patch.object(pipelines, "render_html"),
        patch.object(pipelines.settings, "REPORTS_DIR", tmp_path),
    ]
    for p in ps:
        p.start()
    yield fases
    for p in ps:
        p.stop()


async def _rodar(adapters: list[Any], teto: int) -> Any:
    with patch.object(pipelines.settings, "SCAN_ADAPTER_CONCURRENCY", teto):
        return await pipelines.run_scan(_alvo(), adapters=adapters, skip_ai=True)


async def test_scanners_rodam_juntos_ate_o_teto(isolado: Any) -> None:
    m = _Medidor()
    nomes = ["semgrep", "gitleaks", "trufflehog", "trivy", "checkov"]
    r = await _rodar([_Falso(n, m) for n in nomes], teto=3)

    assert m.pico == 3
    assert r.scanners_ran == nomes
    assert r.coverage_is_complete


async def test_teto_um_volta_a_rodar_em_serie(isolado: Any) -> None:
    m = _Medidor()
    await _rodar([_Falso(n, m) for n in ("a", "b", "c")], teto=1)
    assert m.pico == 1


async def test_scanner_que_falha_nao_derruba_os_outros(isolado: Any) -> None:
    m = _Medidor()
    adapters = [
        _Falso("semgrep", m),
        _Falso("gitleaks", m, falha=pipelines.AdapterUnavailableError("clone falhou")),
        _Falso("trivy", m, falha=RuntimeError("binário estourou")),
        _Falso("checkov", m),
    ]
    r = await _rodar(adapters, teto=3)

    assert r.scanners_ran == ["semgrep", "checkov"]
    assert set(r.scanners_skipped) == {"gitleaks", "trivy"}
    assert "clone falhou" in r.scanners_skipped["gitleaks"]
    assert "binário estourou" in r.scanners_skipped["trivy"]
    assert not r.coverage_is_complete
    assert sorted(f.source_tool for f in r.findings) == ["checkov", "semgrep"]


async def test_resultado_sai_na_ordem_pedida_e_nao_na_de_chegada(isolado: Any) -> None:
    m = _Medidor()
    # o primeiro da lista é o mais lento: termina por último
    adapters = [_Falso("lento", m, demora=0.2), _Falso("rapido", m, demora=0.01)]
    r = await _rodar(adapters, teto=2)

    assert r.scanners_ran == ["lento", "rapido"]
    assert [f.source_tool for f in r.findings] == ["lento", "rapido"]


async def test_fase_so_anda_para_a_frente(isolado: Any) -> None:
    fases: list[str] = isolado
    m = _Medidor()
    ordem = ["lento", "medio", "rapido"]
    adapters = [
        _Falso("lento", m, demora=0.2),
        _Falso("medio", m, demora=0.1),
        _Falso("rapido", m, demora=0.01),
    ]
    await _rodar(adapters, teto=3)

    dos_scanners = [f.removesuffix("_running") for f in fases if f.endswith("_running")]
    # "lento" segura a fase até terminar; quem terminou antes dele nunca aparece como
    # atual depois, e nenhum scanner volta a ser a fase depois de outro mais adiante
    assert dos_scanners[0] == "lento"
    indices = [ordem.index(n) for n in dos_scanners]
    assert indices == sorted(indices)
