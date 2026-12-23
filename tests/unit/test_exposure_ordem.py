"""A ordem da Exposição e o que o Shodan declara.

Em 23/12/2026 dois scans de roqueos.com saíram sem Shodan, sem subdomínios e sem triagem: o
dnstwist rodava no meio e derrubava o DNS de quem vinha depois.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any
from uuid import uuid4

import pytest

from orchestrator.adapters.base import ScanIntegrityError
from orchestrator.adapters.shodan_adapter import ShodanAdapter
from orchestrator.domain.schemas import AssetType, Confidence, Finding, Severity, Target
from orchestrator.jobs import exposure
from orchestrator.jobs.pipelines import SCANNERS_EXPOSURE, ScanResult

ADAPTERS = {
    "GitHubExposureAdapter": "github_exposure",
    "GitleaksAdapter": "gitleaks",
    "TrufflehogAdapter": "trufflehog",
    "DnstwistAdapter": "dnstwist",
    "ShodanAdapter": "shodan",
    "SubdomainTakeoverAdapter": "subdomain_takeover",
}


@pytest.fixture
def exposicao(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> Any:
    """Roda o pipeline de mentira e devolve (resultado, passos, buscas no Shodan)."""

    async def rodar(
        *, empresa: str = "banco.test", shodan_fora: str = ""
    ) -> tuple[ScanResult, list[Any], list[str]]:
        passos: list[Any] = []
        buscas: list[str] = []

        def fabrica(nome: str) -> Any:
            class _Fake:
                name = nome
                motivo_indisponivel = shodan_fora

                async def health(self) -> bool:
                    return not (nome == "shodan" and shodan_fora)

            return _Fake

        for classe, nome in ADAPTERS.items():
            monkeypatch.setattr(exposure, classe, fabrica(nome))

        async def _run(adapter: Any, target: Target, *, options: dict[str, Any]) -> list[Finding]:
            passos.append(adapter.name)
            if adapter.name == "shodan":
                buscas.append(options["query"])
            return [
                Finding(
                    scan_id=uuid4(),
                    target=target,
                    source_tool=adapter.name,
                    source_rule_id="r",
                    title="t",
                    description="d",
                    severity=Severity.LOW,
                    confidence=Confidence.FIRM,
                )
            ]

        async def _triagem(findings: list[Finding], **_: Any) -> list[Finding]:
            passos.append(("ia", {f.source_tool for f in findings}))
            return findings

        async def _nada(*_: Any, **__: Any) -> None:
            return None

        monkeypatch.setattr(exposure, "_run_adapter", _run)
        monkeypatch.setattr(exposure, "triage_batch", _triagem)
        monkeypatch.setattr(exposure, "_ensure_scan_row", _nada)
        monkeypatch.setattr(exposure, "_persist_findings", _nada)
        monkeypatch.setattr(exposure.settings, "REPORTS_DIR", tmp_path)
        r = await exposure.run_exposure_scan(
            company_name=empresa, domains=["banco.test"], github_orgs=[], dorks=["d"]
        )
        assert sorted([*r.scanners_ran, *r.scanners_skipped]) == sorted(SCANNERS_EXPOSURE)
        return r, passos, buscas

    return rodar


async def test_dnstwist_roda_por_ultimo_e_o_achado_dele_tambem_e_triado(exposicao: Any) -> None:
    _, passos, _ = await exposicao()
    i = passos.index("dnstwist")
    antes, depois = passos[:i], passos[i + 1 :]
    assert {"shodan", "subdomain_takeover"} <= {p for p in antes if isinstance(p, str)}
    assert [p[0] for p in antes if isinstance(p, tuple)] == ["ia"]
    assert "dnstwist" not in antes[-1][1]
    assert depois == [("ia", {"dnstwist"})]


@pytest.mark.parametrize(
    ("empresa", "esperado"),
    [
        ("banco.test", ["hostname:banco.test"]),
        ("Banco Teste", ["hostname:banco.test", 'org:"Banco Teste"']),
    ],
)
async def test_shodan_procura_dominio_por_hostname(
    exposicao: Any, empresa: str, esperado: list[str]
) -> None:
    """`org:"dominio"` dá zero para qualquer alvo: `org` é o dono da rede."""
    _, _, buscas = await exposicao(empresa=empresa)
    assert buscas == esperado


async def test_shodan_pulado_leva_o_motivo_do_adapter(exposicao: Any) -> None:
    r, _, _ = await exposicao(shodan_fora="o Shodan não respondeu (APIError)")
    assert r.scanners_skipped["shodan"].startswith("o Shodan não respondeu (APIError)")


def _api(monkeypatch: pytest.MonkeyPatch, *, info: str = "", busca: str = "") -> None:
    class _Fake:
        def __init__(self, *_: Any) -> None: ...

        def info(self) -> dict[str, Any]:
            if info:
                raise RuntimeError(info)
            return {"plan": "oss"}

        def search(self, *_: Any, **__: Any) -> dict[str, Any]:
            raise RuntimeError(busca)

    monkeypatch.setitem(__import__("sys").modules, "shodan", type("M", (), {"Shodan": _Fake}))


@pytest.mark.parametrize(
    ("chave", "erro", "motivo"),
    [
        ("", "", "SHODAN_API_KEY ausente"),
        ("k", "Invalid API key", "recusou"),
        ("k", "Access denied (403 Forbidden)", "recusou"),
        ("k", "Unable to connect to Shodan", "não respondeu"),
    ],
)
async def test_shodan_health_diz_por_que_nao(
    monkeypatch: pytest.MonkeyPatch, chave: str, erro: str, motivo: str
) -> None:
    monkeypatch.delenv("SHODAN_API_KEY", raising=False)
    _api(monkeypatch, info=erro)
    ad = ShodanAdapter(api_key=chave)
    assert await ad.health() is False
    assert motivo in ad.motivo_indisponivel


async def test_shodan_plano_sem_busca_nao_culpa_a_chave(monkeypatch: pytest.MonkeyPatch) -> None:
    _api(monkeypatch, busca="Access denied (403 Forbidden)")
    ad = ShodanAdapter(api_key="k")
    assert await ad.health() is True
    assert ad.motivo_indisponivel == ""
    with pytest.raises(ScanIntegrityError, match="plano dela não inclui busca"):
        await ad.start_scan(Target(asset_type=AssetType.DOMAIN, value="banco.test"), {})
