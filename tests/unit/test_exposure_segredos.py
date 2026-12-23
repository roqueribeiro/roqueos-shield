"""No perfil Exposição, gitleaks e trufflehog sempre têm desfecho declarado.

Sem `GITHUB_TOKEN` os dois sumiam do relatório: pedidos no scan, nem rodados nem pulados
(scan de roqueos.com em 22/12/2026).
"""

from __future__ import annotations

from pathlib import Path
from typing import Any
from uuid import uuid4

import pytest

from orchestrator.adapters.base import coverage_gap_finding
from orchestrator.domain.schemas import (
    AssetType,
    Confidence,
    Finding,
    Severity,
    Target,
)
from orchestrator.jobs import exposure
from orchestrator.jobs.pipelines import SCANNERS_EXPOSURE, ScanResult

SEGREDOS = ("gitleaks", "trufflehog")
R1, R2, R3 = (f"https://github.com/x/r{i}" for i in (1, 2, 3))


def _match(repo: str) -> Finding:
    return Finding(
        scan_id=uuid4(),
        target=Target(asset_type=AssetType.REPO, value=repo),
        source_tool="github_exposure",
        source_rule_id="dork-x",
        title="match",
        description="match",
        severity=Severity.LOW,
        confidence=Confidence.TENTATIVE,
    )


@pytest.fixture
def osint(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> Any:
    """Roda o pipeline com adapters de mentira. `varridos` guarda (scanner, repo)."""
    varridos: list[tuple[str, str]] = []

    async def rodar(
        github: list[Finding] | Exception | None,
        *,
        dorks: tuple[str, ...] = ("d",),
        quebra: tuple[str, str] | None = None,
        sem_binario: str | None = None,
        teto: int = 5,
    ) -> tuple[ScanResult, list[tuple[str, str]]]:
        def fabrica(nome: str) -> Any:
            class _Fake:
                name = nome
                motivo_indisponivel = "o GitHub recusou o GITHUB_TOKEN (inválido ou vencido)"

                async def health(self) -> bool:
                    if nome == "github_exposure":
                        return github is not None
                    return nome != sem_binario

            return _Fake

        for classe, nome in (
            ("GitHubExposureAdapter", "github_exposure"),
            ("GitleaksAdapter", "gitleaks"),
            ("TrufflehogAdapter", "trufflehog"),
            ("DnstwistAdapter", "dnstwist"),
            ("ShodanAdapter", "shodan"),
            ("SubdomainTakeoverAdapter", "subdomain_takeover"),
        ):
            monkeypatch.setattr(exposure, classe, fabrica(nome))

        async def _run(adapter: Any, target: Target, **_: Any) -> list[Finding]:
            if adapter.name == "github_exposure":
                if isinstance(github, Exception):
                    raise github
                return list(github or [])
            if adapter.name in SEGREDOS:
                varridos.append((adapter.name, target.value))
                if quebra == (adapter.name, target.value):
                    raise RuntimeError("clone falhou")
            return []

        async def _nada(*_: Any, **__: Any) -> None:
            return None

        monkeypatch.setattr(exposure, "_run_adapter", _run)
        monkeypatch.setattr(exposure, "_ensure_scan_row", _nada)
        monkeypatch.setattr(exposure, "_persist_findings", _nada)
        monkeypatch.setattr(exposure.settings, "REPORTS_DIR", tmp_path)
        r = await exposure.run_exposure_scan(
            company_name="Banco Teste",
            domains=["banco.test"],
            github_orgs=[],
            dorks=list(dorks),
            skip_ai=True,
            deep_secrets_in_top_repos=teto,
        )
        # A invariante de todos os casos: todo scanner pedido em UMA das duas listas.
        assert sorted([*r.scanners_ran, *r.scanners_skipped]) == sorted(SCANNERS_EXPOSURE)
        return r, varridos

    return rodar


@pytest.mark.parametrize(
    ("github", "dorks"),
    [(None, ("d",)), ([], ()), (RuntimeError("API fora"), ("d",))],
    ids=["sem-token", "sem-dork", "excecao"],
)
async def test_github_nao_rodou_declara_os_dois_pulados(
    osint: Any, github: Any, dorks: tuple[str, ...]
) -> None:
    r, varridos = await osint(github, dorks=dorks)
    for s in SEGREDOS:
        assert "github_exposure não rodou" in r.scanners_skipped[s]
    assert varridos == []


async def test_o_motivo_do_github_chega_ao_relatorio(osint: Any) -> None:
    """Token vencido saía como "GITHUB_TOKEN ausente" e mandava configurar o que já existia."""
    r, _ = await osint(None)
    assert "recusou o GITHUB_TOKEN" in r.scanners_skipped["github_exposure"]
    assert "ausente" not in r.scanners_skipped["github_exposure"]


async def test_zero_repositorios_informa_sem_reduzir_a_cobertura(osint: Any) -> None:
    r, varridos = await osint([])
    assert r.coverage_is_complete
    assert varridos == []
    aviso = [f for f in r.findings if f.source_rule_id == "github_exposure-sem-repositorio"]
    assert len(aviso) == 1
    assert aviso[0].severity is Severity.INFO


async def test_com_repositorios_varre_cada_um_uma_vez(osint: Any) -> None:
    r, varridos = await osint([_match(R1), _match(R1), _match(R2)])
    assert varridos == [(s, repo) for s in SEGREDOS for repo in (R1, R2)]
    assert r.coverage_is_complete
    assert not [f for f in r.findings if f.severity is Severity.INFO]


async def test_lacuna_do_github_nao_vira_repositorio(osint: Any) -> None:
    lacuna = coverage_gap_finding(
        adapter="github_exposure",
        gaps=["rate limit"],
        scan_id=uuid4(),
        target=Target(asset_type=AssetType.DOMAIN, value="Banco Teste"),
    )
    _, varridos = await osint([_match(R1), lacuna])
    assert {repo for _, repo in varridos} == {R1}


async def test_falha_em_um_repo_fica_so_em_pulado_e_diz_a_parte(osint: Any) -> None:
    r, _ = await osint([_match(R1), _match(R2)], quebra=("gitleaks", R1))
    motivo = r.scanners_skipped["gitleaks"]
    assert "varreu 1 de 2" in motivo
    assert R1 in motivo
    assert "gitleaks" not in r.scanners_ran
    assert "trufflehog" in r.scanners_ran


async def test_binario_ausente_e_pulado(osint: Any) -> None:
    r, _ = await osint([_match(R1)], sem_binario="trufflehog")
    assert "binário ausente" in r.scanners_skipped["trufflehog"]
    assert "gitleaks" in r.scanners_ran


async def test_repositorios_alem_do_teto_viram_lacuna(osint: Any) -> None:
    r, varridos = await osint([_match(R1), _match(R2), _match(R3)], teto=2)
    assert {repo for _, repo in varridos} == {R1, R2}
    lacuna = [f for f in r.findings if f.source_rule_id == "segredos-nos-repos-coverage-gap"]
    assert len(lacuna) == 1
    assert R3 in lacuna[0].description


async def test_varredura_desligada_e_pulada(osint: Any) -> None:
    r, _ = await osint([_match(R1)], teto=0)
    for s in SEGREDOS:
        assert "varredura desligada" in r.scanners_skipped[s]
