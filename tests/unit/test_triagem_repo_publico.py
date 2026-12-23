"""A triagem sabe de que repositório veio o segredo e se ele é público.

No scan de roqueos.com de 23/12/2026 a IA deixou em `medium` a chave que assina login do
NocoDB e escreveu "sobe para high se o repositório for público". Ele era: o achado só levava
`arquivo:linha`.
"""

from __future__ import annotations

import json
from pathlib import Path
from types import SimpleNamespace
from typing import Any
from uuid import uuid4

import pytest

from orchestrator.adapters.github_exposure_adapter import GitHubExposureAdapter
from orchestrator.ai import analyzer
from orchestrator.domain.schemas import AssetType, Confidence, Finding, Severity, Target
from orchestrator.jobs import exposure

ABERTO, FECHADO = "https://github.com/x/aberto", "https://github.com/x/fechado"
VALOR = "Apps/Nocodb/docker-compose.yml:9"


def _segredo() -> Finding:
    return Finding(
        scan_id=uuid4(),
        target=Target(asset_type=AssetType.REPO, value=VALOR),
        source_tool="gitleaks",
        source_rule_id="generic-api-key",
        title="Secret detectado",
        description="d",
        severity=Severity.HIGH,
        confidence=Confidence.TENTATIVE,
    )


async def _busca(monkeypatch: pytest.MonkeyPatch) -> list[Finding]:
    """O github_exposure de verdade, com a resposta da API trocada."""

    def item(url: str, *, privado: bool) -> Any:
        repo = SimpleNamespace(full_name=url[19:], html_url=url, private=privado)
        return SimpleNamespace(repository=repo, path="a.yml", html_url=f"{url}/a.yml", sha="1")

    gh = SimpleNamespace(
        search_code=lambda _: [item(ABERTO, privado=False), item(FECHADO, privado=True)]
    )
    adapter = GitHubExposureAdapter()
    monkeypatch.setattr(adapter, "_gh", lambda: gh)
    handle = await adapter.start_scan(
        Target(asset_type=AssetType.DOMAIN, value="banco.test"), {"dorks": ["d"]}
    )
    return await adapter.normalize(await adapter.fetch_results(handle))


async def test_a_visibilidade_e_a_que_o_github_respondeu(monkeypatch: pytest.MonkeyPatch) -> None:
    aberto, fechado = await _busca(monkeypatch)
    assert (aberto.target.public, fechado.target.public) == (True, False)
    assert aberto.description.startswith("Repo público x/aberto ")
    assert fechado.description.startswith("Repo privado x/fechado ")


async def test_a_ia_recebe_o_repositorio_e_a_visibilidade_do_segredo(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    achados = await _busca(monkeypatch)
    enviados: list[dict[str, Any]] = []

    class _Pronto:
        motivo_indisponivel = ""

        def __init__(self, nome: str) -> None:
            self.name = nome

        async def health(self) -> bool:
            return self.name in {"github_exposure", "gitleaks"}

    for classe, nome in {
        "GitHubExposureAdapter": "github_exposure",
        "GitleaksAdapter": "gitleaks",
        "TrufflehogAdapter": "trufflehog",
        "DnstwistAdapter": "dnstwist",
        "ShodanAdapter": "shodan",
        "SubdomainTakeoverAdapter": "subdomain_takeover",
    }.items():
        monkeypatch.setattr(exposure, classe, lambda nome=nome: _Pronto(nome))

    async def _run(adapter: Any, _alvo: Target, **_: Any) -> list[Finding]:
        return achados if adapter.name == "github_exposure" else [_segredo()]

    async def _modelo(mensagens: list[dict[str, str]], **_: Any) -> dict[str, Any]:
        enviados.extend(json.loads(mensagens[1]["content"].split("FINDINGS:\n")[1]))
        return {"triages": []}

    async def _nada(*_: Any, **__: Any) -> None:
        return None

    monkeypatch.setattr(exposure, "_run_adapter", _run)
    monkeypatch.setattr(exposure, "_ensure_scan_row", _nada)
    monkeypatch.setattr(exposure, "_persist_findings", _nada)
    monkeypatch.setattr(exposure.settings, "REPORTS_DIR", tmp_path)
    monkeypatch.setattr(analyzer, "complete_json", _modelo)
    monkeypatch.setattr(analyzer, "ia_tem_credencial", lambda _: True)

    r = await exposure.run_exposure_scan(
        company_name="banco.test", domains=["banco.test"], github_orgs=[], dorks=["d"]
    )

    segredos = [e["target"] for e in enviados if e["tool"] == "gitleaks"]
    assert [(s["repository"], s["public"]) for s in segredos] == [(ABERTO, True), (FECHADO, False)]
    # A identidade do achado entre scans não muda: status já assinado continua valendo.
    chaves = {f.deduped_key for f in r.findings if f.source_tool == "gitleaks"}
    assert chaves == {_segredo().deduped_key}
    assert {s["value"] for s in segredos} == {VALOR}


def test_sem_verificacao_a_visibilidade_vai_como_desconhecida() -> None:
    alvo = analyzer._finding_to_compact(_segredo())["target"]
    assert (alvo["repository"], alvo["public"]) == (None, None)
