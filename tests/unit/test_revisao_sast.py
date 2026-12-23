"""Contrato das exceções revisadas no SAST do Shield."""

from pathlib import Path
from uuid import uuid4

import pytest

from orchestrator.adapters.trivy_adapter import TrivyAdapter
from orchestrator.domain.codigo import ambiente_git_isolado, fotografar_em_git
from orchestrator.domain.schemas import RawResults
from orchestrator.persistence.models import FindingRow
from orchestrator.reporting.exporters.ai_bundle import _finding_to_vuln
from scripts.regua import montar_repo


def test_git_temporario_sem_configuracao_do_host(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    externo = tmp_path / "externo"
    externo.mkdir()
    for key in ("GIT_DIR", "GIT_TEMPLATE_DIR", "GIT_CONFIG_GLOBAL", "APP_TOKEN"):
        monkeypatch.setenv(key, str(externo))
    assert str(externo) not in ambiente_git_isolado().values()
    envio = tmp_path / "envio"
    envio.mkdir()
    (envio / "README").write_text("ok")
    fotografar_em_git(envio)
    montar_repo(tmp_path / "fixture")
    assert not list(externo.iterdir())
    for pasta in (envio, tmp_path / "fixture"):
        assert (pasta / ".git" / "HEAD").is_file()


@pytest.mark.parametrize("classe", ["config", "os-pkgs"])
async def test_trivy_distingue_arquivo_de_camada(classe: str) -> None:
    nome = "infra/docker/Dockerfile"
    dado = {"ID": "DS-0002", "Severity": "HIGH", "Title": "config"}
    raw = RawResults(
        adapter="trivy",
        payload={"Results": [{"Target": nome, "Class": classe, "Misconfigurations": [dado]}]},
    )
    (achado,) = await TrivyAdapter().normalize(raw)
    linha = FindingRow(
        scan_id=uuid4(),
        target_id=uuid4(),
        **achado.model_dump(
            include={"deduped_key", "source_tool", "source_rule_id", "title", "severity"}
        ),
        payload=achado.model_dump(mode="json"),
    )
    local = _finding_to_vuln(linha)["instances"][0]["location"]
    if classe == "config":
        assert local["path"] == nome
        assert local["kind"] == "repo_path"
    else:
        assert local["image"] == nome
        assert "path" not in local
