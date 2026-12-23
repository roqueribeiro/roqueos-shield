"""Contratos defensivos da revisão dos alertas médios do build 9."""

import json
import stat
from pathlib import Path

import pytest
from pydantic import ValidationError

from orchestrator.api.routers.exposure import ExposureIn
from orchestrator.cliente import api
from orchestrator.main import app
from orchestrator.reporting.renderer import _env
from orchestrator.standalone.segredos import garantir


def test_config_atomica(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path))
    arq = api.arquivo_de_config()
    arq.parent.mkdir()
    destino = tmp_path / "anterior"
    destino.write_text("original")
    arq.with_suffix(".tmp").symlink_to(destino)
    cfg = api.Config("https://example.org", "fixture")
    api.salvar(cfg)
    assert api.carregar({}) == cfg
    assert destino.read_text() == "original"
    assert stat.S_IMODE(arq.stat().st_mode) == 0o600
    assert stat.S_IMODE(arq.parent.stat().st_mode) == 0o700

    def falhar(*args: object, **kwargs: object) -> None:
        raise OSError("falha de escrita")

    monkeypatch.setattr(json, "dump", falhar)
    with pytest.raises(OSError):
        api.salvar(cfg)
    assert api.carregar({}) == cfg
    assert len(list(arq.parent.iterdir())) == 2


def test_segredos_recusam_links(tmp_path: Path) -> None:
    pasta = tmp_path / "s"
    outro = tmp_path / "outro"
    outro.mkdir()
    pasta.symlink_to(outro)
    with pytest.raises(OSError):
        garantir(pasta, {})
    assert not list(outro.iterdir())
    pasta.unlink()
    pasta.mkdir()
    arquivo = outro / "arquivo"
    arquivo.write_text("original")
    (pasta / "APP_TOKEN").symlink_to(arquivo)
    with pytest.raises(OSError):
        garantir(pasta, {})
    assert arquivo.read_text() == "original"


@pytest.mark.parametrize(
    "url",
    [
        "http://example.org",
        "http://localhost.example.org",
        "http://localhost@example.org",
        "ftp://localhost",
        "https://",
    ],
)
def test_sem_token_em_http_remoto(url: str) -> None:
    with pytest.raises(api.SemConfig):
        api.Config(url, "fixture")


@pytest.mark.parametrize(
    "url", ["http://[::1]", "http://127.0.0.1", "http://localhost", "https://example.org"]
)
def test_endereco_valido(url: str) -> None:
    assert api.Config(url, "fixture").servidor == url


@pytest.mark.parametrize("campo", ["domains", "dorks", "github_orgs"])
def test_limite_de_listas(campo: str) -> None:
    ExposureIn.model_validate({"company_name": "fixture", campo: ["item"] * 100})
    with pytest.raises(ValidationError):
        ExposureIn.model_validate({"company_name": "fixture", campo: ["item"] * 101})


def test_openapi_seguranca() -> None:
    schema = app.openapi()
    assert schema["security"] == [{"ApiToken": []}, {"Sessao": []}]
    assert schema["paths"]["/health"]["get"]["security"] == []
    assert schema["paths"]["/health/full"]["get"]["security"] == schema["security"]
    assert _env.autoescape is True
    assert _env.from_string("{{ value }}").render(value="<b>") == "&lt;b&gt;"
