"""Catraca das exceções do SAST da esteira (`.roqueos-shield/excecoes.yml`).

Cada exceção exige um caminho literal e o conteúdo revisado. A proteção
do gabarito impede que IaC real seja incluída no projeto por engano.
"""

from __future__ import annotations

import hashlib
import re
import subprocess
from pathlib import Path

import yaml

RAIZ = Path(__file__).resolve().parents[2]
GABARITO = "tests/regua/repo_sintetico/iac/"
EXCECOES: list[dict[str, object]] = yaml.safe_load(
    (RAIZ / ".roqueos-shield/excecoes.yml").read_text(encoding="utf-8")
)


def _arquivos() -> list[str]:
    ignorar = {".git", ".venv", "node_modules", "dist", ".quasar"}
    r = subprocess.run(
        ["git", "-C", str(RAIZ), "ls-files", "-co", "--exclude-standard"],
        capture_output=True,
        text=True,
        check=False,
    )
    if r.returncode == 0 and r.stdout:
        return [a for a in r.stdout.splitlines() if (RAIZ / a).is_file()]
    return [
        str(p.relative_to(RAIZ))
        for p in RAIZ.rglob("*")
        if p.is_file() and not ignorar & set(p.relative_to(RAIZ).parts)
    ]


FORA_DO_GABARITO = [a for a in _arquivos() if not a.startswith(GABARITO)]


def test_toda_excecao_tem_regra_motivo_e_validade() -> None:
    assert EXCECOES
    for e in EXCECOES:
        assert e.get("regra") and e.get("motivo"), e
        assert re.fullmatch(r"\d{4}-\d\d-\d\d", str(e.get("validade"))), e


def test_excecao_exige_arquivo_e_iac_so_no_gabarito() -> None:
    for e in EXCECOES:
        assert e.get("arquivo"), e
        if re.fullmatch(r"(AWS|KSV|DS)-\d{4}", str(e["regra"])):
            assert str(e["arquivo"]).startswith(GABARITO)


def test_excecao_aponta_para_arquivo_exato_que_existe() -> None:
    for e in EXCECOES:
        if arquivo := e.get("arquivo"):
            assert (RAIZ / str(arquivo)).is_file(), f"{arquivo} não existe: apague a exceção"


def test_iac_so_existe_no_gabarito() -> None:
    iac = [a for a in FORA_DO_GABARITO if a.endswith((".tf", ".tf.json", ".tfvars", ".hcl"))]
    for a in FORA_DO_GABARITO:
        if a.endswith((".yml", ".yaml")):
            texto = (RAIZ / a).read_text(encoding="utf-8")
            if re.search(r"""^[ \t]*["']?(kind|AWSTemplateFormatVersion)["']?\s*:""", texto, re.M):
                iac.append(a)
    assert iac == [], "IaC de verdade: as exceções AWS/KSV sem `arquivo` a esconderiam"


def test_dockerfile_de_verdade_nao_termina_como_root() -> None:
    dockerfiles = [a for a in FORA_DO_GABARITO if "Dockerfile" in Path(a).name]
    assert dockerfiles
    for a in dockerfiles:
        usuarios = re.findall(r"^USER\s+(\S+)", (RAIZ / a).read_text(encoding="utf-8"), re.M)
        assert usuarios and usuarios[-1].split(":")[0] not in ("root", "0"), a


def test_excecoes_vinculadas_ao_conteudo_revisado() -> None:
    vistos = set()
    for e in EXCECOES:
        nome = str(e["arquivo"])
        par = (str(e["regra"]), nome)
        assert par not in vistos, par
        vistos.add(par)
        assert not re.search(r"[*?\[\]]", nome)
        caminho = RAIZ / nome
        assert caminho.resolve().relative_to(RAIZ).as_posix() == nome
        assert hashlib.sha256(caminho.read_bytes()).hexdigest() == e["digest"], (
            f"{nome} mudou, revise a exceção {par[0]}"
        )
