"""Verifica o lock e o efeito do wcmatch corrigido nos filtros de caminhos do Semgrep."""

import asyncio
import tomllib
from importlib.metadata import version
from pathlib import Path

from packaging.version import Version

from orchestrator.adapters.semgrep_adapter import SemgrepAdapter
from orchestrator.domain.schemas import AssetType, ScanStatus, Target

RAIZ = Path(__file__).resolve().parents[2]


def test_versoes_de_seguranca_no_lock_e_no_ambiente_dev() -> None:
    lock = tomllib.loads((RAIZ / "uv.lock").read_text(encoding="utf-8"))
    pacotes = {p["name"]: p["version"] for p in lock["package"]}
    for nome, piso in {
        "opentelemetry-api": "1.45.2",
        "mcp": "1.30.0",
        "wcmatch": "11.2",
        "semgrep": "1.190.0",
    }.items():
        assert Version(pacotes[nome]) >= Version(piso), nome
        assert Version(version(nome)) >= Version(piso), nome


async def test_semgrep_preserva_inclusoes_e_exclusoes_de_paths(tmp_path: Path) -> None:
    pasta = tmp_path / "projeto"
    esperados = {"src/a.py", "src/.oculto/c.py", "src/sub/b.py"}
    for nome in esperados | {"src/sub/fora.py", "outra/d.py"}:
        arquivo = pasta / nome
        arquivo.parent.mkdir(parents=True, exist_ok=True)
        arquivo.write_text("print(123)\n", encoding="utf-8")

    regra = tmp_path / "regra.yml"
    regra.write_text(
        """rules:
  - id: teste-de-caminhos
    pattern: print(...)
    message: exemplo
    languages: [python]
    severity: WARNING
    paths:
      include: ['src/**/*.py']
      exclude: ['**/fora.py']
""",
        encoding="utf-8",
    )

    adapter = SemgrepAdapter()
    alvo = Target(asset_type=AssetType.REPO, value=str(pasta))
    handle = await adapter.start_scan(alvo, {"config": str(regra)})
    try:
        for _ in range(120):
            status = await adapter.poll(handle)
            if status != ScanStatus.RUNNING:
                break
            await asyncio.sleep(0.5)
        assert status == ScanStatus.DONE
        saida = await adapter.fetch_results(handle)
        caminhos = {Path(item["path"]) for item in saida.payload["results"]}
        assert {p.relative_to(pasta).as_posix() for p in caminhos} == esperados
    finally:
        await adapter.cleanup(handle)
