"""Dois semgreps juntos estouravam a memória do worker, e a cobertura saía incompleta.

Medido em 26/12/2026 num worker de 2 GB com `max_jobs = 4`: 232 varreduras sozinhas, zero
falha; as 19 que perderam o semgrep tinham TODAS outra varredura ao mesmo tempo. O kernel
matava o processo (código -9) e o adapter tratava código negativo como sucesso, então a
mensagem falava em relatório que não foi escrito e escondia a causa.
"""

from __future__ import annotations

import asyncio
import json
import os
from pathlib import Path

import pytest

from orchestrator.adapters import semgrep_adapter
from orchestrator.adapters.semgrep_adapter import SemgrepAdapter
from orchestrator.domain.schemas import AssetType, ScanHandle, ScanStatus, Target

_FALSO = """#!/bin/sh
saida=""
while [ $# -gt 0 ]; do
  if [ "$1" = "--output" ]; then saida="$2"; fi
  shift
done
echo "entra $$" >> "{diario}"
{corpo}
echo "sai $$" >> "{diario}"
printf '%s' '{relatorio}' > "$saida"
"""


# Os falsos esperam um SINAL, nunca um relógio: com a máquina carregada, "dorme 0,4 s e
# torce para os três se encontrarem" falha sem haver defeito.
_ATE_ENTRAREM_3 = """n=0
while [ "$(grep -c entra "{diario}")" -lt 3 ] && [ $n -lt 300 ]; do sleep 0.05; n=$((n+1)); done"""
_ATE_LIBERAR = """n=0
while [ ! -e "{diario}.livre" ] && [ $n -lt 300 ]; do sleep 0.05; n=$((n+1)); done"""


def _semgrep_falso(tmp_path: Path, corpo: str) -> tuple[Path, Path]:
    diario = tmp_path / "diario.txt"
    relatorio = json.dumps({"results": [], "time": {"rules": ["r1"]}, "paths": {}})
    binario = tmp_path / "semgrep"
    binario.write_text(
        _FALSO.format(
            diario=diario, corpo=corpo.replace("{diario}", str(diario)), relatorio=relatorio
        ),
        encoding="utf-8",
    )
    binario.chmod(0o755)
    return binario, diario


def _codigo(tmp_path: Path) -> Target:
    pasta = tmp_path / "codigo"
    pasta.mkdir(exist_ok=True)
    (pasta / "a.py").write_text("x = 1\n", encoding="utf-8")
    return Target(asset_type=AssetType.REPO, value=str(pasta))


async def _ate_acabar(adapter: SemgrepAdapter, handle: ScanHandle) -> ScanStatus:
    async with asyncio.timeout(20):
        while True:
            estado = await adapter.poll(handle)
            if estado != ScanStatus.RUNNING:
                return estado
            await asyncio.sleep(0.02)


def _linhas(diario: Path) -> list[str]:
    return diario.read_text(encoding="utf-8").splitlines() if diario.exists() else []


def _entradas(diario: Path) -> int:
    return sum(1 for linha in _linhas(diario) if linha.startswith("entra"))


def _liberar(diario: Path) -> None:
    Path(f"{diario}.livre").touch()


async def _ate_entrar(diario: Path, quantos: int) -> None:
    async with asyncio.timeout(20):
        while True:
            if _entradas(diario) >= quantos:
                return
            await asyncio.sleep(0.02)


def _mais_juntos(diario: Path) -> int:
    dentro = maximo = 0
    for linha in diario.read_text(encoding="utf-8").splitlines():
        dentro += 1 if linha.startswith("entra") else -1
        maximo = max(maximo, dentro)
    return maximo


@pytest.mark.parametrize(("teto", "corpo"), [(1, "sleep 0.2"), (3, _ATE_ENTRAREM_3)])
async def test_o_teto_vale_entre_scans_diferentes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, teto: int, corpo: str
) -> None:
    monkeypatch.setattr(semgrep_adapter.settings, "SEMGREP_MAX_CONCURRENT", teto)
    binario, diario = _semgrep_falso(tmp_path, corpo)
    alvo = _codigo(tmp_path)
    # Cada scan do worker constrói o seu adapter: a vez não pode morar na instância.
    adapters = [SemgrepAdapter(semgrep_bin=str(binario)) for _ in range(3)]
    handles = [await a.start_scan(alvo, {"config": "x"}) for a in adapters]
    estados = [await _ate_acabar(a, h) for a, h in zip(adapters, handles, strict=True)]

    assert estados == [ScanStatus.DONE] * 3
    assert _mais_juntos(diario) == teto
    for a, h in zip(adapters, handles, strict=True):
        assert (await a.fetch_results(h)).payload["time"]["rules"] == ["r1"]
        await a.cleanup(h)


async def test_semgrep_morto_pelo_sistema_e_falha_e_nao_sucesso(tmp_path: Path) -> None:
    binario, _ = _semgrep_falso(tmp_path, "kill -9 $$")
    adapter = SemgrepAdapter(semgrep_bin=str(binario))
    handle = await adapter.start_scan(_codigo(tmp_path), {"config": "x"})

    assert await _ate_acabar(adapter, handle) == ScanStatus.FAILED
    await adapter.cleanup(handle)


async def test_cancelar_quem_esta_rodando_mata_o_processo_e_passa_a_vez(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(semgrep_adapter.settings, "SEMGREP_MAX_CONCURRENT", 1)
    # `exec` para o sinal chegar em quem demora, como no semgrep de verdade.
    lento, diario = _semgrep_falso(tmp_path, "exec sleep 30")
    alvo = _codigo(tmp_path)
    primeiro = SemgrepAdapter(semgrep_bin=str(lento))
    h1 = await primeiro.start_scan(alvo, {"config": "x"})
    await _ate_entrar(diario, 1)
    pid = int(diario.read_text(encoding="utf-8").split()[1])

    outra = tmp_path / "outra"
    outra.mkdir()
    rapido, _ = _semgrep_falso(outra, "true")
    segundo = SemgrepAdapter(semgrep_bin=str(rapido))
    h2 = await segundo.start_scan(alvo, {"config": "x"})
    await asyncio.sleep(0.2)
    assert await segundo.poll(h2) == ScanStatus.RUNNING

    await primeiro.cleanup(h1)
    with pytest.raises(ProcessLookupError):
        os.kill(pid, 0)
    assert await _ate_acabar(segundo, h2) == ScanStatus.DONE
    await segundo.cleanup(h2)


def _vivo(pid: int) -> bool:
    """Zumbi não conta: num contêiner sem init, o órfão morto continua na tabela."""
    estado = Path(f"/proc/{pid}/stat")
    if Path("/proc/self/stat").exists():
        return estado.exists() and estado.read_text().rsplit(")", 1)[1].split()[0] != "Z"
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    return True


async def test_cancelar_mata_tambem_os_processos_que_o_semgrep_abriu(tmp_path: Path) -> None:
    # O semgrep-core ignora o fim do pai; o falso ignora o SIGTERM, que é o pior caso.
    filho = """(trap '' TERM; echo "filho" >> "{diario}"; n=0
while [ $n -lt 300 ]; do sleep 0.1; n=$((n+1)); done) &
echo "pid $!" >> "{diario}"
wait"""
    binario, diario = _semgrep_falso(tmp_path, filho)
    adapter = SemgrepAdapter(semgrep_bin=str(binario))
    handle = await adapter.start_scan(_codigo(tmp_path), {"config": "x"})
    async with asyncio.timeout(20):
        while True:
            linhas = _linhas(diario)
            if "filho" in linhas and any(x.startswith("pid") for x in linhas):
                break
            await asyncio.sleep(0.02)
    pid = next(int(x.split()[1]) for x in linhas if x.startswith("pid"))
    assert _vivo(pid)

    await adapter.cleanup(handle)
    async with asyncio.timeout(5):
        while True:
            if not _vivo(pid):
                break
            await asyncio.sleep(0.02)


async def test_cancelar_quem_espera_nao_gasta_a_vez(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(semgrep_adapter.settings, "SEMGREP_MAX_CONCURRENT", 1)
    binario, diario = _semgrep_falso(tmp_path, _ATE_LIBERAR)
    alvo = _codigo(tmp_path)
    adapters = [SemgrepAdapter(semgrep_bin=str(binario)) for _ in range(3)]
    h1 = await adapters[0].start_scan(alvo, {"config": "x"})
    await _ate_entrar(diario, 1)
    h2 = await adapters[1].start_scan(alvo, {"config": "x"})
    h3 = await adapters[2].start_scan(alvo, {"config": "x"})
    await adapters[1].cleanup(h2)
    _liberar(diario)

    assert await _ate_acabar(adapters[0], h1) == ScanStatus.DONE
    assert await _ate_acabar(adapters[2], h3) == ScanStatus.DONE
    assert _entradas(diario) == 2
    await adapters[0].cleanup(h1)
    await adapters[2].cleanup(h3)
