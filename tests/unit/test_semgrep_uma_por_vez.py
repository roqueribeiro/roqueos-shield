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
from orchestrator.domain.schemas import AssetType, RawResults, ScanHandle, ScanStatus, Target
from orchestrator.jobs import pipelines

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


async def _ate_estado(
    adapter: SemgrepAdapter, handle: ScanHandle, *alvos: ScanStatus
) -> ScanStatus:
    async with asyncio.timeout(20):
        while True:
            estado = await adapter.poll(handle)
            if estado in alvos:
                return estado
            await asyncio.sleep(0.02)


async def _ate_acabar(adapter: SemgrepAdapter, handle: ScanHandle) -> ScanStatus:
    return await _ate_estado(adapter, handle, ScanStatus.DONE, ScanStatus.FAILED)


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


async def test_um_por_vez_entre_scans_diferentes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(semgrep_adapter.settings, "SEMGREP_MAX_CONCURRENT", 1)
    binario, diario = _semgrep_falso(tmp_path, _ATE_LIBERAR)
    alvo = _codigo(tmp_path)
    # Cada scan do worker constrói o seu adapter: a vez não pode morar na instância.
    adapters = [SemgrepAdapter(semgrep_bin=str(binario)) for _ in range(3)]
    handles = [await a.start_scan(alvo, {"config": "x"}) for a in adapters]
    await _ate_entrar(diario, 1)
    # Com um rodando, os outros dois ficam na fila, e o `poll` diz isso. Quem entra primeiro
    # depende de qual cópia do código acaba antes: o que vale é quantos rodam.
    um_so = [ScanStatus.PENDING, ScanStatus.PENDING, ScanStatus.RUNNING]
    async with asyncio.timeout(20):
        while True:
            if sorted([await a.poll(h) for a, h in zip(adapters, handles, strict=True)]) == um_so:
                break
            await asyncio.sleep(0.02)

    _liberar(diario)
    estados = [await _ate_acabar(a, h) for a, h in zip(adapters, handles, strict=True)]
    assert estados == [ScanStatus.DONE] * 3
    assert _mais_juntos(diario) == 1
    for a, h in zip(adapters, handles, strict=True):
        assert (await a.fetch_results(h)).payload["time"]["rules"] == ["r1"]
        await a.cleanup(h)


async def test_o_teto_configurado_deixa_rodar_juntos(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(semgrep_adapter.settings, "SEMGREP_MAX_CONCURRENT", 3)
    binario, diario = _semgrep_falso(tmp_path, _ATE_ENTRAREM_3)
    alvo = _codigo(tmp_path)
    adapters = [SemgrepAdapter(semgrep_bin=str(binario)) for _ in range(3)]
    handles = [await a.start_scan(alvo, {"config": "x"}) for a in adapters]
    for a, h in zip(adapters, handles, strict=True):
        assert await _ate_acabar(a, h) == ScanStatus.DONE
        await a.cleanup(h)
    assert _mais_juntos(diario) == 3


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
    await _ate_estado(segundo, h2, ScanStatus.PENDING)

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


# O semgrep-core sobrevive ao pai; este ignora o SIGTERM e herda o stderr, o pior caso.
_COM_FILHO = """(trap '' TERM; echo "filho" >> "{diario}"; n=0
while [ $n -lt 300 ]; do sleep 0.1; n=$((n+1)); done) &
echo "pid $!" >> "{diario}"
while ! grep -q filho "{diario}"; do sleep 0.02; done
"""


async def _pid_do_filho(diario: Path) -> int:
    async with asyncio.timeout(20):
        while True:
            linhas = _linhas(diario)
            if "filho" in linhas and any(x.startswith("pid") for x in linhas):
                return next(int(x.split()[1]) for x in linhas if x.startswith("pid"))
            await asyncio.sleep(0.02)


async def _ate_morrer(pid: int) -> None:
    async with asyncio.timeout(5):
        while True:
            if not _vivo(pid):
                return
            await asyncio.sleep(0.02)


async def test_cancelar_mata_tambem_os_processos_que_o_semgrep_abriu(tmp_path: Path) -> None:
    binario, diario = _semgrep_falso(tmp_path, _COM_FILHO + "wait")
    adapter = SemgrepAdapter(semgrep_bin=str(binario))
    handle = await adapter.start_scan(_codigo(tmp_path), {"config": "x"})
    pid = await _pid_do_filho(diario)
    assert _vivo(pid)

    await adapter.cleanup(handle)
    await _ate_morrer(pid)


async def test_semgrep_morto_nao_passa_a_vez_com_o_filho_ainda_na_memoria(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(semgrep_adapter.settings, "SEMGREP_MAX_CONCURRENT", 1)
    # O kernel mata só o pai. Sem encerrar o grupo, o próximo da fila subia com o filho
    # ainda ocupando a memória que faltou.
    binario, diario = _semgrep_falso(tmp_path, _COM_FILHO + "kill -9 $$")
    alvo = _codigo(tmp_path)
    primeiro = SemgrepAdapter(semgrep_bin=str(binario))
    h1 = await primeiro.start_scan(alvo, {"config": "x"})
    assert await _ate_acabar(primeiro, h1) == ScanStatus.FAILED
    await _ate_morrer(await _pid_do_filho(diario))

    outra = tmp_path / "outra"
    outra.mkdir()
    rapido, _ = _semgrep_falso(outra, "true")
    segundo = SemgrepAdapter(semgrep_bin=str(rapido))
    h2 = await segundo.start_scan(alvo, {"config": "x"})
    assert await _ate_acabar(segundo, h2) == ScanStatus.DONE
    await primeiro.cleanup(h1)
    await segundo.cleanup(h2)


async def test_segundo_cancelamento_no_meio_da_faxina_devolve_a_vez(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(semgrep_adapter.settings, "SEMGREP_MAX_CONCURRENT", 1)
    # Ignora o SIGTERM: a faxina fica nos 3 s de tolerância, onde chega o segundo cancelamento.
    teimoso, diario = _semgrep_falso(tmp_path, "trap '' TERM\n" + _ATE_LIBERAR)
    alvo = _codigo(tmp_path)
    primeiro = SemgrepAdapter(semgrep_bin=str(teimoso))
    h1 = await primeiro.start_scan(alvo, {"config": "x"})
    await _ate_entrar(diario, 1)
    pid = int(_linhas(diario)[0].split()[1])
    faxina = asyncio.create_task(primeiro.cleanup(h1))
    for _ in range(5):  # deixa a faxina mandar o sinal e começar a esperar
        await asyncio.sleep(0)
    faxina.cancel()
    with pytest.raises(asyncio.CancelledError):
        await faxina
    await _ate_morrer(pid)
    assert not semgrep_adapter._vaga().locked()


class _AdapterNaFila:
    """Responde PENDING um tanto de vezes, depois roda e termina."""

    name = "falso"

    def __init__(self, na_fila: int, rodando: int) -> None:
        self.estados = [ScanStatus.PENDING] * na_fila + [ScanStatus.RUNNING] * rodando

    async def health(self) -> bool:
        return True

    async def start_scan(self, target: Target, options: dict) -> ScanHandle:
        return ScanHandle(adapter=self.name, native_id="1")

    async def poll(self, handle: ScanHandle) -> ScanStatus:
        return self.estados.pop(0) if self.estados else ScanStatus.DONE

    async def fetch_results(self, handle: ScanHandle) -> RawResults:
        return RawResults(adapter=self.name, payload={})

    async def normalize(self, raw: RawResults) -> list:
        return []


async def test_esperar_a_vez_nao_gasta_o_tempo_da_varredura(tmp_path: Path) -> None:
    alvo = _codigo(tmp_path)
    # 50 voltas na fila e 5 rodando, com tempo para 10: só o que rodou conta.
    achados = await pipelines._run_adapter(
        _AdapterNaFila(50, 5), alvo, {}, poll_every=0.001, timeout=0.010
    )
    assert achados == []
    with pytest.raises(pipelines.AdapterUnavailableError, match="estourou o timeout"):
        await pipelines._run_adapter(
            _AdapterNaFila(0, 50), alvo, {}, poll_every=0.001, timeout=0.010
        )


async def test_a_espera_pela_vez_tem_teto_e_diz_o_motivo(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(pipelines, "ESPERA_PELA_VEZ_S", 0.010)
    with pytest.raises(pipelines.AdapterUnavailableError, match="pela vez e não rodou"):
        await pipelines._run_adapter(
            _AdapterNaFila(10_000, 0), _codigo(tmp_path), {}, poll_every=0.001, timeout=1.0
        )


def test_a_espera_mais_a_varredura_cabem_no_job() -> None:
    from orchestrator.jobs.queue import WorkerSettings

    varredura = pipelines._run_adapter.__kwdefaults__ or {}
    teto = varredura.get("timeout") or pipelines._run_adapter.__defaults__[1]
    assert teto == 1800.0
    assert pipelines.ESPERA_PELA_VEZ_S + teto < WorkerSettings.job_timeout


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
    await _ate_estado(adapters[1], h2, ScanStatus.PENDING)
    await adapters[1].cleanup(h2)
    _liberar(diario)

    assert await _ate_acabar(adapters[0], h1) == ScanStatus.DONE
    assert await _ate_acabar(adapters[2], h3) == ScanStatus.DONE
    assert _entradas(diario) == 2
    await adapters[0].cleanup(h1)
    await adapters[2].cleanup(h3)
