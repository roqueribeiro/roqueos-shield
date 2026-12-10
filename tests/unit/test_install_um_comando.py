"""install.sh em um comando: o modelo por variável, o --lab e o endereço da rede.

Roda o script inteiro contra um `docker` falso no PATH, que guarda o estado dos
containers num diretório e registra cada chamada. O que se prova:

- a chave do modelo chega ao container por NOME (`-e LLM_API_KEY`) e nunca aparece na
  linha de comando do docker nem na saída do script;
- `localhost` no endereço do modelo vira `host.docker.internal` (dentro do container,
  localhost é o próprio container);
- `--lab` sobe o Juice Shop fixado por digest numa rede própria e libera `juice-shop`;
- a porta sai para a rede por padrão e o script imprime o endereço da rede; `--local`
  prende em 127.0.0.1;
- rodar de novo sem variável não recria (não derruba o scan em andamento nem perde o
  modelo); rodar com outra configuração recria; `--update` herda o modelo do antigo.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import textwrap
from pathlib import Path

import pytest

RAIZ = Path(__file__).resolve().parents[2]
INSTALL = RAIZ / "install.sh"
SHELLS = [s for s in ("sh", "bash", "dash") if shutil.which(s)]
CHAVE = "sk-segredo-que-nao-pode-vazar-123"

# O docker falso: estado em $FAKE_DIR/containers/<nome>.json, chamadas em $FAKE_DIR/log.
DOCKER_FALSO = textwrap.dedent(
    r"""
    #!/usr/bin/env python3
    import json, os, sys
    from pathlib import Path

    base = Path(os.environ["FAKE_DIR"])
    (base / "containers").mkdir(parents=True, exist_ok=True)
    a = sys.argv[1:]
    with open(base / "log", "a") as f:
        f.write(json.dumps(a) + "\n")

    def c(nome):
        p = base / "containers" / f"{nome}.json"
        return json.loads(p.read_text()) if p.exists() else None

    def salva(nome, d):
        (base / "containers" / f"{nome}.json").write_text(json.dumps(d))

    cmd = a[0]
    if cmd == "info":
        if "--format" in a:
            print(8 * 1024**3)
        sys.exit(0)
    if cmd == "pull":
        sys.exit(0)
    if cmd == "network":
        rede = base / f"rede-{a[-1]}"
        if a[1] == "inspect":
            sys.exit(0 if rede.exists() else 1)
        if a[1] == "create":
            rede.write_text("1")
            sys.exit(0)
    if cmd == "container" and a[1] == "inspect":
        sys.exit(0 if c(a[-1]) else 1)
    if cmd == "run":
        i, d = 1, {"env": [], "porta": "", "redes": [], "labels": {}, "imagem": ""}
        while i < len(a):
            x = a[i]
            if x == "--name": d["nome"] = a[i + 1]; i += 2; continue
            if x == "-p": d["porta"] = a[i + 1]; i += 2; continue
            if x == "-e":
                nome = a[i + 1]
                assert "=" not in nome, "valor na linha de comando: " + nome
                d["env"].append(f"{nome}={os.environ.get(nome, '')}")
                i += 2; continue
            if x == "--network": d["redes"].append(a[i + 1]); i += 2; continue
            if x == "--label":
                k, v = a[i + 1].split("=", 1); d["labels"][k] = v; i += 2; continue
            if x in ("--network-alias", "--shm-size", "--stop-timeout", "--restart",
                     "--add-host", "-v"):
                i += 2; continue
            if x == "-d": i += 1; continue
            if x.startswith("--"): i += 1; continue
            d["imagem"] = x; i += 1
        salva(d["nome"], d)
        print("id")
        sys.exit(0)
    if cmd == "rm":
        p = base / "containers" / f"{a[-1]}.json"
        if p.exists(): p.unlink()
        sys.exit(0)
    if cmd in ("start", "unpause"):
        sys.exit(0)
    if cmd == "port":
        d = c(a[1]) or {}
        porta = d.get("porta", "")
        partes = porta.split(":")
        if len(partes) == 3:
            print(f"{partes[0]}:{partes[1]}")
        elif partes and partes[0]:
            print(f"0.0.0.0:{partes[0]}")
        sys.exit(0)
    if cmd == "inspect":
        fmt, nome = a[2], a[-1]
        d = c(nome)
        if d is None: sys.exit(1)
        if "Health" in fmt: print("healthy")
        elif "State.Status" in fmt: print("running")
        elif "State.Running" in fmt: print("true")
        elif "Config.Image" in fmt: print(d["imagem"])
        elif "roqueshield.config" in fmt: print(d["labels"].get("roqueshield.config", ""))
        elif "Config.Env" in fmt: print("\n".join(d["env"]))
        elif "Networks" in fmt: print("\n".join(d["redes"] or ["bridge"]))
        sys.exit(0)
    if cmd == "exec":
        print("False")
        sys.exit(0)
    if cmd == "logs":
        sys.exit(0)
    sys.exit(0)
    """
).lstrip()


def _rodar(tmp_path: Path, shell: str, *args: str, **env: str) -> subprocess.CompletedProcess:
    binario = tmp_path / "bin"
    binario.mkdir(exist_ok=True)
    docker = binario / "docker"
    docker.write_text(DOCKER_FALSO)
    docker.chmod(0o755)
    ambiente = {
        k: v
        for k, v in os.environ.items()
        if not k.startswith(("ROQUESHIELD_", "LLM_", "TARGET_", "AGENT_"))
        and not k.endswith("_API_KEY")
    }
    ambiente.update(
        {
            "PATH": f"{binario}:{os.environ['PATH']}",
            "FAKE_DIR": str(tmp_path / "estado"),
            "LANG": "C",
            "LC_ALL": "C",
            "ROQUESHIELD_NO_BROWSER": "1",
            "ROQUESHIELD_VERSION": "v0.0.0-teste",
        }
    )
    ambiente.update(env)
    return subprocess.run(
        [shell, str(INSTALL), *args],
        capture_output=True,
        text=True,
        env=ambiente,
        timeout=60,
        check=False,
    )


def _container(tmp_path: Path, nome: str = "roqueshield") -> dict:
    p = tmp_path / "estado" / "containers" / f"{nome}.json"
    return json.loads(p.read_text())


def _chamadas(tmp_path: Path) -> list[list[str]]:
    log = tmp_path / "estado" / "log"
    return [json.loads(x) for x in log.read_text().splitlines()]


def _env(d: dict) -> dict[str, str]:
    return dict(x.split("=", 1) for x in d["env"])


@pytest.mark.parametrize("shell", SHELLS)
def test_modelo_local_por_variavel_sem_vazar_a_chave(tmp_path: Path, shell: str) -> None:
    r = _rodar(
        tmp_path,
        shell,
        ROQUESHIELD_MODEL="qwen3.6-35b",
        ROQUESHIELD_LLM_URL="http://localhost:1234/v1",
        ROQUESHIELD_LLM_KEY=CHAVE,
    )
    assert r.returncode == 0, r.stdout + r.stderr
    d = _container(tmp_path)
    env = _env(d)
    assert env["LLM_MODEL"] == "qwen3.6-35b"
    assert env["LLM_API_BASE"] == "http://host.docker.internal:1234/v1"
    assert env["LLM_API_KEY"] == CHAVE  # chegou ao container...
    linhas = json.dumps(_chamadas(tmp_path))
    assert CHAVE not in linhas  # ...sem passar pela linha de comando
    assert CHAVE not in r.stdout + r.stderr  # nem pela saída
    assert "qwen3.6-35b" in r.stdout
    assert "http://host.docker.internal:1234" in r.stdout


@pytest.mark.parametrize("shell", SHELLS)
def test_porta_na_rede_por_padrao_e_endereco_impresso(tmp_path: Path, shell: str) -> None:
    r = _rodar(tmp_path, shell)
    assert r.returncode == 0, r.stdout + r.stderr
    assert _container(tmp_path)["porta"] == "8080:8080"
    assert "On this computer:" in r.stdout and "http://localhost:8080" in r.stdout
    assert "On the network:" in r.stdout
    assert "Settings > AI" in r.stdout  # sem modelo, a tela diz onde escolher


@pytest.mark.parametrize("shell", SHELLS)
def test_local_prende_em_127(tmp_path: Path, shell: str) -> None:
    r = _rodar(tmp_path, shell, "--local")
    assert r.returncode == 0, r.stdout + r.stderr
    assert _container(tmp_path)["porta"] == "127.0.0.1:8080:8080"
    assert "off (--local)" in r.stdout


@pytest.mark.parametrize("shell", SHELLS)
def test_lab_sobe_juice_shop_fixado_e_libera_o_alvo(tmp_path: Path, shell: str) -> None:
    r = _rodar(tmp_path, shell, "--lab", ROQUESHIELD_MODEL="anthropic/claude-sonnet-4-6")
    assert r.returncode == 0, r.stdout + r.stderr
    juice = _container(tmp_path, "roqueshield-juice-shop")
    assert juice["imagem"].startswith("bkimminich/juice-shop:v19.1.1@sha256:")
    assert juice["redes"] == ["roqueshield-lab"]
    shield = _container(tmp_path)
    assert shield["redes"] == ["roqueshield-lab"]
    assert _env(shield)["TARGET_ALLOWLIST"] == "juice-shop"
    assert "http://juice-shop:3000" in r.stdout


@pytest.mark.parametrize("shell", SHELLS)
def test_rodar_de_novo_sem_variavel_nao_recria(tmp_path: Path, shell: str) -> None:
    assert _rodar(tmp_path, shell, ROQUESHIELD_MODEL="m1").returncode == 0
    n_runs = sum(1 for c in _chamadas(tmp_path) if c[0] == "run")
    r = _rodar(tmp_path, shell)
    assert r.returncode == 0, r.stdout + r.stderr
    assert sum(1 for c in _chamadas(tmp_path) if c[0] == "run") == n_runs
    assert _env(_container(tmp_path))["LLM_MODEL"] == "m1"
    assert "m1" in r.stdout  # e diz o modelo que o container de fato tem


@pytest.mark.parametrize("shell", SHELLS)
def test_outra_configuracao_recria_mantendo_o_volume(tmp_path: Path, shell: str) -> None:
    assert _rodar(tmp_path, shell, ROQUESHIELD_MODEL="m1").returncode == 0
    r = _rodar(tmp_path, shell, ROQUESHIELD_MODEL="m2")
    assert r.returncode == 0, r.stdout + r.stderr
    assert "recreating" in r.stdout
    assert _env(_container(tmp_path))["LLM_MODEL"] == "m2"
    # O volume não é apagado em nenhum momento.
    assert not any(c[:2] == ["volume", "rm"] for c in _chamadas(tmp_path))


@pytest.mark.parametrize("shell", SHELLS)
def test_update_herda_modelo_chave_e_lab(tmp_path: Path, shell: str) -> None:
    assert (
        _rodar(tmp_path, shell, "--lab", ROQUESHIELD_MODEL="m1", ANTHROPIC_API_KEY=CHAVE).returncode
        == 0
    )
    r = _rodar(tmp_path, shell, "--update", ROQUESHIELD_VERSION="v0.0.1-teste")
    assert r.returncode == 0, r.stdout + r.stderr
    d = _container(tmp_path)
    assert d["imagem"].endswith("v0.0.1-teste-standalone")
    env = _env(d)
    assert env["LLM_MODEL"] == "m1"
    assert env["ANTHROPIC_API_KEY"] == CHAVE
    assert d["redes"] == ["roqueshield-lab"]
    assert CHAVE not in json.dumps(_chamadas(tmp_path)) + r.stdout + r.stderr
