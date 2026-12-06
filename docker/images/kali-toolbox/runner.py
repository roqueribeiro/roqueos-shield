#!/usr/bin/env python3
"""Runner do Hermes ao vivo, dentro do kali-toolbox. O mais fino possível.

Por que existe. O Hermes roda sem coleira neste container; o que o limita é o perímetro
do operador. Para a tela do RoqueShield mostrar a árvore de subagentes ao vivo, alguém
aqui dentro precisa lançar o Hermes e deixar o orchestrator ler o que ele faz. Este é
esse alguém — e ele é deliberadamente burro: NÃO fala com o Redis, NÃO guarda segredo,
NÃO parseia nada. Lança o `hermes chat --format stream-json`, lê o stdout linha a linha,
tailha os transcripts que o Hermes grava por subagente (`~/.hermes/cache/delegation/
live/<id>/`), e devolve TUDO cru por HTTP. Quem valida escopo, parseia, redige e publica
é o launcher no orchestrator, que tem o pacote inteiro. Assim o segredo e o Redis nunca
entram no container do operador.

Só stdlib: a imagem do Kali não leva as dependências do orchestrator, e não vamos
colocá-las. `http.server` + `threading` + `subprocess` resolvem.

Rede. Escuta na cai-net, SEM porta publicada para o host (o compose não expõe). O token
em `X-Runner-Token` autentica `/lancar`, `/eventos` e `/parar`; `/saude` é aberto.

A chave do modelo chega no corpo do `/lancar` e vai para o AMBIENTE do subprocesso,
expandida dentro do `sh -c` como no `placar_agentes.py` — nunca no argv do host.
"""

from __future__ import annotations

import json
import os
import re
import signal
import subprocess
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlparse

PORTA = int(os.environ.get("HERMES_RUNNER_PORT") or "8731")
TOKEN = os.environ.get("HERMES_RUNNER_TOKEN") or ""
DIR_DELEGACOES = Path(
    os.environ.get("HERMES_DELEGATION_DIR")
    or (Path.home() / ".hermes" / "cache" / "delegation" / "live")
)
INTERVALO_TAIL = 0.4

_RE_LOG = re.compile(r"task-(\d+)\.log$")


def indice_do_log(nome: str) -> int | None:
    """`task-0.log` → 0. Qualquer outro nome → None."""
    m = _RE_LOG.search(nome)
    return int(m.group(1)) if m else None


def ler_manifesto(caminho: Path) -> dict[str, Any] | None:
    """Lê `manifest.json`, ou None se não existir / ainda não for JSON válido (o Hermes
    escreve em cima dele enquanto roda, então uma leitura no meio pode pegar lixo)."""
    try:
        texto = caminho.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return None
    try:
        dado = json.loads(texto)
    except json.JSONDecodeError:
        return None
    return dado if isinstance(dado, dict) else None


class Execucao:
    """Um lançamento do Hermes: o processo, o buffer de linhas cruas e os tails."""

    def __init__(self, exec_id: str) -> None:
        self.id = exec_id
        self.proc: subprocess.Popen[str] | None = None
        self._buffer: list[dict[str, Any]] = []
        self._lock = threading.Lock()
        self.terminado = False
        self.rc: int | None = None
        self._parar = threading.Event()
        self._threads: list[threading.Thread] = []
        self._manifestos_vistos: set[str] = set()
        self._offsets: dict[str, int] = {}

    # -- buffer -------------------------------------------------------------------

    def _emitir(self, linha: dict[str, Any]) -> None:
        with self._lock:
            self._buffer.append(linha)

    def desde(self, cursor: int) -> tuple[int, list[dict[str, Any]]]:
        with self._lock:
            return len(self._buffer), self._buffer[cursor:]

    # -- lançamento ---------------------------------------------------------------

    def lancar(
        self, *, objetivo: str, base_url: str, model: str, api_key: str, max_turns: int
    ) -> None:
        env = dict(os.environ)
        env["RUNNER_OBJ"] = objetivo
        env["RUNNER_BASE"] = base_url
        env["RUNNER_MODEL"] = model
        env["RUNNER_KEY"] = api_key
        interno = (
            'exec hermes chat -q "$RUNNER_OBJ" --provider custom '
            '--base-url "$RUNNER_BASE" --model "$RUNNER_MODEL" '
            '--api-key "$RUNNER_KEY" --format stream-json --yolo '
            f"--max-turns {int(max_turns)}"
        )
        self.proc = subprocess.Popen(  # noqa: S602 — sh -c de propósito, p/ expandir a chave só dentro
            ["sh", "-c", interno],
            env=env,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            bufsize=1,
            start_new_session=True,
        )
        t_out = threading.Thread(target=self._ler_stdout, daemon=True)
        t_tail = threading.Thread(target=self._tail_subagentes, daemon=True)
        t_out.start()
        t_tail.start()
        self._threads = [t_out, t_tail]

    def _ler_stdout(self) -> None:
        proc = self.proc
        if proc is None or proc.stdout is None:
            return
        try:
            for linha in proc.stdout:
                self._emitir({"fonte": "stream", "texto": linha.rstrip("\n")})
        except Exception as e:  # noqa: BLE001
            self._emitir({"fonte": "stream", "texto": "", "erro_runner": str(e)[:200]})
        finally:
            proc.wait()
            self.rc = proc.returncode
            # Dreno final dos transcripts: o subagente pode ter escrito as últimas linhas
            # entre o último tail e o fim do processo.
            self._varrer_subagentes()
            self.terminado = True

    # -- transcripts dos subagentes ----------------------------------------------

    def _tail_subagentes(self) -> None:
        while not self.terminado and not self._parar.is_set():
            self._varrer_subagentes()
            time.sleep(INTERVALO_TAIL)

    def _varrer_subagentes(self) -> None:
        try:
            if not DIR_DELEGACOES.is_dir():
                return
            for pasta in sorted(DIR_DELEGACOES.iterdir()):
                if not pasta.is_dir():
                    continue
                deleg = pasta.name
                man = ler_manifesto(pasta / "manifest.json")
                if man is not None and deleg not in self._manifestos_vistos:
                    self._manifestos_vistos.add(deleg)
                    man.setdefault("delegation_id", deleg)
                    self._emitir({"fonte": "manifesto", "delegation_id": deleg, "manifest": man})
                for log in sorted(pasta.glob("task-*.log")):
                    idx = indice_do_log(log.name)
                    self._ler_novas_linhas(deleg, idx, log)
        except Exception:  # noqa: BLE001,S110 — o tail é eco; uma varredura torta não derruba o run
            pass

    def _ler_novas_linhas(self, deleg: str, idx: int | None, log: Path) -> None:
        chave = f"{deleg}:{log.name}"
        try:
            with log.open("r", encoding="utf-8", errors="replace") as f:
                f.seek(self._offsets.get(chave, 0))
                for linha in f:
                    if not linha.endswith("\n"):
                        # Linha parcial (ainda sendo escrita): para aqui e pega na próxima.
                        break
                    self._emitir(
                        {
                            "fonte": "transcript",
                            "delegation_id": deleg,
                            "task_index": idx,
                            "texto": linha.rstrip("\n"),
                        }
                    )
                self._offsets[chave] = f.tell()
        except OSError:
            return

    # -- parada -------------------------------------------------------------------

    def parar(self) -> None:
        self._parar.set()
        proc = self.proc
        if proc and proc.poll() is None:
            try:
                os.killpg(os.getpgid(proc.pid), signal.SIGTERM)
            except (ProcessLookupError, PermissionError):
                pass
            # Garante que não fica hermes órfão martelando o modelo.
            try:
                subprocess.run(["pkill", "-f", "hermes"], check=False, timeout=5)
            except Exception:  # noqa: BLE001,S110
                pass


_EXECUCOES: dict[str, Execucao] = {}
_EXEC_LOCK = threading.Lock()


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *args: Any) -> None:  # silencia o log padrão ruidoso
        pass

    def _responder(self, codigo: int, corpo: dict[str, Any]) -> None:
        dados = json.dumps(corpo).encode("utf-8")
        self.send_response(codigo)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(dados)))
        self.end_headers()
        self.wfile.write(dados)

    def _autorizado(self) -> bool:
        return bool(TOKEN) and self.headers.get("X-Runner-Token") == TOKEN

    def _corpo_json(self) -> dict[str, Any]:
        n = int(self.headers.get("Content-Length") or 0)
        if n <= 0:
            return {}
        try:
            dado = json.loads(self.rfile.read(n).decode("utf-8"))
        except (ValueError, UnicodeDecodeError):
            return {}
        return dado if isinstance(dado, dict) else {}

    def do_GET(self) -> None:
        rota = urlparse(self.path)
        if rota.path == "/saude":
            self._responder(200, {"ok": True})
            return
        if not self._autorizado():
            self._responder(403, {"erro": "token"})
            return
        if rota.path == "/eventos":
            q = parse_qs(rota.query)
            exec_id = (q.get("id") or [""])[0]
            cursor = int((q.get("cursor") or ["0"])[0] or 0)
            with _EXEC_LOCK:
                ex = _EXECUCOES.get(exec_id)
            if ex is None:
                self._responder(404, {"erro": "id desconhecido"})
                return
            novo, linhas = ex.desde(cursor)
            self._responder(
                200,
                {"cursor": novo, "linhas": linhas, "terminado": ex.terminado, "rc": ex.rc},
            )
            return
        self._responder(404, {"erro": "rota"})

    def do_POST(self) -> None:
        rota = urlparse(self.path)
        if not self._autorizado():
            self._responder(403, {"erro": "token"})
            return
        corpo = self._corpo_json()
        if rota.path == "/lancar":
            exec_id = str(corpo.get("id") or "")
            if not exec_id:
                self._responder(400, {"erro": "id"})
                return
            with _EXEC_LOCK:
                if exec_id in _EXECUCOES:
                    self._responder(409, {"erro": "id já em execução"})
                    return
                ex = Execucao(exec_id)
                _EXECUCOES[exec_id] = ex
            try:
                ex.lancar(
                    objetivo=str(corpo.get("objetivo") or ""),
                    base_url=str(corpo.get("base_url") or ""),
                    model=str(corpo.get("model") or ""),
                    api_key=str(corpo.get("api_key") or ""),
                    max_turns=int(corpo.get("max_turns") or 8),
                )
            except Exception as e:  # noqa: BLE001
                self._responder(500, {"erro": f"falha ao lançar: {str(e)[:200]}"})
                return
            self._responder(200, {"id": exec_id, "ok": True})
            return
        if rota.path == "/parar":
            exec_id = str(corpo.get("id") or "")
            with _EXEC_LOCK:
                ex = _EXECUCOES.get(exec_id)
            if ex is None:
                self._responder(404, {"erro": "id desconhecido"})
                return
            ex.parar()
            self._responder(200, {"parado": True})
            return
        self._responder(404, {"erro": "rota"})


def main() -> None:
    if not TOKEN:
        raise SystemExit("HERMES_RUNNER_TOKEN não definido: o runner recusa subir sem token")
    servidor = ThreadingHTTPServer(("0.0.0.0", PORTA), Handler)  # noqa: S104 — sem porta no host (cai-net)
    print(f"runner do Hermes ao vivo na porta {PORTA}", flush=True)
    servidor.serve_forever()


if __name__ == "__main__":
    main()
