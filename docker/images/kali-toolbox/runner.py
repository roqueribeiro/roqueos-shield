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


# Folga para o relógio do sistema de arquivos (granularidade de mtime) na comparação
# com o início do lançamento.
FOLGA_MTIME = 2.0


def pasta_desta_execucao(pasta: Path, inicio: float) -> bool:
    """A pasta de delegação foi criada ou tocada depois do lançamento?

    Olha a pasta e os arquivos dela (o manifesto e os logs são reescritos enquanto os
    subagentes andam). Pasta de um lançamento anterior fica de fora.
    """
    try:
        mtimes = [pasta.stat().st_mtime]
        mtimes += [f.stat().st_mtime for f in pasta.iterdir() if f.is_file()]
    except OSError:
        return False
    return max(mtimes) >= inicio - FOLGA_MTIME


def colher_zumbis(protegidos: set[int]) -> int:
    """Recolhe processos zumbis órfãos (o runner é o PID 1 do container).

    O Hermes sobe processos que sobrevivem ao pai (o gateway, o supervisor); quando o
    pai morre eles são reparentados ao PID 1, e um PID 1 que não chama ``wait`` os
    deixa como ``<defunct>``, um por investigação. Só colhe quem está em estado ``Z``
    e não é filho que um ``Popen`` ainda vai esperar (``protegidos``), para não roubar
    o código de saída dele. Devolve quantos colheu. Nunca levanta.
    """
    colhidos = 0
    try:
        entradas = os.listdir("/proc")
    except OSError:
        return 0
    for nome in entradas:
        if not nome.isdigit():
            continue
        pid = int(nome)
        if pid in protegidos:
            continue
        try:
            with open(f"/proc/{pid}/stat", encoding="utf-8", errors="replace") as f:
                stat = f.read()
            # Formato: "pid (comm) estado ppid ...": o comm pode ter espaço e parêntese.
            resto = stat.rsplit(")", 1)[1].split()
            estado, ppid = resto[0], int(resto[1])
        except (OSError, IndexError, ValueError):
            continue
        if estado != "Z" or ppid != os.getpid():
            continue
        try:
            os.waitpid(pid, os.WNOHANG)
            colhidos += 1
        except ChildProcessError:
            continue
    return colhidos


def _laco_de_colheita() -> None:
    while True:
        time.sleep(INTERVALO_COLHEITA)
        with _EXEC_LOCK:
            protegidos = {
                ex.proc.pid
                for ex in _EXECUCOES.values()
                if ex.proc is not None and ex.proc.poll() is None
            }
        colher_zumbis(protegidos)


INTERVALO_COLHEITA = 5.0


def _inteiro_ou_none(valor: object) -> int | None:
    try:
        return int(valor) if valor is not None else None  # type: ignore[call-overload]
    except (TypeError, ValueError):
        return None


def comando_interno(max_turns: int, max_filhos: int | None) -> str:
    """O ``sh -c`` que lança o Hermes; com ``max_filhos``, fixa antes quantos subagentes
    rodam ao mesmo tempo (``delegation.max_concurrent_children``).

    Por que existe: o modelo da casa (DGX Spark, por túnel Cloudflare) atende 2 pedidos
    por vez e lê ~22 mil tokens em ~20 s. Com 3 subagentes, o terceiro esperava mais de
    100 s sem byte e o Cloudflare devolvia 524 (0.7.21, Juice Shop do lab). O orchestrator
    manda o número; se fixar falhar, o Hermes NÃO sobe (``&&``) em vez de rodar com o
    valor errado.
    """
    lancar = (
        'exec hermes chat -q "$RUNNER_OBJ" --provider custom '
        '--base-url "$RUNNER_BASE" --model "$RUNNER_MODEL" '
        '--api-key "$RUNNER_KEY" --format stream-json --yolo '
        f"--max-turns {int(max_turns)}"
    )
    if max_filhos is None:
        return lancar
    n = max(1, min(int(max_filhos), 10))
    return f"hermes config set delegation.max_concurrent_children {n} >/dev/null && {lancar}"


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
        # Última versão emitida de cada manifesto. O Hermes reescreve o manifest.json
        # enquanto os subagentes andam (status running -> completed); emitir só a
        # primeira leitura deixava o grafo com o subagente "em andamento" para sempre.
        self._manifestos_vistos: dict[str, str] = {}
        self._offsets: dict[str, int] = {}
        # O cache de delegações é do container, não do lançamento: pastas de
        # lançamentos anteriores continuam lá. Só entra o que foi tocado depois deste.
        self.inicio = time.time()

    # -- buffer -------------------------------------------------------------------

    def _emitir(self, linha: dict[str, Any]) -> None:
        with self._lock:
            self._buffer.append(linha)

    def desde(self, cursor: int) -> tuple[int, list[dict[str, Any]]]:
        with self._lock:
            return len(self._buffer), self._buffer[cursor:]

    # -- lançamento ---------------------------------------------------------------

    def lancar(
        self,
        *,
        objetivo: str,
        base_url: str,
        model: str,
        api_key: str,
        max_turns: int,
        max_filhos: int | None = None,
    ) -> None:
        env = dict(os.environ)
        env["RUNNER_OBJ"] = objetivo
        env["RUNNER_BASE"] = base_url
        env["RUNNER_MODEL"] = model
        env["RUNNER_KEY"] = api_key
        interno = comando_interno(max_turns, max_filhos)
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
                if not pasta_desta_execucao(pasta, self.inicio):
                    continue
                man = ler_manifesto(pasta / "manifest.json")
                if man is not None:
                    man.setdefault("delegation_id", deleg)
                    assinatura = json.dumps(man, sort_keys=True, ensure_ascii=False)
                    if self._manifestos_vistos.get(deleg) != assinatura:
                        self._manifestos_vistos[deleg] = assinatura
                        self._emitir(
                            {"fonte": "manifesto", "delegation_id": deleg, "manifest": man}
                        )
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
                    max_filhos=_inteiro_ou_none(corpo.get("max_filhos")),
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
    if os.getpid() == 1:
        threading.Thread(target=_laco_de_colheita, daemon=True).start()
    servidor = ThreadingHTTPServer(("0.0.0.0", PORTA), Handler)  # noqa: S104 — sem porta no host (cai-net)
    print(f"runner do Hermes ao vivo na porta {PORTA}", flush=True)
    servidor.serve_forever()


if __name__ == "__main__":
    main()
