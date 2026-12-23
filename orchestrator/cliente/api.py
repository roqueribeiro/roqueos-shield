"""Acesso à API do shield, com a credencial de quem chama.

Ordem da configuração: variável de ambiente (`ROQUESHIELD_URL`, `ROQUESHIELD_TOKEN`,
o caso do CI), depois o arquivo que o `roqueshield login` grava
(`~/.config/roqueshield/config.json`, 0600), e por último, dentro do container
standalone, o próprio shield local com o `APP_TOKEN` de `$DATA_DIR/secrets` ou do
ambiente (é o que faz
`docker exec <container> roqueshield status` funcionar sem configurar nada). O token
nunca é impresso.
"""

from __future__ import annotations

import json
import os
import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import httpx

from orchestrator.arquivos_privados import ler_privado, pasta_privada


def arquivo_de_config() -> Path:
    base = os.environ.get("XDG_CONFIG_HOME") or str(Path.home() / ".config")
    return Path(base) / "roqueshield" / "config.json"


@dataclass(frozen=True)
class Config:
    servidor: str
    token: str

    def __post_init__(self) -> None:
        try:
            url = httpx.URL(self.servidor)
        except httpx.InvalidURL:
            raise SemConfig("URL do servidor inválida") from None
        local = url.scheme == "http" and url.host in {"localhost", "127.0.0.1", "::1"}
        if not url.host or url.userinfo or (url.scheme != "https" and not local):
            raise SemConfig("Use HTTPS para o servidor remoto ou HTTP apenas em loopback")


class SemConfig(RuntimeError):
    pass


class ErroDaApi(RuntimeError):
    def __init__(self, status: int, detalhe: Any) -> None:
        super().__init__(f"HTTP {status}: {detalhe}")
        self.status = status
        self.detalhe = detalhe


def carregar(env: dict[str, str] | None = None) -> Config:
    e = os.environ if env is None else env
    arq = arquivo_de_config()
    salvo: dict[str, str] = {}
    if arq.exists():
        pasta_privada(arq.parent)
        salvo = json.loads(ler_privado(arq))
    servidor = e.get("ROQUESHIELD_URL") or salvo.get("server", "")
    token = e.get("ROQUESHIELD_TOKEN") or salvo.get("token", "")
    if not servidor and not token:
        local = Path(e.get("DATA_DIR", "/data")) / "secrets" / "APP_TOKEN"
        try:
            token = local.read_text(encoding="utf-8").strip()
        except OSError:
            # No compose de produção o APP_TOKEN vem do ambiente e não vira arquivo.
            token = (e.get("APP_TOKEN") or "").strip()
        if token:
            servidor = f"http://127.0.0.1:{e.get('PORT', '8080')}"
    if not servidor or not token:
        raise SemConfig(
            "sem servidor ou token: rode `roqueshield login --server URL`, "
            "ou defina ROQUESHIELD_URL e ROQUESHIELD_TOKEN"
        )
    return Config(servidor.rstrip("/"), token)


def salvar(cfg: Config) -> Path:
    arq = arquivo_de_config()
    pasta_privada(arq.parent)
    fd, nome = tempfile.mkstemp(dir=arq.parent)
    tmp = Path(nome)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump({"server": cfg.servidor, "token": cfg.token}, f)
        tmp.replace(arq)
    finally:
        tmp.unlink(missing_ok=True)
    return arq


def cabecalhos_de_acesso(env: dict[str, str] | None = None) -> dict[str, str]:
    """Headers do Cloudflare Access, quando o shield está atrás dele (o CI de fora da
    rede chega por um hostname público protegido por service token). Lidos do ambiente
    (`CF_ACCESS_CLIENT_ID`, `CF_ACCESS_CLIENT_SECRET`), nunca do arquivo de config:
    são do pipeline, não da pessoa. Os dois juntos ou nenhum."""
    e = os.environ if env is None else env
    cid = (e.get("CF_ACCESS_CLIENT_ID") or "").strip()
    sec = (e.get("CF_ACCESS_CLIENT_SECRET") or "").strip()
    if cid and sec:
        return {"CF-Access-Client-Id": cid, "CF-Access-Client-Secret": sec}
    return {}


class Api:
    def __init__(self, cfg: Config, cliente: httpx.Client | None = None) -> None:
        self.cfg = cfg
        self.http = (
            cliente if cliente is not None else httpx.Client(base_url=cfg.servidor, timeout=30)
        )
        self.http.headers["X-API-Token"] = cfg.token
        self.http.headers.update(cabecalhos_de_acesso())

    def _req(self, metodo: str, caminho: str, **kw: Any) -> Any:
        r = self.http.request(metodo, caminho, **kw)
        if r.status_code >= 400:
            try:
                detalhe = r.json().get("detail")
            except Exception:  # noqa: BLE001
                detalhe = r.text[:300]
            raise ErroDaApi(r.status_code, detalhe)
        if r.status_code == 204:
            return None
        if "json" in r.headers.get("content-type", ""):
            return r.json()
        return r.text

    def get(self, caminho: str, **kw: Any) -> Any:
        return self._req("GET", caminho, **kw)

    def post(self, caminho: str, corpo: Any = None) -> Any:
        return self._req("POST", caminho, json=corpo or {})

    def put(self, caminho: str, corpo: Any = None) -> Any:
        return self._req("PUT", caminho, json=corpo or {})

    def delete(self, caminho: str) -> Any:
        return self._req("DELETE", caminho)

    def enviar_codigo(self, projeto: str, dados: bytes) -> Any:
        """`POST /code/{projeto}/uploads` com o .tar.gz cru. Prazo maior: é upload."""
        return self._req(
            "POST",
            f"/code/{projeto}/uploads",
            content=dados,
            headers={"Content-Type": "application/gzip"},
            timeout=300,
        )
