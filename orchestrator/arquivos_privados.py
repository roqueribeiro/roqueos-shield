"""Armazenamento de credenciais locais em diretório do próprio usuário."""

import os
import stat
from pathlib import Path


def pasta_privada(pasta: Path) -> None:
    pasta.mkdir(mode=0o700, parents=True, exist_ok=True)
    if os.name == "nt":
        if pasta.is_symlink() or pasta.is_junction():
            raise PermissionError("Diretório de credenciais inválido")
        return
    fd = os.open(pasta, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        if os.fstat(fd).st_uid != os.geteuid():
            raise PermissionError("Diretório de credenciais de outro usuário")
        os.fchmod(fd, 0o700)
    finally:
        os.close(fd)


def ler_privado(arquivo: Path) -> str:
    fd = os.open(arquivo, os.O_RDONLY | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_NOFOLLOW", 0))
    with os.fdopen(fd, encoding="utf-8") as f:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or arquivo.is_symlink():
            raise PermissionError("Arquivo de credenciais inválido")
        if os.name != "nt":
            if info.st_uid != os.geteuid():
                raise PermissionError("Arquivo de credenciais de outro usuário")
            if stat.S_IMODE(info.st_mode) != 0o600:
                os.fchmod(fd, 0o600)
        return f.read()
