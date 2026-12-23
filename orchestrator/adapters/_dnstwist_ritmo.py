"""Roda o dnstwist com teto de consultas DNS por segundo.

O dnstwist só limita threads, e thread não é ritmo: com um DNS que responde de memória em
menos de 1 ms, 4 threads passam de mil consultas por segundo. Medido em 23/12/2026 na rede
de produção: a 80 por segundo o DNS respondeu tudo; a 160 recusou 572 de 800 e ficou mais
de 20 s fora. Nessa janela o Shodan, o subfinder e a triagem por IA falhavam por falta de
DNS, no mesmo scan.

É um processo à parte, chamado por arquivo pelo `dnstwist_adapter`, e não importa nada do
orquestrador.
"""

from __future__ import annotations

import threading
import time
from collections.abc import Callable
from typing import Any

#: Metade do ritmo que o DNS medido aguentou sem recusar nada.
CONSULTAS_POR_SEGUNDO = 40


class Ritmo:
    """Dá uma vez a cada chamada, espaçadas por igual entre todas as threads."""

    def __init__(self, por_segundo: float) -> None:
        self._intervalo = 1 / por_segundo
        self._proxima = 0.0
        self._trava = threading.Lock()

    def esperar(self) -> None:
        with self._trava:
            agora = time.monotonic()
            vez = max(agora, self._proxima)
            self._proxima = vez + self._intervalo
        if vez > agora:
            time.sleep(vez - agora)


def com_ritmo(consulta: Callable[..., Any], ritmo: Ritmo) -> Callable[..., Any]:
    def _consulta(*args: Any, **kwargs: Any) -> Any:
        ritmo.esperar()
        return consulta(*args, **kwargs)

    return _consulta


def main() -> None:
    import dns.resolver
    import dnstwist

    resolver: Any = dns.resolver.Resolver
    resolver.resolve = com_ritmo(resolver.resolve, Ritmo(CONSULTAS_POR_SEGUNDO))
    dnstwist.run()


if __name__ == "__main__":
    main()
