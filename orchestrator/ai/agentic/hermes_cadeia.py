"""A cadeia de ataque estruturada, tirada do relato livre do Hermes.

O laço com coleira entrega a cadeia pela ferramenta `conclude` (campos `exploited`,
`access_gained`, `impact`, `attack_chain`). O Hermes não tem `conclude`: ele narra em
markdown. Até a 0.7.18 o resultado do Hermes marcava só ``exploited`` e deixava acesso,
impacto e etapas vazios, então o laudo executivo mostrava "explorada" sem dizer até
onde o atacante chegou — exatamente a pergunta que o laudo existe para responder.
Medido no Juice Shop do lab em 10/12/2026: o Hermes encadeou cinco etapas de SQLi
(UNION, fingerprint do SQLite) e o executivo saiu com o cartão vazio.

Duas fontes, nesta ordem:

1. O **bloco final** que o objetivo pede ao Hermes, em formato fixo::

       CADEIA DE ATAQUE:
       1. ...
       2. ...
       ACESSO ALCANÇADO: ...
       IMPACTO: ...
       EXPLORADA: sim

2. Quando o modelo não respeita o formato (o relato é livre, e o modelo pode cortar o
   fim por orçamento de turnos), a **estrutura do markdown**: cabeçalhos
   ``## Etapa N — ...`` / ``Passo N`` / ``Step N`` viram as etapas, e os itens
   "Contas", "Dados alcançados", "Acesso" e "Impacto" viram acesso e impacto.

Nada aqui chama modelo: é parse determinístico do texto que já passou pelo scrubber.
"""

from __future__ import annotations

import re
from typing import Any

# Teto por campo: o laudo é para gente ler, e um campo de 20 mil caracteres esconde o
# que importa. O relato INTEIRO continua no `final_assessment`.
TETO_ETAPA = 400
TETO_CAMPO = 1_500
MAX_ETAPAS = 30

_MARCADOR_CADEIA = re.compile(
    r"^\s*\**\s*(?:cadeia de ataque|cadeia de explora[çc][ãa]o|attack chain)\s*\**\s*:?\s*\**\s*$",
    re.IGNORECASE,
)
_CAMPO_ACESSO = re.compile(
    r"^\s*[-*]?\s*\**\s*(?:acesso alcan[çc]ado|acesso obtido|access gained)"
    r"\s*\**\s*:\s*\**\s*(.+)$",
    re.IGNORECASE,
)
_CAMPO_IMPACTO = re.compile(
    r"^\s*[-*]?\s*\**\s*(?:impacto(?: para um banco)?|impact)\s*\**\s*:\s*\**\s*(.+)$",
    re.IGNORECASE,
)
_CAMPO_EXPLORADA = re.compile(
    r"^\s*[-*]?\s*\**\s*(?:explorada|exploited)\s*\**\s*:\s*\**\s*(sim|n[ãa]o|yes|no)\b",
    re.IGNORECASE,
)
_ITEM_NUMERADO = re.compile(r"^\s*(\d{1,2})[.)]\s+(.+)$")
_CABECALHO_ETAPA = re.compile(
    r"^\s*#{1,6}\s*(?:etapa|passo|step|fase)\s*(\d{1,2})\s*[—–:\-.]*\s*(.*)$",
    re.IGNORECASE,
)
_ITEM_ACESSO = re.compile(
    r"^\s*[-*]\s*\**\s*(contas(?:/privil[ée]gios)?|privil[ée]gios|dados alcan[çc]ados|"
    r"sistemas alcan[çc]ados|acesso)\s*:?\s*\**\s*:?\s*(.+)$",
    re.IGNORECASE,
)
_CONFIRMADO = re.compile(r"\bconfirmad[oa]\b|\bconfirmed\b", re.IGNORECASE)
_NAO_CONFIRMADO = re.compile(
    r"\bn[ãa]o (?:foi )?confirmad[oa]\b|\bfalso positivo\b|\bnot confirmed\b|\bfalse positive\b",
    re.IGNORECASE,
)


def _limpa(linha: str, teto: int) -> str:
    texto = re.sub(r"\*\*|`", "", linha).strip(" -*\t")
    texto = re.sub(r"\s+", " ", texto).strip()
    return texto if len(texto) <= teto else texto[: teto - 1] + "…"


def _bloco_final(linhas: list[str]) -> dict[str, Any]:
    """O bloco em formato fixo, se o Hermes o entregou (o último vale)."""
    inicio = None
    for i, linha in enumerate(linhas):
        if _MARCADOR_CADEIA.match(linha):
            inicio = i
    out: dict[str, Any] = {}
    if inicio is not None:
        etapas: list[str] = []
        for linha in linhas[inicio + 1 :]:
            m = _ITEM_NUMERADO.match(linha)
            if m:
                etapas.append(_limpa(m.group(2), TETO_ETAPA))
                continue
            if not linha.strip():
                continue
            break
        if etapas:
            out["attack_chain"] = etapas[:MAX_ETAPAS]
        cauda = linhas[inicio:]
    else:
        cauda = linhas
    for linha in cauda:
        if (m := _CAMPO_ACESSO.match(linha)) and "access_gained" not in out:
            out["access_gained"] = _limpa(m.group(1), TETO_CAMPO)
        elif (m := _CAMPO_IMPACTO.match(linha)) and "impact" not in out:
            out["impact"] = _limpa(m.group(1), TETO_CAMPO)
        elif (m := _CAMPO_EXPLORADA.match(linha)) and "exploited" not in out:
            out["exploited"] = m.group(1).lower() in ("sim", "yes")
    return out


def _pela_estrutura(linhas: list[str]) -> dict[str, Any]:
    """Fallback: cabeçalhos de etapa e itens de acesso/impacto do markdown livre."""
    etapas: list[str] = []
    acessos: list[str] = []
    impacto: str | None = None
    for linha in linhas:
        if m := _CABECALHO_ETAPA.match(linha):
            titulo = _limpa(m.group(2), TETO_ETAPA)
            etapas.append(titulo or f"Etapa {m.group(1)}")
        elif m := _ITEM_ACESSO.match(linha):
            rotulo = _limpa(m.group(1), 60)
            acessos.append(f"{rotulo[:1].upper()}{rotulo[1:]}: {_limpa(m.group(2), TETO_CAMPO)}")
        elif impacto is None and (m := _CAMPO_IMPACTO.match(linha)):
            impacto = _limpa(m.group(1), TETO_CAMPO)
    out: dict[str, Any] = {}
    if etapas:
        out["attack_chain"] = etapas[:MAX_ETAPAS]
    if acessos:
        out["access_gained"] = _limpa(" · ".join(acessos), TETO_CAMPO)
    if impacto:
        out["impact"] = impacto
    return out


def extrair_cadeia(texto: str) -> dict[str, Any]:
    """`confirmed`, `exploited`, `access_gained`, `impact` e `attack_chain` do relato.

    Só devolve as chaves que achou: quem chama decide o default (o resultado do Hermes
    marca `exploited` pela conclusão da execução quando o relato não diz).
    """
    linhas = (texto or "").splitlines()
    if not linhas:
        return {}
    bloco = _bloco_final(linhas)
    resto = _pela_estrutura(linhas)
    out = {**resto, **bloco}
    if _NAO_CONFIRMADO.search(texto):
        out["confirmed"] = False
    elif _CONFIRMADO.search(texto) or out.get("attack_chain"):
        out["confirmed"] = True
    return out
