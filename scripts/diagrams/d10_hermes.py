"""O motor Hermes: o launcher no orchestrator, o runner no operador e os subagentes.

Os números do desenho (filhos por delegação, teto de turnos, intervalos, prazos) são
LIDOS do código, não digitados aqui: se o código mudar, o SVG regenerado muda e o
`gen_diagrams.py --check` do CI reprova até alguém regerar. Número que não for
encontrado levanta: diagrama com número inventado é o silêncio com outra roupa.
"""

from __future__ import annotations

import re
from pathlib import Path

from .c4lib import (
    MONO,
    PALETTE,
    Box,
    Canvas,
    boundary,
    brand,
    edge,
    footer,
    step,
    table,
    title_block,
    tr,
)

SAIDA = "hermes-subagentes"
TOPO = 124  # topo das fronteiras: o subtítulo aqui é de uma linha

_RAIZ = Path(__file__).resolve().parents[2]


def _ler(caminho: str, padrao: str) -> str:
    texto = (_RAIZ / caminho).read_text(encoding="utf-8")
    m = re.search(padrao, texto, re.MULTILINE)
    if not m:
        raise RuntimeError(f"d10_hermes: não achei {padrao!r} em {caminho}")
    return m.group(1)


def numeros() -> dict[str, str]:
    """Os números que o diagrama mostra, cada um lido do arquivo que manda nele."""
    teto = _ler("orchestrator/ai/agentic/hermes_launcher.py", r"^TETO_SEGUNDOS = (\d+) \* 60")
    ttl = _ler("orchestrator/ai/agente_ao_vivo.py", r"^TTL_SEGUNDOS = (\d+) \* 3600")
    return {
        "filhos": _ler(
            "docker/images/kali-toolbox/Dockerfile",
            r"config set delegation\.oneshot_max_children (\d+)",
        ),
        "turnos": _ler(
            "orchestrator/ai/agentic/cai_expert.py", r"max_turns=max\(1, min\(max_steps, (\d+)\)\)"
        ),
        "poll": _ler("orchestrator/ai/agentic/hermes_launcher.py", r"^INTERVALO_POLL = ([\d.]+)"),
        "teto_min": teto,
        "ttl_h": ttl,
        "porta": _ler(
            "docker/images/kali-toolbox/runner.py",
            r'HERMES_RUNNER_PORT"\) or "(\d+)"',
        ),
        "tail": _ler("docker/images/kali-toolbox/runner.py", r"^INTERVALO_TAIL = ([\d.]+)"),
        "colheita": _ler("docker/images/kali-toolbox/runner.py", r"^INTERVALO_COLHEITA = ([\d.]+)"),
        "tela_ms": _ler(
            "web/src/components/roqueos/apps/pentest/composables/useAgenteAoVivo.js",
            r"INTERVALO_DO_AGENTE = (\d+)",
        ),
        "hermes": _ler("docker/images/kali-toolbox/Dockerfile", r"^ARG HERMES_VERSION=(\S+)"),
    }


def draw(theme):
    n = numeros()
    c = Canvas(1900, 1400, theme)
    P = PALETTE
    t = theme
    title_block(
        c,
        tr(
            "RoqueShield: o Hermes e os subagentes dele",
            "RoqueShield: Hermes and its subagents",
        ),
        tr(
            "O orchestrator valida o escopo e lança; o runner no container do operador só "
            "executa e devolve linhas cruas; o Hermes delega a subagentes que escrevem o "
            "próprio transcript. Os números deste desenho são lidos do código.",
            "The orchestrator checks scope and launches; the runner in the operator "
            "container only runs and returns raw lines; Hermes delegates to subagents that "
            "write their own transcript. The numbers in this drawing are read from the code.",
        ),
    )
    brand(c)

    # ---------------- coluna 1: orchestrator
    X1, W1 = 56, 560
    s1 = c.slot()
    y = TOPO + 34
    passos1 = [
        (
            "1",
            "investigate_finding()",
            tr(
                "Hermes só quando AGENT_ENABLED, HERMES_RUNNER_URL + HERMES_RUNNER_TOKEN e "
                "LLM_API_BASE estão definidos e o alvo é de rede. Senão, o laço com coleira.",
                "Hermes only when AGENT_ENABLED, HERMES_RUNNER_URL + HERMES_RUNNER_TOKEN and "
                "LLM_API_BASE are set and the target is a network target. Otherwise, the "
                "leashed loop.",
            ),
            P["cyan"],
        ),
        (
            "2",
            "validate_target_value(alvo)",
            tr(
                "A porta de entrada. Fora do escopo levanta antes de o runner ser contatado, "
                "e é recusa: não cai para outro motor.",
                "The front door. Out of scope raises before the runner is contacted, and it "
                "is a refusal: it does not fall back to another engine.",
            ),
            P["red"],
        ),
        (
            "3",
            "POST /lancar → runner",
            tr(
                f"Objetivo montado do achado (redigido), modelo, chave e --max-turns até "
                f"{n['turnos']}.",
                f"Objective built from the finding (scrubbed), model, key and --max-turns up "
                f"to {n['turnos']}.",
            ),
            P["accent"],
        ),
        (
            "4",
            tr(f"← GET /eventos a cada {n['poll']} s", f"← GET /eventos every {n['poll']} s"),
            tr(
                "Cursor sobre o buffer do runner. Cada linha passa pelo parser e pelo "
                "AgregadorHermes, com scrub() em todo texto.",
                "A cursor over the runner's buffer. Each line goes through the parser and the "
                "AgregadorHermes, with scrub() on every text.",
            ),
            P["accent"],
        ),
        (
            "5",
            "rs:agente_ao_vivo:<id>",
            tr(
                f"O doc inteiro, reescrito a cada volta, expira em {n['ttl_h']} h. A tela lê "
                f"GET /ui/api/findings/{{id}}/agent-live a cada {n['tela_ms']} ms.",
                f"The whole document, rewritten each round, expires in {n['ttl_h']} h. The "
                f"screen reads GET /ui/api/findings/{{id}}/agent-live every {n['tela_ms']} ms.",
            ),
            P["violet"],
        ),
    ]
    caixas1 = []
    for num, tit, desc, cor in passos1:
        b = step(c, X1 + 22, y, W1 - 44, num, tit, desc, color=cor)
        caixas1.append(b)
        y = b.y + b.h + 22
    for a, b in zip(caixas1, caixas1[1:], strict=False):
        edge(c, (a.cx, a.y + a.h), (b.cx, b.y - 2))
    c.into(
        s1,
        boundary,
        X1,
        TOPO,
        W1,
        y - TOPO,
        "orchestrator",
        "ai/agentic/hermes_launcher.py",
        color=P["cyan"],
    )
    y1 = y

    # ---------------- coluna 2: operador
    X2, W2 = 680, 590
    s2 = c.slot()
    y = TOPO + 34
    r1 = step(
        c,
        X2 + 22,
        y,
        W2 - 44,
        "R",
        tr(f"runner.py na porta {n['porta']}", f"runner.py on port {n['porta']}"),
        tr(
            "Só stdlib. Token em X-Runner-Token, sem porta no host. Não fala com o Redis, "
            "não parseia, não guarda nada além do buffer da execução.",
            "Stdlib only. Token in X-Runner-Token, no host port. It does not talk to Redis, "
            "does not parse, keeps nothing but the run's buffer.",
        ),
        color=P["kali"],
    )
    y = r1.y + r1.h + 22
    h1 = step(
        c,
        X2 + 22,
        y,
        W2 - 44,
        "H",
        f"hermes chat --format stream-json --yolo ({n['hermes']})",
        tr(
            "O agente principal, com shell no container. Cada linha do stdout vira uma "
            "linha crua no buffer: system, text, tool_use, tool_result, result.",
            "The main agent, with a shell in the container. Each stdout line becomes a raw "
            "line in the buffer: system, text, tool_use, tool_result, result.",
        ),
        color=P["kali"],
    )
    y = h1.y + h1.h + 22
    d1 = step(
        c,
        X2 + 22,
        y,
        W2 - 44,
        "D",
        "delegate_task(tasks=[{goal, context}, …])",
        tr(
            f"Até {n['filhos']} subagentes por chamada, em paralelo, sem neto. O pai "
            "espera todos voltarem. Pedir mais recusa a delegação inteira.",
            f"Up to {n['filhos']} subagents per call, in parallel, no grandchildren. The "
            "parent waits for all of them. Asking for more refuses the whole delegation.",
        ),
        color=P["amber"],
    )
    y = d1.y + d1.h + 22
    larg = (W2 - 44 - 2 * 14) / 3
    subs = []
    for i in range(3):
        rotulo = tr(f"subagente {i + 1}", f"subagent {i + 1}") if i < 2 else "…"
        bx = X2 + 22 + i * (larg + 14)
        c.rect(bx, y, larg, 64, r=9, fill=t["node_fill"], stroke=P["amber"], sw=1.2, shadow=True)
        c.text(bx + larg / 2, y + 27, rotulo, size=12.5, weight=650, anchor="middle", fill=t["ink"])
        c.text(
            bx + larg / 2,
            y + 47,
            f"task-{i}.log" if i < 2 else f"≤ {n['filhos']}",
            size=9.5,
            anchor="middle",
            fill=t["ink_faint"],
            family=MONO,
        )
        subs.append(Box(bx, y, larg, 64))
        edge(c, (d1.cx, d1.y + d1.h), (bx + larg / 2, y - 2), color=P["amber"])
    y += 64 + 22
    m1 = step(
        c,
        X2 + 22,
        y,
        W2 - 44,
        "T",
        "~/.hermes/cache/delegation/live/<delegation_id>/",
        tr(
            f"manifest.json (estado de cada filho) e task-<i>.log (passos internos). O "
            f"runner varre a cada {n['tail']} s, reemite o manifesto quando muda e ignora "
            "pasta não tocada desde o lançamento.",
            f"manifest.json (each child's state) and task-<i>.log (internal steps). The "
            f"runner scans every {n['tail']} s, re-emits the manifest when it changes and "
            "ignores folders not touched since the launch.",
        ),
        color=P["kali"],
    )
    y = m1.y + m1.h + 22
    edge(c, (r1.cx, r1.y + r1.h), (h1.cx, h1.y - 2))
    edge(c, (h1.cx, h1.y + h1.h), (d1.cx, d1.y - 2))
    for b in subs:
        edge(c, (b.cx, b.y + b.h), (b.cx, m1.y - 2), dash="4 4", color=P["amber"])
    c.into(
        s2,
        boundary,
        X2,
        TOPO,
        W2,
        y - TOPO,
        tr("container do operador", "operator container"),
        "kali-toolbox · cap_drop ALL",
        color=P["kali"],
    )
    y2 = y

    # setas entre colunas, em cotovelo pelo corredor entre as fronteiras (sem cruzar)
    b3, b4 = caixas1[2], caixas1[3]
    fim1 = X1 + W1
    edge(
        c,
        (b3.x + b3.w, b3.cy),
        (r1.x - 2, r1.cy - 8),
        mid=[(fim1 + 20, b3.cy), (fim1 + 20, r1.cy - 8)],
        color=P["accent"],
        marker="arrowA",
    )
    edge(
        c,
        (r1.x, r1.cy + 8),
        (b4.x + b4.w + 2, b4.cy),
        mid=[(fim1 + 44, r1.cy + 8), (fim1 + 44, b4.cy)],
        color=P["accent"],
        marker="arrowA",
        dash="5 4",
    )

    # ---------------- coluna 3: estados e parada
    X3, W3 = 1300, 544
    s3 = c.slot()
    y = TOPO + 34
    st = step(
        c,
        X3 + 22,
        y,
        W3 - 44,
        "◆",
        tr("estado da investigação", "investigation state"),
        "pensando → agindo / delegando → concluida | falhou | cancelada",
        color=P["violet"],
    )
    y = st.y + st.h + 22
    ss = step(
        c,
        X3 + 22,
        y,
        W3 - 44,
        "◇",
        tr("estado de cada subagente", "each subagent's state"),
        tr(
            "em_andamento → concluida | erro. Vem do manifesto (status) e do tool_result "
            "do delegate_task; recusa fecha os filhos como erro, com o motivo no passo.",
            "em_andamento → concluida | erro. Comes from the manifest (status) and from the "
            "delegate_task tool_result; a refusal closes the children as erro, with the "
            "reason on the step.",
        ),
        color=P["amber"],
    )
    y = ss.y + ss.h + 22
    pa = step(
        c,
        X3 + 22,
        y,
        W3 - 44,
        "■",
        "POST /investigate/{finding_id}/stop",
        tr(
            "Marca rs:agente_ao_vivo:cancelar:<id>; o launcher lê a cada volta, manda "
            "POST /parar, e o runner mata o grupo de processos e todo hermes do container.",
            "Sets rs:agente_ao_vivo:cancelar:<id>; the launcher reads it each round, sends "
            "POST /parar, and the runner kills the process group and every hermes in the "
            "container.",
        ),
        color=P["red"],
    )
    y = pa.y + pa.h + 22
    zb = step(
        c,
        X3 + 22,
        y,
        W3 - 44,
        "Z",
        tr("sem zumbi", "no zombie"),
        tr(
            f"O runner é o PID 1 e colhe filhos <defunct> a cada {n['colheita']} s. Teto "
            f"de parede do launcher: {n['teto_min']} min.",
            f"The runner is PID 1 and reaps <defunct> children every {n['colheita']} s. "
            f"The launcher's wall-clock cap: {n['teto_min']} min.",
        ),
        color=P["gray"],
    )
    y = zb.y + zb.h + 22
    c.into(
        s3,
        boundary,
        X3,
        TOPO,
        W3,
        y - TOPO,
        tr("ciclo de vida", "lifecycle"),
        "ai/agentic/hermes_ao_vivo.py",
        color=P["violet"],
    )
    y3 = y

    # ---------------- o que ainda não é
    yb = max(y1, y2, y3) + 24
    c.text(
        X1,
        yb + 18,
        tr(
            "O QUE AINDA NÃO É: dito aqui para não ser descoberto em produção",
            "WHAT IT IS NOT YET: said here so nobody finds out in production",
        ),
        size=11.5,
        weight=700,
        fill=P["red"],
        spacing=0.8,
        family=MONO,
    )
    yy = table(
        c,
        X1,
        yb + 34,
        1788,
        [
            tr("peça", "piece"),
            tr("estado medido no código", "state measured in the code"),
        ],
        [
            [
                tr("perímetro de rede", "network perimeter"),
                tr(
                    "o operador está na cai-net (bridge comum) com cap_drop ALL; não há "
                    "filtro de egress por alvo. O escopo é conferido só na entrada.",
                    "the operator sits on cai-net (a plain bridge) with cap_drop ALL; there "
                    "is no per-target egress filter. Scope is checked only at the door.",
                ),
            ],
            [
                "dry_run",
                tr(
                    "o Hermes roda com --yolo também em dry_run=true; o dry_run só vai para "
                    "o doc ao vivo.",
                    "Hermes runs with --yolo under dry_run=true too; dry_run only goes into "
                    "the live document.",
                ),
            ],
            [
                tr("agentes em containers próprios", "agents in their own containers"),
                tr(
                    "não existe: subagente é processo do mesmo Hermes, no mesmo container.",
                    "does not exist: a subagent is a process of the same Hermes, in the same "
                    "container.",
                ),
            ],
        ],
        [300, 1488],
        color=P["red"],
    )

    footer(
        c,
        tr("fonte: ", "source: ")
        + "orchestrator/ai/agentic/hermes_*.py · docker/images/kali-toolbox/runner.py · "
        "docker/images/kali-toolbox/Dockerfile",
        "github.com/roqueribeiro/roqueos-shield",
        y=yy + 56,
    )
    c.h = int(yy + 80)
    return c
