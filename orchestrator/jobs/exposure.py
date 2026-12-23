"""Pipeline OSINT/Exposure externa (Fase 2.5).

Chama: GitHubExposureAdapter, GitleaksAdapter (em cima dos repos descobertos),
TrufflehogAdapter, ShodanAdapter, SubdomainTakeoverAdapter, DnstwistAdapter.

Read-only sobre dados públicos.
"""

from __future__ import annotations

import asyncio
from collections.abc import Callable
from uuid import UUID, uuid4

import structlog

from orchestrator.adapters.base import coverage_gap_finding
from orchestrator.adapters.dnstwist_adapter import DnstwistAdapter
from orchestrator.adapters.github_exposure_adapter import GitHubExposureAdapter
from orchestrator.adapters.gitleaks_adapter import GitleaksAdapter
from orchestrator.adapters.shodan_adapter import ShodanAdapter
from orchestrator.adapters.subdomain_takeover_adapter import SubdomainTakeoverAdapter
from orchestrator.adapters.trufflehog_adapter import TrufflehogAdapter
from orchestrator.ai.analyzer import triage_batch
from orchestrator.config import settings
from orchestrator.domain.schemas import AssetType, Confidence, Finding, Severity, Target
from orchestrator.jobs.pipelines import (
    ScanResult,
    _ensure_scan_row,
    _persist_findings,
    _run_adapter,
)
from orchestrator.reporting.renderer import render_html

log = structlog.get_logger(__name__)


async def _segredos_nos_repos(
    result: ScanResult,
    *,
    repos: list[Target],
    teto: int,
    rodou: Callable[[str], None],
    pulou: Callable[[str, str], None],
) -> None:
    """gitleaks e trufflehog nos repos que o GitHub achou, sempre com desfecho declarado.

    Os dois só têm alvo depois do `github_exposure`. Sem ele (o caso normal de quem não
    pôs `GITHUB_TOKEN`), saíam do relatório: pedidos no scan, nem rodados nem pulados.

    - GitHub não rodou: pulados, porque ninguém sabe se havia repositório.
    - GitHub rodou e não achou repositório: contam como rodados, com um achado INFO que
      diz isso. Não havia o que varrer; pular aqui faria a empresa sem vazamento, o
      melhor resultado possível, nunca ter cobertura completa.
    - Falhou em algum repositório: pulado, com quantos foram varridos no motivo. Nunca
      nas duas listas.
    """
    adapters = (GitleaksAdapter(), TrufflehogAdapter())
    if "github_exposure" in result.scanners_skipped:
        for adapter in adapters:
            pulou(
                adapter.name,
                "o github_exposure não rodou, e é ele que acha os repositórios: "
                "nenhum foi varrido atrás de segredo",
            )
        return
    if not repos:
        result.findings.append(
            Finding(
                scan_id=result.scan_id,
                target=result.target,
                source_tool="github_exposure",
                source_rule_id="github_exposure-sem-repositorio",
                title="Nenhum repositório para varrer atrás de segredo",
                description=(
                    "A busca no GitHub não achou repositório público que cite o alvo, "
                    "então o gitleaks e o trufflehog não tinham o que varrer."
                ),
                severity=Severity.INFO,
                confidence=Confidence.CERTAIN,
            )
        )
        for adapter in adapters:
            rodou(adapter.name)
        return

    alvos = repos[: max(teto, 0)]
    if not alvos:
        for adapter in adapters:
            pulou(adapter.name, f"varredura desligada: {len(repos)} repositório(s) sem varrer")
        return
    if len(alvos) < len(repos):
        result.findings.append(
            coverage_gap_finding(
                adapter="segredos-nos-repos",
                gaps=[
                    f"{len(repos)} repositórios achados e só os {len(alvos)} primeiros "
                    "varridos atrás de segredo. Sem varrer: "
                    + ", ".join(r.value for r in repos[len(alvos) :][:5])
                    + (", ..." if len(repos) - len(alvos) > 5 else "")
                ],
                scan_id=result.scan_id,
                target=result.target,
            )
        )

    for adapter in adapters:
        if not await adapter.health():
            pulou(
                adapter.name,
                "binário ausente — os repos descobertos NÃO foram varridos atrás de segredo",
            )
            continue
        falhas: list[str] = []
        for repo in alvos:
            try:
                achados = await _run_adapter(adapter, repo, options={})
            except Exception as e:  # noqa: BLE001
                log.exception("exposure.secret_adapter_failed", error=str(e))
                falhas.append(f"{repo.value}: {e}")
                continue
            for f in achados:
                f.scan_id = result.scan_id
                # O scanner só conhece `arquivo:linha`. Sem o repositório e a visibilidade
                # dele, a triagem tratava segredo em repositório público como interno. Vai
                # fora do `value`, que é a identidade do achado entre scans.
                f.target = f.target.model_copy(update={"label": repo.value, "public": repo.public})
            result.findings.extend(achados)
        if falhas:
            pulou(
                adapter.name,
                f"parcial: varreu {len(alvos) - len(falhas)} de {len(alvos)} "
                f"repositório(s); falhou em " + "; ".join(falhas),
            )
        else:
            rodou(adapter.name)


def _consultas_shodan(company_name: str, domains: list[str]) -> list[str]:
    """As buscas que acham a empresa no Shodan.

    `org` é o dono da rede (o ASN), não o domínio. O perfil Exposição passa o domínio como
    nome da empresa, e `org:"roqueos.com"` dava zero para qualquer alvo, como se estivesse
    limpo. Domínio se procura por `hostname`.
    """
    consultas = [f"hostname:{','.join(domains)}"] if domains else []
    if company_name not in domains:
        consultas.append(f'org:"{company_name}"')
    return consultas


async def _triar(result: ScanResult, findings: list[Finding]) -> None:
    """Triagem por IA de parte dos achados. Falha vai para `errors`, não derruba o scan."""
    if not findings:
        return
    try:
        await triage_batch(findings)
    except Exception as e:  # noqa: BLE001
        log.exception("exposure.triage_failed", error=str(e))
        result.errors.append(f"ai_triage: {e}")


async def run_exposure_scan(
    *,
    company_name: str,
    domains: list[str],
    github_orgs: list[str],
    dorks: list[str],
    skip_ai: bool = False,
    deep_secrets_in_top_repos: int = 5,
    scan_id: UUID | None = None,
    target: Target | None = None,
) -> ScanResult:
    """Pipeline OSINT — não toca em ativos do banco, só dados públicos.

    1. GitHubExposure: roda dorks contra org/strings sensíveis → repos suspeitos.
    2. GitleaksAdapter + TrufflehogAdapter nos top-N repos descobertos.
    3. ShodanAdapter (opt-in via SHODAN_API_KEY).
    4. SubdomainTakeoverAdapter em cada domínio, e a triagem por IA do que veio até aqui.
    5. DnstwistAdapter em cada domínio do banco, e a triagem do que ele achou.

    COBERTURA: cada vetor que não roda entra em `scanners_skipped` com o motivo, e
    cada um que roda entra em `scanners_ran`. Antes, as onze saídas de falha daqui
    escreviam só em `errors` e o resultado saía com `coverage_is_complete = True` —
    ou seja, na configuração de estreia (sem GITHUB_TOKEN, sem SHODAN_API_KEY, sem
    dnstwist e sem subfinder no PATH) o relatório de exposição dizia
    "nenhuma exposição encontrada, cobertura completa" tendo consultado NADA.
    """

    # `scan_id` e `target` vêm do `POST /scans` com profile `exposure` (via `run_scan`):
    # o job ATUALIZA o scan que a tela acompanha e grava contra o alvo cadastrado, em
    # vez de criar um scan novo e um alvo com o nome da empresa.
    scan_id = scan_id or uuid4()
    company_target = target or Target(asset_type=AssetType.DOMAIN, value=company_name)
    result = ScanResult(scan_id=scan_id, target=company_target)

    def pulou(nome: str, motivo: str) -> None:
        """Vetor NÃO verificado. Vai para a cobertura, não só para `errors`."""
        result.scanners_skipped[nome] = motivo
        result.errors.append(f"{nome}: {motivo}")

    def rodou(nome: str) -> None:
        if nome not in result.scanners_ran:
            result.scanners_ran.append(nome)

    # 1. GitHub dorks
    gh = GitHubExposureAdapter()
    repos: list[Target] = []
    if await gh.health() and dorks:
        try:
            github_findings = await _run_adapter(
                gh, company_target, options={"dorks": dorks, "max_results_per_dork": 30}
            )
            for f in github_findings:
                f.scan_id = scan_id
            result.findings.extend(github_findings)
            rodou("github_exposure")
            # Só alvo REPO: a lacuna que o próprio github_exposure declara vem na mesma
            # lista com a EMPRESA como alvo, e ia para o gitleaks como se fosse um clone.
            repos = list(
                dict.fromkeys(
                    f.target for f in github_findings if f.target.asset_type is AssetType.REPO
                )
            )
        except Exception as e:  # noqa: BLE001
            log.exception("exposure.github_failed", error=str(e))
            pulou("github_exposure", str(e))
    elif dorks:
        pulou("github_exposure", f"{gh.motivo_indisponivel}: as dorks não foram consultadas")
    else:
        pulou("github_exposure", "nenhuma dork configurada — nada foi buscado no GitHub")

    # 2. Top-N repos descobertos → gitleaks + trufflehog
    await _segredos_nos_repos(
        result,
        repos=repos,
        teto=deep_secrets_in_top_repos,
        rodou=rodou,
        pulou=pulou,
    )

    # 3. Shodan (opt-in)
    sh = ShodanAdapter()
    # health() UMA vez: chamado duas, um blip entre as duas chamadas fazia o vetor
    # sumir sem registro nenhum (True no primeiro, False no segundo).
    if not await sh.health():
        pulou("shodan", f"{sh.motivo_indisponivel}: a exposição não foi consultada")
    else:
        try:
            for query in _consultas_shodan(company_name, domains):
                sh_findings = await _run_adapter(
                    sh, company_target, options={"query": query, "limit": 100}
                )
                for f in sh_findings:
                    f.scan_id = scan_id
                result.findings.extend(sh_findings)
            rodou("shodan")
        except Exception as e:  # noqa: BLE001
            pulou("shodan", str(e))

    # 4. Subdomain takeover por domínio (paralelo)
    st = SubdomainTakeoverAdapter()
    st_ok = await st.health()  # idem shodan: uma chamada só
    if not st_ok:
        pulou("subdomain_takeover", "indisponível (subfinder/httpx/nuclei ausentes)")
    elif not domains:
        pulou("subdomain_takeover", "nenhum domínio informado — nada foi enumerado")
    if st_ok and domains:
        coros = []
        for d in domains:
            dn_target = Target(asset_type=AssetType.DOMAIN, value=d)
            coros.append(_run_adapter(st, dn_target, options={}))
        try:
            results_list = await asyncio.gather(*coros, return_exceptions=True)
            for r in results_list:
                if isinstance(r, BaseException):
                    pulou("subdomain_takeover", str(r))
                    continue
                for f in r:
                    f.scan_id = scan_id
                result.findings.extend(r)
                rodou("subdomain_takeover")
        except Exception as e:  # noqa: BLE001
            pulou("subdomain_takeover", str(e))

    if not skip_ai:
        await _triar(result, result.findings)

    # 5. dnstwist por domínio. Por último, e com o resto já triado: é quem mais consulta
    # DNS. Rodando no meio, ele derrubava o resolvedor e levava junto o Shodan, o subfinder
    # e a triagem (scans de roqueos.com em 23/12/2026).
    dt = DnstwistAdapter()
    antes = len(result.findings)
    if await dt.health():
        for d in domains:
            try:
                dn_target = Target(asset_type=AssetType.DOMAIN, value=d)
                dn_findings = await _run_adapter(dt, dn_target, options={})
                for f in dn_findings:
                    f.scan_id = scan_id
                result.findings.extend(dn_findings)
                rodou("dnstwist")
            except Exception as e:  # noqa: BLE001
                pulou("dnstwist", f"falhou em {d}: {e}")
    else:
        pulou("dnstwist", "binário não disponível — typosquatting não foi verificado")

    if not skip_ai:
        await _triar(result, result.findings[antes:])

    # Relatório
    settings.REPORTS_DIR.mkdir(parents=True, exist_ok=True)
    report_path = settings.REPORTS_DIR / f"exposure-{scan_id}.html"
    render_html(result, report_path)
    result.report_path = report_path

    # PERSISTÊNCIA. Faltava inteira: este job não tinha uma referência a `session`,
    # `ScanRow` ou `_persist_findings`. Renderizava o HTML e dava `return result` —
    # e o `POST /exposure/scan` devolve só um `job_id`. Findings, cobertura e
    # report_path do OSINT nunca chegavam ao banco, à API, à fila de findings nem ao
    # executivo. É exatamente o defeito que a auditoria achou no `run_scan` ("o
    # conserto era inerte ponta a ponta"), intacto uma camada ao lado: o
    # `scanners_skipped` que este job passou a preencher morria no worker.
    try:
        await _ensure_scan_row(scan_id, company_target)
        await _persist_findings(scan_id, company_target, result.findings, result)
    except Exception as e:  # noqa: BLE001
        log.warning("exposure.persist_failed", error=str(e))
        result.errors.append(f"persist: {e}")

    log.info(
        "exposure.complete",
        scan_id=str(scan_id),
        findings=len(result.findings),
        errors=result.errors,
    )

    # cleanup
    if hasattr(gh, "_client") and gh._client:  # noqa: SLF001
        pass  # PyGithub não tem aclose

    return result
