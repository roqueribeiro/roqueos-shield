<p align="center">
  <a href="https://github.com/roqueribeiro/roqueos-shield"><img src="docs/assets/marca/banner.en.jpg" alt="RoqueShield: continuous security testing for regulated environments. A scan that didn't run is not a clean scan; zero findings has to prove it ran." width="100%"></a>
</p>

<p align="center">
  <a href="https://github.com/roqueribeiro/roqueos-shield/actions/workflows/ci.yml"><img alt="CI" src="https://github.com/roqueribeiro/roqueos-shield/actions/workflows/ci.yml/badge.svg"></a>
  <a href="https://github.com/roqueribeiro/roqueos-shield/tags"><img alt="Version" src="https://img.shields.io/github/v/tag/roqueribeiro/roqueos-shield?label=version&sort=semver&color=007aff"></a>
  <a href="LICENSE"><img alt="Apache 2.0" src="https://img.shields.io/badge/license-Apache%202.0-007aff"></a>
  <img alt="Python 3.13" src="https://img.shields.io/badge/python-3.13-5856d6">
  <img alt="15 scanner adapters" src="https://img.shields.io/badge/scanners-15-007aff">
  <img alt="Mac, Linux and Windows WSL" src="https://img.shields.io/badge/os-macOS%20%C2%B7%20Linux%20%C2%B7%20WSL-667eea">
  <a href="#project-status"><img alt="Status: alpha" src="https://img.shields.io/badge/status-alpha-f59e0b"></a>
</p>

<p align="center">
  <a href="docs/GETTING-STARTED.md"><b>Get started</b></a> ·
  <a href="docs/INDEX.md"><b>Documentation</b></a> ·
  <a href="docs/REFERENCE.md">Reference</a> ·
  <a href="docs/ARCHITECTURE.md">Architecture</a> ·
  <a href="README.pt-BR.md">Português (Brasil)</a>
</p>

---

**RoqueShield puts the Kali toolset in the hands of an AI that attacks your own systems the way an intruder would, and tells you how far it got.** It is for whoever builds and runs their own apps, sites and servers and cannot pay a security team: one container with a web UI, a REST API, a CLI and an MCP server, running on local models, from the first line of code to production.

> [!NOTE]
> **Version 0.7.23, alpha.** Everything described here exists and has tests; what was measured, when and on what is in [Project status](#project-status). Interfaces and the database schema may still break between minor versions. Use it only against what you own or have written authorization to test ([SECURITY.md](SECURITY.md)).

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/assets/diagramas/contexto.en.escuro.svg">
  <img alt="RoqueShield system context: who uses it, what it scans and what it depends on." src="docs/assets/diagramas/contexto.en.claro.svg">
</picture>

## Contents

- [Get started in one minute](#get-started-in-one-minute)
- [Why it exists](#why-it-exists)
- [How it works](#how-it-works)
- [What ships in the project](#what-ships-in-the-project)
- [Project status](#project-status)
- [Known limits](#known-limits)
- [Documentation](#documentation)
- [Contributing, security and license](#contributing-security-and-license)
- [Languages](#languages)

## Get started in one minute

On macOS, Linux or Windows WSL, with Docker running, one command brings up the shield, the AI model and a lab target:

```bash
curl -fsSL https://raw.githubusercontent.com/roqueribeiro/roqueos-shield/main/install.sh \
  | ROQUESHIELD_MODEL=qwen3.6-35b ROQUESHIELD_LLM_URL=http://localhost:1234/v1 sh -s -- --lab
```

That is a local model (LM Studio, Ollama, vLLM, LiteLLM): the findings never leave your network and there is no per-token bill. With a cloud model, give the provider's key instead of the address: `ROQUESHIELD_MODEL=anthropic/claude-sonnet-4-6 ANTHROPIC_API_KEY=sk-ant-...`. Without a model, plain `curl ... | sh` also works and you choose the model later in **Settings > AI**.

It checks Docker and its memory, starts the container, waits until it is healthy, opens your browser with the first-run code already filled in and ends with the two addresses to open:

```text
  On this computer:      http://localhost:8080
  On the network:        http://192.168.1.20:8080
  AI model:              qwen3.6-35b (http://host.docker.internal:1234)
  Lab:                   Juice Shop authorized as a target: http://juice-shop:3000
```

You pick an e-mail and a password, then **New scan** with `http://juice-shop:3000`. `--lab` starts OWASP Juice Shop next to the shield, already in scope; drop it to test only your own targets. The key goes to the container by name, never on the command line, and is never printed. The screen is on the network so a phone or a colleague can open it; `--local` keeps it on `127.0.0.1`. To test an app on your own machine, use `host.docker.internal` instead of `localhost`: the screen explains it and swaps it for you.

That container is the whole product: the engine, the web UI, the API with Swagger, the MCP server, Redis and OWASP ZAP. The step-by-step path, with what you should see on screen, is [GETTING-STARTED.md](docs/GETTING-STARTED.md); updates, backup and the production compose are in [OPERATIONS.md](docs/OPERATIONS.md). [install.sh](install.sh) is short and commented, if you would rather read what runs first.

![RoqueShield: the summary of a finished scan](docs/assets/screens/en-US/03-detalhe-resumo.webp)

## Why it exists

*In the maintainer's words.*

RoqueOS, the platform I build, was attacked. Someone got in through the browser and used the main RoqueOS server to mine Bitcoin, through security gaps I had not seen. That is when I started to look at security with real care: I wanted a tool that would show me where I was exposed before someone else found it.

I went looking for something ready to hire. Everything was expensive, and everything was disconnected: one product for code, another for dependencies, another for the network, none of them talking to the others or to the way I work. So I decided to build my own. I remembered Kali Linux and the defense tactics I knew, and the plan became this project: put the tools in Kali, put an AI in charge of them, and let the AI work the protocol until it had tried every gap it could find. It worked well enough that I began to defend my own projects with it.

Then it spread to the rest of my work:

- **During development, not after the pipeline.** I did not want to wait for CI to tell me a dependency was vulnerable. The shield runs as a Docker container on my machine, wired into Claude Code (or any IDE that speaks MCP), and checks the code while I write it. Much of what CI used to catch now never gets there, and delivery got faster. All of it local.
- **Local models, for cost and for depth.** My token volume on a cloud plan costs far more than I can pay. So the triage and the agent run on local models, including abliterated ones: models that will carry out end-to-end attack steps a cloud model refuses, which is what finds the gaps that matter. With local GPUs the speed is good, and the work is spread across several machines in my lab.
- **One tool, every stage.** MCP in the editor, the CLI in a pipeline, the REST API for any other service, the web UI and the RoqueOS app for people. The same engine answers at every step from the first commit to production.

Today everything in my lab goes through it: apps, sites, systems, and the network, servers and infrastructure underneath. And because the AI reports what it got into, it keeps showing me the next thing to fix.

One rule came out of building it, the hard way. A broken scanner and a clean target produce **exactly the same output: zero findings.** Nine adapters once closed scans with zero findings and a green checkmark because the scanner had not actually run. So:

> **Zero findings here: does it mean *clean*, or does it mean *did not run*? If there is no way to tell, a signal is missing.**

Two CI gates hold that sentence. The rest of the repository serves it.

## How it works

| Stage | What happens |
| --- | --- |
| **Scan** | The right tools for the target: Semgrep reads source; Gitleaks and Trufflehog hunt secrets; Trivy covers CVEs in images and dependencies; Checkov covers IaC; ZAP and Nuclei probe the running app; Nmap and Greenbone cover the network. A scanner that did not run is listed as skipped, never counted as clean. |
| **Triage** | An LLM, local by default, re-ranks severity, flags likely false positives, maps to OWASP and CWE and proposes the fix, over evidence a PII/PCI scrubber cleaned first. |
| **Attack** | On demand, an agent takes one finding and goes in. **Hermes** runs inside the Kali operator container with a full shell, exploits the breach, pivots from it and splits the work into up to four subagents, drawn live as a graph. It comes back with the **attack chain**: each step that worked, the access gained and the evidence. Where the operator container is not available (the standalone image, code targets), the project's own loop does it under a leash that checks every command. |
| **Fix** | An **AI Fix Bundle** (stable IDs, file and line, verification steps) that Claude Code, Cursor or a CI step reads to write the patch. The next scan is the proof: done means it no longer finds what the last one found, with coverage still complete. |

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/assets/diagramas/esteira.en.escuro.svg">
  <img alt="The scan pipeline, phase by phase." src="docs/assets/diagramas/esteira.en.claro.svg">
</picture>

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/assets/diagramas/hermes-subagentes.en.escuro.svg">
  <img alt="Hermes and its subagents: the orchestrator checks scope and launches, the runner in the operator container returns raw lines, Hermes delegates to subagents." src="docs/assets/diagramas/hermes-subagentes.en.claro.svg">
</picture>

Before anything runs against a target, the target passes a scope check in code (`TARGET_ALLOWLIST`, internal ranges and cloud metadata refused, an `authorization_ref` required in production), and every action goes to an append-only audit trail. Running the agent for real (`dry_run=false`) needs `AGENT_LIVE_EXECUTION=true` and an admin. How each piece is built, the leash rule by rule and the design decisions: [ARCHITECTURE.md](docs/ARCHITECTURE.md). Hermes and its subagents in depth: [HERMES.md](docs/HERMES.md).

## What ships in the project

| Piece | What it gives you | Read |
| --- | --- | --- |
| **15 scanner adapters** behind one `ScannerAdapter` contract | SAST, secrets, dependencies, containers, IaC, DAST, network and external exposure (OSINT); the image ships the Semgrep rules and the Nuclei templates so it works with egress closed | [ARCHITECTURE §4](docs/ARCHITECTURE.md#4-components-inside-the-orchestrator-image), [REFERENCE](docs/REFERENCE.md) |
| **The local development gate** | `roqueshield scan code .` or the MCP tool `scan_code` uploads your working tree and fails only on **new** findings, so Claude Code or Cursor checks the code as it writes it | [INTEGRATIONS §3](docs/INTEGRATIONS.md#code-that-no-git-url-reaches) |
| **Four surfaces** | CLI with exit codes for pipelines, REST with OpenAPI and live SSE, MCP over stdio and HTTP, and the AI Fix Bundle | [INTEGRATIONS](docs/INTEGRATIONS.md), [AI-FIX-BUNDLE](docs/AI-FIX-BUNDLE.md) |
| **The agent** | Hermes in the Kali operator container (Metasploit included) with subagents and a live graph; the leashed loop everywhere else | [HERMES](docs/HERMES.md) |
| **Local AI first** | Any OpenAI-compatible endpoint (LM Studio, Ollama, a LiteLLM in front of your GPUs); `ALLOW_CLOUD_FALLBACK=false` makes a failing local model fail the triage instead of sending findings to the cloud | [OPERATIONS](docs/OPERATIONS.md) |
| **Reports** | Technical and executive HTML (with the offensive exploitation chain), PDF, compliance mapping (OWASP, PCI, LGPD), DefectDojo export | [REFERENCE](docs/REFERENCE.md) |
| **Three ways to run** | the standalone container, the production compose (Postgres, scalable workers), and the RoqueShield app inside [RoqueOS](https://roqueos.com.br), where the server injects the token and the browser never sees a credential | [ARCHITECTURE §11](docs/ARCHITECTURE.md#11-the-standalone-image-and-deployment) |
| **The gates that keep it honest** | `silencio` (an AST check that rejects a swallowed scanner failure), `efetividade` (a repository with known flaws must yield a finding from every layer), and the nightly effectiveness ruler against answer keys and the OWASP Benchmark | [TESTING](docs/TESTING.md#the-effectiveness-ruler) |

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/assets/diagramas/integracoes.en.escuro.svg">
  <img alt="Integration surfaces and the agent loop." src="docs/assets/diagramas/integracoes.en.claro.svg">
</picture>

## Project status

| Item | Status | How it was measured |
| --- | --- | --- |
| Test suite (`pytest`) | **1098 pass, 0 fail**, 22 skipped | Linux, Python 3.13, 2026-12-10 |
| Continuous integration | green on `main`: lint, types, tests, the silence and effectiveness gates, docs, diagrams, both images build, the standalone UI end to end | GitHub Actions on every pull request |
| Published images | `v0.7.22` and `v0.7.22-standalone`, amd64 and arm64; operator image `roqueos-shield-operador:v0.7.22`, amd64 | release record of 2026-12-11 ~02:20 UTC |
| One-command install and first run | installer, first-run code, allowing a lab target, a Web scan of OWASP Juice Shop (49 findings, 8m35s to 13m), the four result tabs, the PDF, `--update` keeping data and port | macOS, release candidate image, 2026-11-07 |
| Inside RoqueOS | RoqueOS server 1.65.3 deploys engine and operator `v0.7.22` with the Hermes engine on. On the lab Juice Shop, `POST /investigate` answered 202 in 0.015 s, Hermes split the SQL injection into two subagents (2 at a time), their steps reached the live graph, and the run closed at the 60-minute cap as a partial report: an 8-step chain from the SQLite error to an admin login bypass, in both reports. Seven Cloudflare 524s from the home model ate about 25 of the 60 minutes | `/health` and a lab run on 2026-12-11 03:01–04:02 UTC |
| Hermes against the lab Juice Shop | 3 challenges solved in 1,800 s, against 1 for the leashed loop in 319 s, same local model | `scripts/placar_agentes.py`, one run each, difficulty 1 only, 2026-12-05 |
| Every security fix of the 0.5.1 review | each with a test that fails when the fix is removed (mutation tested) | [CHANGELOG.md](CHANGELOG.md) |
| Installer on Linux desktops and Windows WSL | **not run on a real machine** | the browser opening uses `xdg-open` and `wslview`/`explorer.exe`, read in code only |
| How much it finds | SAST 38/38 on our 8-language answer key; OWASP Benchmark **+24%** (Python) and **+44%** (Java); ZAP 3/7 on Juice Shop | `scripts/regua.py`, 2026-11-20; full table in [TESTING.md](docs/TESTING.md#the-effectiveness-ruler) |

There is no compatibility promise between minor versions yet.

## Known limits

- **The Hermes engine has no network perimeter yet.** Scope is checked once, before launch; after that nothing stops it from reaching another host, and the model key enters the operator container. Turn it on only where every live investigation may act on the target. Full list: [HERMES.md §8](docs/HERMES.md#8-known-limits).
- **The leash is defense in depth, not a sandbox.** Turn on `AGENT_LIVE_EXECUTION` only in an isolated environment.
- **The installer puts the screen on your network by default**, as plain HTTP behind the login, so a phone or a colleague can open it. On a network that is not yours, pass `--local` to keep it on `127.0.0.1`.
- **Inside the standalone container every process runs as the same user**: isolation between engine, ZAP and Redis is per process ([SECURITY.md](SECURITY.md)).
- **The CLI help and the API's error messages are in Portuguese.** The UI and the documentation are in English and Brazilian Portuguese.
- **Nuclei is the slow step**: about 8 minutes on Juice Shop. **DAST is weak behind a login** and on JSON endpoints, as the Juice Shop numbers show.
- **Two adapters are not wired** (Censys, kube-bench), and there is no reusable GitHub Action yet: CI uses the CLI's exit codes.

## Documentation

Everything starts at [docs/INDEX.md](docs/INDEX.md). Every document exists in English and Brazilian Portuguese.

| I want to... | Read |
| --- | --- |
| Install it and run a first scan | [GETTING-STARTED.md](docs/GETTING-STARTED.md) |
| Run it day to day or in production | [OPERATIONS.md](docs/OPERATIONS.md) |
| Understand a failure | [WHEN-IT-BREAKS.md](docs/WHEN-IT-BREAKS.md) |
| See how it is built | [ARCHITECTURE.md](docs/ARCHITECTURE.md) |
| Understand the Hermes agent and its subagents | [HERMES.md](docs/HERMES.md) |
| Look up a command, route, variable or option | [REFERENCE.md](docs/REFERENCE.md) |
| Plug it into an agent, the IDE or a pipeline | [INTEGRATIONS.md](docs/INTEGRATIONS.md) and [AI-FIX-BUNDLE.md](docs/AI-FIX-BUNDLE.md) |
| Know what it protects | [THREAT-MODEL.md](docs/THREAT-MODEL.md) |
| Work on the code | [DEVELOPMENT.md](docs/DEVELOPMENT.md), [TESTING.md](docs/TESTING.md), [EXTENDING.md](docs/EXTENDING.md) |
| Find a term | [GLOSSARY.md](docs/GLOSSARY.md) |

**A note on the name.** The product is **RoqueShield**, the image is `roqueribeiro1988/roqueos-shield` and the client is `roqueshield`. Some internals still carry the old `cai` name (the Python package `cai-orchestrator`, the developer command `cai`, the `cai-` containers of the development compose), from the period when the agent was built on the [CAI framework](https://github.com/aliasrobotics/cai); the history is in [ARCHITECTURE §14](docs/ARCHITECTURE.md#14-design-decisions).

## Contributing, security and license

Issues and pull requests are welcome: read [CONTRIBUTING.md](CONTRIBUTING.md) and the [Code of Conduct](CODE_OF_CONDUCT.md) first. Security reports go through the private channel in [SECURITY.md](SECURITY.md), never a public issue.

Apache License 2.0: see [LICENSE](LICENSE) and [NOTICE](NOTICE). RoqueShield bundles or invokes third-party software under their own licenses, listed in `NOTICE`.

## Languages

This README and every document under [`docs/`](docs/INDEX.md) exist in English (the main version) and [Brazilian Portuguese](README.pt-BR.md).
