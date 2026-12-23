# Architecture

*Also available in [Brazilian Portuguese](pt-BR/ARQUITETURA.md).*

> How RoqueShield is built inside: the processes, the modules, the path of a scan from the `POST` to the report, where each security decision lives and what happens when a scanner fails. For those who will operate, audit, extend or contribute. Every claim here was checked against the code in this repository; where a capability is partial, the text says so.
>
> This document describes the design. For every command, route, field and variable, see the [REFERENCE](REFERENCE.md); to install and run a first scan, [GETTING-STARTED](GETTING-STARTED.md); to add a scanner, [EXTENDING](EXTENDING.md).

A note on names: **RoqueShield** is the product. `cai` is the internal name of the engine and survives in the Python package (`cai-orchestrator`), in the dev containers (`cai-*`) and in the admin CLI (`cai`). The end user CLI is `roqueshield`.

## Table of contents

1. [The idea in one paragraph](#1-the-idea-in-one-paragraph)
2. [Context: who uses it and what it depends on](#2-context-who-uses-it-and-what-it-depends-on)
3. [Containers: the processes](#3-containers-the-processes)
4. [Components: inside the orchestrator image](#4-components-inside-the-orchestrator-image)
5. [The adapter lifecycle and the silence contract](#5-the-adapter-lifecycle-and-the-silence-contract)
6. [The scan pipeline](#6-the-scan-pipeline)
7. [AI triage and the scrubber](#7-ai-triage-and-the-scrubber)
8. [The agent: Hermes, the leashed loop and the Kali sidecar](#8-the-agent-hermes-the-leashed-loop-and-the-kali-sidecar)
9. [Integration surfaces](#9-integration-surfaces)
10. [Scope and authorization](#10-scope-and-authorization)
11. [The standalone image and deployment](#11-the-standalone-image-and-deployment)
12. [The product inside RoqueOS](#12-the-product-inside-roqueos)
13. [Security and compliance](#13-security-and-compliance)
14. [Design decisions](#14-design-decisions)
15. [Known limits](#15-known-limits)
16. [How the diagrams are made](#16-how-the-diagrams-are-made)

---

## 1. The idea in one paragraph

RoqueShield started after an intrusion into RoqueOS, the maintainer's platform, that ended with Bitcoin being mined on its main server; the [README](../README.md#why-it-exists) tells that story. What came out of it is a defence tool that attacks: Kali's tools driven by an AI on local models, from the developer's machine to production. A broken scanner produces exactly the same output as a safe target: zero findings. In a report that goes to a bank audit, that is the only difference that matters, so RoqueShield is built around telling the two apart. It runs scanners against an authorized target, normalizes everything into one `Finding` shape, deduplicates, triages each finding with an LLM (after scrubbing personal and card data), and emits a technical report, an executive report, a compliance mapping and the AI Fix Bundle, a versioned JSON that another agent reads to patch the code. A scanner that did not run shows up in `scanners_skipped` with the reason; a partial run becomes an INFO finding; a scan where nothing ran ends `FAILED`. Zero findings only means "clean" when `coverage_complete` is `true`.

## 2. Context: who uses it and what it depends on

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/diagramas/contexto.en.escuro.svg">
  <img alt="System context: the operator, the development team and an AI agent around RoqueShield, with authorized targets, the LLM provider, RoqueOS and DefectDojo outside" src="assets/diagramas/contexto.en.claro.svg">
</picture>

Three kinds of actor reach the system:

- **The security operator** registers the target, declares the authorization (`authorization_ref`), starts the scan and reviews the findings before signing the report.
- **The development team** receives triaged findings with business impact and suggested remediation, without opening the tool.
- **An AI agent** (Claude Code, Cursor, a CI job) reads the AI Fix Bundle through the CLI, the REST API or MCP, patches the code and asks for another scan. This is why the bundle is a versioned contract and not a rendered page.

Outside the boundary: the **targets**, of seven asset types (`host`, `url`, `domain`, `port`, `image`, `repo`, `k8s_resource`, in `orchestrator/domain/schemas.py`); the **LLM provider** (Anthropic, OpenAI, OpenRouter, or a local endpoint such as Ollama or LM Studio, all through `litellm`); **RoqueOS**, which can embed RoqueShield as an admin app; and **DefectDojo**, an optional export target.

## 3. Containers: the processes

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/diagramas/containers.en.escuro.svg">
  <img alt="Containers: orchestrator and worker from the same image, Postgres, Redis, ZAP, Trivy, the Kali toolbox and the opt-in services" src="assets/diagramas/containers.en.claro.svg">
</picture>

| Process | Image | Role |
| --- | --- | --- |
| orchestrator | `docker/images/orchestrator/Dockerfile` | FastAPI on `:8080`. Validates scope, writes the audit record, enqueues the job, streams progress over SSE, serves the web UI |
| worker | same image, `arq orchestrator.jobs.queue.WorkerSettings` | Runs `run_scan_job` and `run_exposure_job`: executes the adapters, calls the LLM, writes the report |
| postgres | `postgres:16-alpine` | `targets`, `scans`, `findings`, `finding_status`, `assets`, `asset_observations`, `evidence_snapshots`, `evidence_links`, `command_approvals`, `users`, `ai_runs`, `audit_log`, `app_settings`. SQLite in dev and in the default standalone |
| redis | `redis:7-alpine` | The `arq` queue |
| zap | `zaproxy/zap-stable` | DAST. Spider and passive scan; active scan only with the `full` or `active` profile |
| trivy | `aquasec/trivy` in server mode | Container images and repository dependencies |
| kali-toolbox | `docker/images/kali-toolbox/Dockerfile` | Optional sidecar, the operator container: Hermes and its runner when `HERMES_RUNNER_TOKEN` is set, and where the leashed loop's commands run (section 8) |
| greenbone, ollama, phoenix, caddy | `docker/compose.*.yml` | Opt-in: network VAS, local LLM, LLM tracing, TLS proxy |

The split that matters is **orchestrator versus worker**: the same image with a different entrypoint. That is what lets `POST /scans` return `202` in milliseconds while the scan takes half an hour.

`docker/compose.agent.yml` declares a `cai-expert` container from the era when the investigation ran on the external `cai-framework`. It is not operational: the install line in its Dockerfile ends in `|| true`, the compose file runs `sleep infinity`, and nothing in the code calls it. The investigation loop now runs inside the orchestrator (section 8).

## 4. Components: inside the orchestrator image

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/diagramas/componentes.en.escuro.svg">
  <img alt="Components of the orchestrator: API layer, domain rules, orchestration, adapters, AI and reporting" src="assets/diagramas/componentes.en.claro.svg">
</picture>

| Module | What lives there |
| --- | --- |
| `api/routers/` | 17 routers: `targets`, `assets`, `scans`, `findings`, `evidence`, `approvals`, `reports`, `exposure`, `investigate`, `health`, `ui`, `users`, `auth`, `conta`, `settings`, `system`, `mcp`. The contract is frozen in `docs/openapi.json` and checked by `scripts/openapi_snapshot.py --check` |
| `api/deps.py` | `get_principal`: resolves `X-API-Token` (service or per-user token), `Authorization: Bearer` (OIDC session) or the `rs_session` cookie of the web UI, and `require_permission` for RBAC |
| `domain/schemas.py` | `Target`, `Finding`, `AITriage`, `RawResults`, `AssetType`. `Finding.deduped_key` is `sha256(target::rule[::discriminator])[:32]` |
| `domain/target_validator.py` | The scope gate (section 10) |
| `domain/scrubber.py` | Redaction before any text goes to an external LLM (section 7) |
| `domain/dedup.py` | `heuristic_dedup`: keeps the highest severity per `deduped_key` (ties: confidence, then tool, rule and id) and returns the list sorted by severity and key, the same for any input order |
| `jobs/pipelines.py` | `resolve_scanners`, the adapter factory in `_build_adapters`, `_run_adapter` (the lifecycle) and `run_scan` |
| `jobs/exposure.py` | The OSINT pipeline, which instantiates its adapters directly |
| `adapters/` | 15 adapters implementing the `ScannerAdapter` Protocol of `adapters/base.py` |
| `ai/` | `gateway.py` (litellm), `analyzer.py` (triage), `agentic/` (the two investigation engines: Hermes's launcher, stream parser and live aggregator, and the project's own loop with its leash), `observability.py` (log ring buffer and SSE), `eventos.py` (the worker-to-API event channel over Redis), `ao_vivo.py` (the triage as the model writes it), `agente_ao_vivo.py` (each investigation attempt as it happens) |
| `reporting/` | `renderer.py` (technical and executive HTML), `compliance.py` (OWASP, PCI DSS, LGPD), `exporters/ai_bundle.py`, `exporters/defectdojo.py` |
| `persistence/` | SQLModel models and the Alembic migrations `0001` to `0014` |
| `audit/logger.py` | `log_audit_event`, append-only |
| `standalone/` | The supervisor and first-boot secrets of the single-container image (section 11) |

**What runs, and when.** The scanner list is never free-form. `resolve_scanners(requested, asset_type, profile)` applies, in order: the caller's explicit list, then the UI profile (`web`, `network`, `full` in `_PROFILE_SCANNERS`), then the default for the asset type (`_DEFAULT_SCANNERS`). The result is always filtered by what each adapter accepts (`_SCANNER_ASSET_SUPPORT`). Before this filter, an incompatible scanner was instantiated, raised `ValueError`, the error was swallowed and the scan closed with zero findings. An unknown name and a target no scanner accepts come back with the reason from `resolve_scanners_com_motivo`: `POST /scans` refuses them with 422, and `run_scan` writes them to `scanners_skipped`. A known scanner that does not apply to the target type just stays out (it is logged, not a coverage gap): the RoqueOS UI sends `["nmap", "zap"]` for every type, and the scan runs the ones that apply. The profile must be one of `PERFIS_DO_SCAN` (`web`, `network`, `full`, `active`, `exposure`); `exposure` hands the target's domain to the OSINT pipeline (`jobs/exposure.py`) and records the result in the same scan. `cai scan` goes through the same gates and the same audit event as `POST /scans` (`gates_do_scan`, `scanners_do_scan`).

The factory builds nine scanners. The other six adapters belong to the OSINT pipeline or to no pipeline at all:

| Scanner | Built by | Asset types | What it finds |
| --- | --- | --- | --- |
| `semgrep` | factory | repo | SAST: injection, SSRF, path traversal, weak crypto, deserialization. The only one that reads the source code |
| `gitleaks` | factory, exposure | repo | Committed secrets |
| `trufflehog` | factory, exposure | repo | Committed secrets, checking whether the credential still works |
| `checkov` | factory | repo | IaC misconfiguration (Terraform, CloudFormation, Kubernetes, Dockerfile) |
| `trivy` | factory | image, repo | CVEs in dependencies and OS packages, embedded secrets, misconfiguration |
| `nmap` | factory | host, port, url, domain | Open ports and service versions |
| `zap` | factory | url, host, domain | DAST; active scan (real injection payloads) only with the `full` or `active` profile. The daemon is shared: each scan first drops its target's site node and alerts (otherwise a re-scan did not crawl and old alerts came back), and auth headers are scoped to the target's origin and removed at cleanup |
| `nuclei` | factory | url, host, domain | Templates for known CVEs, exposed panels, default credentials |
| `greenbone` | factory | host, domain | Network VAS (OpenVAS). Needs the Greenbone stack and its feed |
| `github_exposure` | exposure | n/a | Dorks against public GitHub repositories |
| `dnstwist` | exposure | domain | Typosquatting |
| `shodan` | exposure | domain | Internet exposure, needs `SHODAN_API_KEY` |
| `subdomain_takeover` | exposure | domain | Dangling subdomains |
| `censys` | none | n/a | Implemented and tested, not constructed by any production path |
| `kube_bench` | none | k8s_resource | Implemented and tested, not constructed by any production path |

**SAST without the registry.** Semgrep's `--config auto` refuses to run with `--metrics off`, which this project requires; the `p/...` packs are downloaded at scan time and, on a restricted network, Semgrep exits 0 with zero rules. So the image ships `semgrep-rules` in `/opt/semgrep-rules`, pinned by commit, with `semgrep --validate` per language directory as a build gate (`docker/images/orchestrator/Dockerfile`). The adapter loads only the directories for the languages present in the checkout; TypeScript also loads the JavaScript directory, where almost every rule that matches TS lives (with TypeScript alone the pinned set ran 13 rules and found nothing). `orchestrator/adapters/regras_semgrep/` adds RoqueShield's own rules to every scan, one per gap the effectiveness ruler measured (command injection in Java and C#, Go `InsecureSkipVerify`, Python weak randomness and Flask XSS), and `_corrigir_cwes` fixes package rules whose CWE metadata is wrong (command execution shipped as code injection). The image and the CI ruler build the ruleset with the same script, `scripts/semgrep_ruleset.sh`. `SEMGREP_RULES_DIR` points elsewhere for a custom ruleset. Licenses are in `NOTICE` (engine LGPL-2.1, rules under the Semgrep Rules License v1.0).

## 5. The adapter lifecycle and the silence contract

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/diagramas/codigo.en.escuro.svg">
  <img alt="Adapter lifecycle in _run_adapter: health, start_scan, poll, fetch_results, normalize, coverage gaps and cleanup, each with its error exit" src="assets/diagramas/codigo.en.claro.svg">
</picture>

Every adapter implements five async methods (`health`, `start_scan`, `poll`, `fetch_results`, `normalize`) plus an optional `cleanup`. `_run_adapter` in `jobs/pipelines.py` drives them, and every step has an explicit error exit:

1. `health()` false → `AdapterUnavailableError`. `health()` must do a real round-trip and never raise: constructing an SDK client proves nothing about a credential.
2. `start_scan()` returns a handle without `native_id` → `AdapterUnavailableError`.
3. `poll()` every 5 s, up to 1800 s. `FAILED`, `CANCELED` or timeout → `AdapterUnavailableError`. `poll()` reads the task's result, not just `task.done()`: finishing is not succeeding.
4. `fetch_results()` raises `ScanIntegrityError` on an absent, empty or unparseable report, never returns `{}`.
5. `normalize()` produces canonical `Finding` objects.
6. `RawResults.coverage_gaps` becomes one INFO finding, in this one place.
7. `cleanup()` runs in `finally`, even when a previous step raised.

Every failure lands in `scanners_skipped[name] = reason`, which the API, the report, the AI Fix Bundle and the UI all show.

The three levels, and never silence:

| Situation | What the adapter does | Where the user sees it |
| --- | --- | --- |
| Ran and found nothing | returns `[]` | no findings, complete coverage |
| Could not verify | `raise ScanIntegrityError` | `scanners_skipped`, `coverage_complete: false` |
| Verified in part | fills `RawResults.coverage_gaps` | an INFO finding in the report |

This rule exists because the defect showed up in nine adapters with the same shape: the tool did not run, the error became `[]`, `{}` or a fabricated success dictionary, and the report presented it as a clean target. The history and the concrete rules (read the return code, use `read_jsonl`, paginate, close network egress by default) are in [EXTENDING](EXTENDING.md).

**The mechanism.** `scripts/check_no_silence.py` (CI job "Contrato do silencio") parses the AST of `adapters/`, `jobs/` and `reporting/exporters/` and fails on an `except` that ends empty inside the scan lifecycle, a `poll()` that decides on `task.done()` alone, and a success dictionary fabricated inside `except`. The only escape is `# silencio-ok: <reason>` on the `except` line. The four ways an adversarial audit walked around the first version are tests in `tests/unit/test_gate_do_silencio.py`. The other side, proving the tools actually find things, is the `efetividade` CI job (`tests/integration/test_efetividade_e2e.py`).

**The signal has to reach the screen.** Fixing the adapters was half. `_persist_findings` now writes `scanners_ran`, `scanners_skipped` (migration `0007`), `errors`, `report_path` and `finished_at`, and sets `FAILED` when nothing ran. Coverage tests assert on persisted data (`tests/integration/test_cobertura_persistida.py`), because a mock of the structure once kept the suite green while the API answered `coverage_complete: true` for a scan where nothing ran.

## 6. The scan pipeline

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/diagramas/esteira.en.escuro.svg">
  <img alt="The scan pipeline: three gates at POST /scans, 202 and the queue, the phases of run_scan, and the four outputs" src="assets/diagramas/esteira.en.claro.svg">
</picture>

**Three gates before any packet leaves** (`api/routers/scans.py`):

1. **Scope.** `validate_target_value()` on the target, again at scan time, and on any `openapi_url`. Out of scope is a 403 (`target rejeitado pela policy: ...`, target refused by policy) and the scan is not created.
2. **Authorization.** With `REQUIRE_AUTH_REF=true`, a scan without `authorization_ref` is a 403.
3. **Audit.** `scan.create` goes into `audit_log` in the same commit as the scan row. Either both exist or neither does.

Scanner options go through a closed list (`domain/opcoes.py`, 422 otherwise): a free-form dictionary used to become `nmap` argv and `nuclei` or `semgrep` paths.

Credentials for authenticated scanning (`auth.headers`, `auth.openapi_url`) are split off by `split_scan_auth`: they travel to the worker as an ephemeral job argument, reach only `zap` and `nuclei`, are never written to `scans`, and are redacted in the audit record by `redact_audit_auth`.

Then the API answers `202`, `arq` enqueues `run_scan_job` (job id `scan-<uuid>`) and the worker runs `run_scan`. The phase is written to `scans.current_phase` and emitted on the stream:

| Phase | What happens |
| --- | --- |
| `queued` | The scan row goes to `RUNNING` |
| `<scanner>_running` | Up to `SCAN_ADAPTER_CONCURRENCY` adapters run together (default 3; 1 runs them in sequence). The phase is the first scanner in the requested order that has not finished, so it only moves forward and never marks a running scanner as done; a later scanner that already started still shows as pending |
| `dedup` | `heuristic_dedup` |
| `ai_triage` | `triage_batch` on every finding, low and info included (section 7) |
| `reporting` | The technical HTML is rendered **before** persistence, on purpose: its path has to exist to be written on the scan row, or `GET /reports/{id}` returns 404 |
| `persisting` | `_persist_findings`: findings, coverage, errors, final state, and the asset inventory |
| `done` or `failed` | `failed` when scanners were skipped and none ran |

**The asset inventory** (`domain/assets.py`, `assets` and `asset_observations`, `GET /inventory`) persists what the engagement sees **across** scans. Each finding carries the asset it is about in its own `target` (nmap emits a `port` asset, ZAP a `url`), so `_persist_findings` reads that structured identity, upserts one row per asset keyed by a deterministic `asset_key` (same host, port or URL in two scans is the same row, same stable id), records one observation per scan, and sets `FindingRow.asset_id`. The value is run through the scrubber before it becomes the key or reaches the database, so a URL with `?cpf=` or `?access_token=` never lands in the inventory in clear (it would outlive the scan, since assets persist). The scan target itself counts as seen only when a scanner that sees its type ran: a `failed` scan with nmap skipped does not mark the host as present. `coverage_complete` on each observation is per asset type, by the same rule. Search (`q=`) is case-insensitive on both databases, with `%` and `_` escaped. The silence contract applies: an asset absent from a later scan is "disappeared" only if a scanner that sees that asset type ran; with that scanner skipped it is "not verified", never "gone" (`classificar_presenca`). The cross-scan verdict itself is served by the diff (Frente B); the inventory is the data it stands on.

**Evidence that holds up** (`evidence/`, `evidence_snapshots` and `evidence_links`, `GET /evidence/*`) is content-addressed and write-once. When findings persist, each `Evidence` becomes a blob named by the sha256 of what is written: the body is run through the scrubber **before** it is cut to 16 KB, hashed and stored, so what lands on disk carries no CPF, card number or token, not even a token split by the cut. `original_sha256` is a keyed HMAC of the original (`hmac-sha256:v1:`, key derived from `SECRETS_KEY`, empty without it), never a plain SHA-256: the original differs from the redacted body only in low-entropy fields, so a plain hash would let anyone brute-force the CPF back. The encrypted-original mode is an opt-in, `EVIDENCE_ENCRYPT_ORIGINAL`, that needs `SECRETS_KEY` (the boot refuses it without one); reading a decrypted original needs `config:manage` and is audited as `evidence.read_original`. Every read verifies the hash and refuses a body that does not match (`store.get`), and the bundle (`GET /evidence/bundle/{scan_id}`) is a zip with a manifest of hashes where a missing or corrupt body fails the whole download; a body shared by two findings goes in once, and a bundle above 5,000 bodies or 256 MB is refused with 413 instead of being built in memory. The snapshot row is append-only (the `evidence_snapshots_no_update` trigger on Postgres, migration `0011`); retention (`EVIDENCE_RETENTION_DAYS`, `POST /evidence/purge`) deletes the body and keeps the hash and the record, audited as `evidence.purge` even when it fails halfway, and it runs on its own once a day in the worker (`evidence_retention_job`, 03:17 UTC; `EVIDENCE_RETENTION_DAYS=0` keeps everything). A body still used by a snapshot inside retention is kept, and so is a body written or reused in the last hour, so a capture that has not committed yet does not lose its proof. The evidence text is also redacted in the two other places it rests: `findings.payload` and the technical HTML report (`domain/redacao.py`); the evidence capture still receives the original, because it is the one that chooses between redacting and encrypting it. Inventory and evidence are accessories of the findings: each runs in a savepoint inside `_persist_findings`, so a failure there cannot cost the scan its findings, and it is written to the scan's `errors` (not only to the log).

**Outputs.** The technical HTML (written to `REPORTS_DIR`, `GET /reports/{id}`), the executive HTML (built on request, `GET /reports/{id}/executive`, with a coverage block before the posture grade), the compliance JSON (`GET /reports/{id}/compliance`: OWASP Top 10 2021, PCI DSS 4.0, LGPD, CWE Top 25 and a posture grade A to F that is never better than D with an open critical) and the AI Fix Bundle (`GET /reports/{id}/ai-bundle`, schema 1.0.0, see [AI-FIX-BUNDLE](AI-FIX-BUNDLE.md)). PDF, Markdown and CSV are built in the browser by the web UI from the bundle (`web/src/utils/pentest/`); the orchestrator has a `render_pdf()` that nothing calls.

**Live progress.** `GET /ui/api/events` streams `phase` and `log` events as `text/event-stream`. The events come from a ring buffer of 1000 entries in the orchestrator process (`ai/observability.py`). The scan runs in the worker, so the worker publishes each phase and log line on the Redis pub/sub channel `roqueshield:eventos` (`ai/eventos.py`) and the API subscribes to it in its lifespan; before this, everything the worker emitted stayed in the worker and the stream carried only the API's own log. The job binds `scan_id` to every log line, and a stream opened with `?scan_id=` carries only that scan's lines. It is live telemetry, not a record: what is published while nobody listens is lost, and the phase also goes to the database. A `?token=` query parameter is accepted on that route only, and only with the `APP_TOKEN`, because `EventSource` cannot send headers; the standalone UI uses its session cookie instead.

**Sent code** (`POST /code/{projeto}/uploads`, `domain/codigo.py`, `codigo_enviado.py`) is how a tree that no git URL reaches gets scanned: code an agent has not committed yet, or a private repository the worker has no credential for. The client sends a raw `.tar.gz`; the API reads only its index and refuses, before extracting anything, a path outside the root, a link pointing outside, a device, a compression bomb (file count and uncompressed size from the headers) and an archive with no file. The tarball waits in `DATA_DIR/code/` (shared by API and worker) and is single use. The scan target is `code://<project>`, and `POST /scans` requires the matching `code_upload_id`: a `code://` target without code would close with zero findings. The worker extracts it again under the same checks plus the `tarfile` `data` filter, makes it a git repository with one commit (the repository scanners clone and walk history), runs the adapters on that folder, and rewrites every finding's target from the temporary path to `code://<project>/<file>`, dropping the snapshot commit from the dedup discriminator (gitleaks' fingerprint starts with it). That keeps a finding's `deduped_key` stable across uploads. The history did not come, so an INFO coverage finding says so. The tarball and the folder are deleted when the scan ends; an upload never scanned goes after `CODE_UPLOAD_TTL_HOURS` (hourly cron). An upload that cannot be prepared puts every scanner in `scanners_skipped` and the scan ends `failed`.

**The gate** (`GET /scans/{id}/gate`) turns a finished scan into a verdict for CI or an agent: `aprovado`, `reprovado`, `nao_medido` (incomplete or unknown coverage, never approved) or `em_andamento`. By default only a finding absent from the baseline (the latest earlier `done` scan of the same target with complete coverage) at or above `fail_on` fails it, so a repository's existing debt does not make the gate fail on day one. Findings whose status is signed off (`false_positive`, `risk_accepted`, `wont_fix`, `resolved`) are left out.

**The exposure scan** (`POST /exposure/scan`, `jobs/exposure.py`) is a separate, read-only pipeline over public data: GitHub dorks, then `gitleaks` and `trufflehog` on the top repositories found (each secret keeps the repository it came from in `Target.label` and, in `Target.public`, the visibility GitHub answered, because a token can also see private repositories), `shodan` when there is a key (`hostname:` for the domains, plus `org:` when the company has a name of its own), `subdomain_takeover` on each domain, and `dnstwist` last. `dnstwist` is what queries DNS the most: it goes through `adapters/_dnstwist_ritmo.py`, which caps it at 40 queries per second (about 100 seconds per domain), and it starts only after the AI triage of everything else, so a slow resolver cannot take the other vectors down. Its own findings are triaged right after. Each vector that does not run goes to `scanners_skipped`, the same contract.

## 7. AI triage and the scrubber

**The gateway** (`ai/gateway.py`) is the only entry point to an LLM, through `litellm`: `complete`, `complete_json` and `complete_with_tools`. It marks large system prompts for Anthropic prompt caching, omits `response_format` for local endpoints that reject it, and writes every call (model, tokens, latency, success, error) to `ai_runs`, failures included. When the primary model fails with a network or service error, it tries `LLM_FALLBACK_MODEL`. A fallback with a bare model name (no provider litellm recognizes, such as `qwen3.6-35b-200k`) is another model on the primary's own OpenAI-compatible server: it inherits `LLM_API_BASE` and goes as `openai/<name>`, so it stays local. If the primary was local (`LLM_API_BASE` set) and the fallback is cloud, that crossing is logged, and with `ALLOW_CLOUD_FALLBACK=false` it is refused: the triage fails instead of sending findings out.

**Triage** (`ai/analyzer.py`, `triage_batch`) sends findings in batches of 6, several batches at once (`AI_TRIAGE_CONCURRENCY`; on `0`, 1 for a local endpoint and 4 for a cloud provider; a batch that fails gets the deterministic triage with the reason, without taking the others with it), and fills `Finding.ai_triage`: adjusted severity, rationale, business impact, suggested remediation, OWASP category, likely false positive. The scanner's own `Finding.severity` is never overwritten. The model also receives the repository and whether it is public: a signing key, an API key or an application login in a public repository has already leaked and stays at `high` or above. Outside the exposure scan nobody checks the visibility, so it goes as `null` and the model is told not to assume it. `run_scan` passes `skip_severities=set()`, so every finding is triaged: a hardened target yields only low and info findings, and skipping them meant the AI never ran. Without a key and without a local endpoint, the triage is not attempted; each finding gets a deterministic triage that says the AI was not configured, instead of a red error on every scan.

**The triage, live** (`ai/ao_vivo.py`). A batch on a local model takes about a minute, and the screen used to show "batch sent" and then, a minute later, the recorded call, with nothing in between. When `triage_batch` passes `ao_vivo` (batch number, batch count, findings in the batch), the gateway asks the model for a stream and publishes a snapshot of each call every half second: the state (`aguardando` until the first token, `gerando`, `concluida`, `falhou`), the time to first token, the chunks received, the reasoning (the provider's `reasoning_content`, or the `<think>` block Qwen and DeepSeek write inside the text) and the answer. At the end, `stream_chunk_builder` rebuilds the same response the non-stream call would return, so parsing and `ai_runs` do not change; a stream that closes without a chunk is a failure, not an empty answer. The triage runs in the worker and the screen reads the API, another process, so the snapshot lives in Redis (`rs:ia_ao_vivo:<scan_id>`, a hash with one field per call, expiring after 6 hours) and is read by `GET /ui/api/scans/{id}/ai-live`. It never goes to the container log or the database. The text is run through the scrubber before it is published, and each field keeps only the last 24,000 characters. If Redis does not answer, the triage goes on and the route returns `disponivel: false`, so the screen says the live view is unavailable instead of showing a silent model. Each snapshot also carries what was asked (`pedido`): the findings of the batch (id, title, tool, severity) and the full system and user messages, already scrubbed when the finding was compacted and scrubbed again on the way out, keeping the first 16,000 characters. After the answer is reconciled, `analyzer.py` publishes the result per finding (`rs:ia_ao_vivo:<scan_id>:resultados`, keyed by the batch's `rodada`): severity before and after, false positive, OWASP category and the rationale, or `sem_triagem` for a finding the model did not answer, which will get the deterministic triage. The route attaches it to the call of that batch that answered, so the screen reads the decision without parsing the model's JSON.

**The scrubber** (`domain/scrubber.py`) redacts CPF, CNPJ, card numbers (with a Luhn check), CVV, e-mail, Brazilian phone numbers, JWTs, AWS keys, GitHub tokens (`ghp_`, `gho_`, `ghu_`, `ghs_`, `ghr_`, `github_pat_`), Slack tokens (`xox?-`), the value of password and secret assignments, `Authorization` headers and `Cookie` / `Set-Cookie` values. It runs on the free-text fields the triage sends (title, description, evidence), on what the investigation loop sends, on the AI Fix Bundle before it is served, and on audit metadata. With a local model the findings never leave the machine; with a cloud model the scrubber is the barrier. Changing its patterns requires review by the DPO (see `CLAUDE.md`).

**Deduplication.** `heuristic_dedup` is deterministic. A semantic, LLM-based `semantic_dedup` exists in `domain/dedup.py` and is not called by the pipeline.

## 8. The agent: Hermes, the leashed loop and the Kali sidecar

`POST /investigate/{finding_id}` takes one finding and investigates it in depth, on one of two engines. `investigate_finding()` in `ai/agentic/cai_expert.py` picks per request:

| Engine | When | What bounds it |
| --- | --- | --- |
| **Hermes** ([Hermes Agent](https://github.com/NousResearch/hermes-agent) in the operator container) | `AGENT_ENABLED`, `HERMES_RUNNER_URL` + `HERMES_RUNNER_TOKEN` and `LLM_API_BASE` set, and a network target | the scope check before launch, the container's `cap_drop: ALL`, `--max-turns`, a 30-minute cap; no per-command leash |
| **The project's own loop** (litellm plus the executor) | otherwise, and when the runner is unreachable | the leash, `dry_run`, `AGENT_LIVE_EXECUTION` |
| **A single-prompt opinion** | `AGENT_ENABLED=false`, or the loop raised | no execution |

A target out of scope is a refusal on both engines; it never moves to the other one.

### Hermes and its subagents

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/diagramas/hermes-subagentes.en.escuro.svg">
  <img alt="The orchestrator checks scope and launches; the runner in the operator container runs Hermes and returns raw lines; Hermes delegates to subagents that write their own transcripts" src="assets/diagramas/hermes-subagentes.en.claro.svg">
</picture>

Decided on 2026-12-03 and in production inside RoqueOS since 0.7.16: the agent gets a shell and the whole Kali toolset instead of a command allowlist, and the scope is meant to be held by a perimeter around the container. Four pieces, each with one job. `hermes_launcher.py` checks the target with `validate_target_value` before anything else, asks the runner to launch, polls it every 0.8 s, and publishes the live document to Redis. `docker/images/kali-toolbox/runner.py`, inside the operator container, starts `hermes chat --format stream-json --yolo`, tails the files Hermes writes per subagent, and returns every line raw over HTTP with a token, with no host port; it never talks to Redis or parses anything. `hermes_stream.py` parses the stream and the subagent transcripts, raising on an unreadable line. `hermes_ao_vivo.py` aggregates the events into the same live document the loop uses, with two new step types: `ferramenta` (a tool call) and `delegacao` (one `delegate_task`, with one entry per subagent carrying the goal and context it was given, its internal steps live, and its result). Hermes decides when to delegate; the image allows 4 subagents per run, one level deep, and each launch fixes how many run at the same time to `HERMES_SUBAGENTES_SIMULTANEOS` (2 by default, the parallel requests the home model serves). The screen draws one node per subagent. `POST /investigate/{finding_id}/stop` reaches the process inside the container, and the runner, as PID 1, reaps the zombies Hermes leaves behind. The objective is an attacker's: explore the breach, exploit it, pivot and measure how far one reaches — not just confirm it exists. The outcome of each run (confirmed, exploited, access gained, impact, attack chain) is persisted in the `exploitations` table and compiled into the report's exploitation chain. [HERMES](HERMES.md) has the full flow.

How subagents are created, their lifecycle, what bounds them, how they communicate, the live graph, the stop, the runner's HTTP contract, the configuration and the limits are in **[HERMES.md](HERMES.md)**. Since 0.7.18, `dry_run=true` never routes to Hermes (it has no plan-without-executing mode, so the leashed loop plans instead), a Hermes run writes its commands to `investigate.commands` in the audit trail, and its verdict reaches `final_assessment`. One limit matters before turning the engine on: there is no egress filter yet, so after the scope check at launch the container reaches whatever `cai-net` reaches.

### The project's own loop and the leash

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/diagramas/agente-kali.en.escuro.svg">
  <img alt="The Kali toolbox sidecar, the executor leash and the investigation loop" src="assets/diagramas/agente-kali.en.claro.svg">
</picture>

When Hermes is not the engine, `ai/agentic/cai_expert.py` runs a ReAct loop on `complete_with_tools` (model `LLM_INVESTIGATION_MODEL`, or `LLM_MODEL` when empty): the model proposes a command through the `run_command` tool, the executor decides, the output comes back into the context, and it repeats until the model calls `conclude` or reaches `max_steps` (default 10, capped at 12). With `AGENT_ENABLED=false`, or if the loop raises, it falls back to a single prompt with no tool use.

When the finding's target is not a host (asset type `repo`, `image` or `k8s_resource`, or a `code://<project>/<file>` target from an uploaded project), the loop runs as a code reviewer: the model is offered only `conclude`, the system prompt tells it to judge the code in the evidence (data source, sanitization, reachability, exploit path, fix), and the executor refuses any network command against that target with a reason that names the cause. Before 0.7.9 the agent tried `curl`, `nmap` and `whois` against the project name and the leash answered with a misleading project-validation error.

**The investigation, live** (`ai/agente_ao_vivo.py`). An investigation in attacker mode takes minutes (Hermes exploiting, pivoting and delegating to subagents), so since 0.7.21 the `POST` answers 202 at once and the investigation runs as a background task in the API process (`?aguardar=true` keeps the old blocking 200 for scripts). While it runs, it publishes one document per investigation to Redis (`rs:agente_ao_vivo:<id>`, plus `rs:agente_ao_vivo:achado:<finding_id>` pointing to the latest one, both expiring after 6 hours), rewritten whole at each step: what the agent was asked (scrubbed), the state (`pensando` while waiting for the model, `agindo` while a command is at the leash, `concluida`, `falhou`), the turn, and the steps in order, each tagged with the turn it was born in: `pensamento` (the text the model wrote before acting), `comando` (argv, phase, hypothesis and the leash's decision: `pendente`, `recusado`, `planejado` under dry_run, or `executado` with the exit code and the scrubbed output, keeping the last 6,000 characters), `veredito`, `limite` and `erro`. `GET /ui/api/findings/{id}/agent-live` reads it, and the screen draws it as a graph of attempts (one column per turn, one node per command, colored by the leash's decision) over a timeline. Each turn also goes to the model in streaming mode with the scan's `scan_id`, so the model's text appears word by word in the triage's live panel, tagged with the turn; `stream_chunk_builder` rebuilds the `tool_calls` as the non-stream call would. Before 0.7.21 the `POST` held the request for the whole run and the RoqueOS proxy gave up first, so the screen said the investigation had not started while the engine kept going; now the screen follows the live document from the first second until the published state is final. If the background run dies, the document is closed as `falhou` with the error (a new one is published when the engine never got to publish), and the failure is audited as `investigate.failed`. Known limit: the task lives in the API process, so restarting the API during a run loses it. The screen also has an instructions field with ready-made starting points (delegate to subagents, pivot as far as possible, prove data impact), prefilled with delegation: without asking, Hermes solves a simple finding alone and opens no subagent. The live document is a window, not the record: what is audited is still `investigate.run` and `investigate.commands` in the `audit_log`.

**Real execution is off by default on this loop.** The request's `dry_run` defaults to `true`: commands are planned and returned, never executed. `dry_run=false` requires `AGENT_LIVE_EXECUTION=true`, which defaults to `false`, and a caller with `config:manage` (admin). With the flag off, the route answers 403 with:

```
execução real do agente desligada (AGENT_LIVE_EXECUTION=false): use dry_run=true para ver os comandos planejados
```

(real agent execution is off; use `dry_run=true` to see the planned commands). `run_in_kali` applies the same lock again, for any other caller. The route requires `scans:run`, is rate limited, writes `investigate.run` to the audit trail before running, and writes `investigate.commands` with every decision afterwards.

**Human approval, mode `ask`** (`approvals/`, `command_approvals`, `GET /approvals`, `POST /approvals/{id}/approve`|`/deny`) sits between the plan and execution without touching the leash: the leash decides first, and what it lets through becomes a pending record a person approves or denies. The timeout denies: a request past its `expires_at` is marked `expired` and `esta_aprovado` answers no, so the lock defaults to barring, not passing. Four eyes (`APPROVAL_FOUR_EYES`, on by default) stops the proposer from approving their own command: approving needs a named user (the `APP_TOKEN` service principal never approves), a recorded proposer, and a different e-mail (case-insensitive). Every transition is one conditional `UPDATE ... WHERE status = 'pending'`, so two concurrent decisions cannot both win. The request and every decision go to the audit trail (`command.request`, `command.approve`, `command.deny`); deciding needs `commands:approve` (ADMIN only). No LLM judge, by design: a model approving a model is not human approval. An approval is bound to the exact command and spent once: the request stores an HMAC of the original command, and the execution point must call `consumir(approval_id, command)`, a single conditional `UPDATE ... approved -> consumed` that matches the HMAC, so a different command, or the same one twice, gets no. Whoever approves reads the original through `GET /approvals/{id}/command` (audited as `command.read`, the original is kept encrypted with `SECRETS_KEY`); approving a redacted command whose original was not kept is refused, because approving what one cannot see is not human approval. **Not wired to execution yet:** nothing in the orchestrator calls `criar_pendencia` or `consumir` today, so no command waits for approval and an empty `GET /approvals` means nobody asked. The executor of Frente M is meant to call it; until then this is the mechanism, not the control. The route only moves the pending state; it never runs the command.

**The leash** is `ai/agentic/executor.py`, `check_command()`, a pure function. In order:

1. **Binary.** A named deny list in any phase: brute force (`hydra`, `medusa`, `patator`, `ncrack`), undirected exploitation (`msfconsole`, `msfvenom`), heavy fuzzing (`ffuf`, `gobuster`, `dirsearch`, `wfuzz`), DoS (`slowhttptest`, `hping3`, `t50`), destructive commands (`rm`, `dd`, `mkfs`, `shutdown`, `reboot`, `kill`) and shells or interpreters (`bash`, `sh`, `zsh`, `python`, `python3`, `perl`, `ruby`, `nc`, `ncat`). Then a per-phase allow list: `recon` allows `nmap`, `naabu`, `httpx`, `subfinder`, `dig`, `host`, `nslookup`, `whois`, `curl`, `openssl`; `exploit` allows `sqlmap`, `nuclei`, `nikto`, `curl`, `openssl`.
2. **Target required.** No target, no command.
3. **Arguments.** Refused: shell metacharacters (`; | & $ \` > <` and newlines); flags that write to disk, read local files or open a shell, matched by prefix (`-o*`, `--output`, `--os-*`, `--sql-shell`, `--script`, `-iL`, `-iR`, `--proxy`, `--resolve`, `-L`, among others); for `curl`, anything outside an explicit list of permitted options, plus any `@file`; and any URL, host, IP, numeric address form, CIDR or local path in the argv that is not the finding's own target.
4. **Scope.** The target goes through the same `validate_target_value` as the scanners (section 10).

Every decision becomes an `ExecDecision` with the reason, and `to_audit()` puts it in the trail, refusals included.

**Where the command runs.** `resolve_executor()` with `AGENT_EXECUTOR=auto` (default) uses the `cai-kali-toolbox` container when Docker can see it running, and otherwise runs in-process (`local`). Either way the argv is passed as a list to `asyncio.create_subprocess_exec`, never through a shell, with a timeout capped at 180 s and output truncated. In local mode the child gets a minimal environment (`PATH`, `HOME`, `LANG`, `LC_ALL`, `TZ`, `TMPDIR`), so `APP_TOKEN` and the session secret do not reach an `nmap` or a `curl`.

**The sidecar.** `docker/images/kali-toolbox/Dockerfile` starts from `kalilinux/kali-rolling` (not the 12 GB `kali-linux-large` metapackage) and installs a chosen set: nmap, masscan, naabu, amass, subfinder, whois and dnsutils; ffuf, gobuster, dirsearch, sqlmap, nikto, httpx, nuclei; gitleaks, trufflehog; checkov, trivy, kube-bench; dnstwist; gvm-tools and python-gvm; metasploit-framework; and the [Hermes Agent](https://github.com/NousResearch/hermes-agent) (Nous Research, MIT), pinned by tag and commit (`HERMES_VERSION`, `HERMES_COMMIT`) and installed for UID 1000 by its own installer, which brings the Python 3.14 it requires. The build fails under 2000 nuclei templates (`NUCLEI_TEMPLATES_MIN`) and when `msfconsole --version` or `hermes --version` does not run. Since 0.7.11 the image also carries `runner.py`, and since 0.7.16 it sets Hermes's one-shot delegation cap to 4 and checks it at build. With `HERMES_RUNNER_TOKEN` in its environment the container runs the runner as PID 1; without it, `sleep infinity`, and the leashed loop keeps using it through `docker exec`. The image is published apart from the engine (`scripts/release-docker.sh --operador`, `roqueribeiro1988/roqueos-shield-operador`). `scripts/placar_agentes.py` measures both agents against the lab Juice Shop by the challenges its own scoreboard marks as solved, and a run that could not be measured is reported as such, never as zero. It comes up with `docker/compose.scanners.yml`, and inside RoqueOS `roqueos-server` starts it from the operator image. The standalone image does not include it, so there the agent always runs the leashed loop in local mode with the binaries the orchestrator image ships (nmap, nuclei, curl and the scanners).

## 9. Integration surfaces

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/diagramas/integracoes.en.escuro.svg">
  <img alt="Integration surfaces (CLI, REST, AI Fix Bundle, MCP) and the scan, patch, re-scan loop" src="assets/diagramas/integracoes.en.claro.svg">
</picture>

| Surface | Where | Notes |
| --- | --- | --- |
| `roqueshield` CLI | `orchestrator/cliente/cli.py` | API client. `scan start <target> --wait --fail-on high` exits 0 (ok), 1 (findings at or above the threshold), 2 (usage error), 3 (scan did not finish `done` or coverage incomplete). `scan code <folder>` packs a local tree (`cliente/empacotar.py`) and exits by the gate verdict |
| `cai` CLI | `orchestrator/cli.py` | In-process engine, inside the image: `scan`, `exposure`, `serve`, `bundle` |
| REST | `orchestrator/api/` | OpenAPI at `/docs`, snapshot in `docs/openapi.json` |
| AI Fix Bundle | `GET /reports/{id}/ai-bundle` | JSON, schema 1.0.0, stable ids from `uuid5(deduped_key)` |
| MCP | `roqueshield mcp` (stdio) and `POST /mcp` (HTTP) | Tools `list_scans`, `get_scan`, `get_findings`, `get_ai_bundle`, `list_targets`, `gate_verdict`; `scan_code` on stdio only (it reads the caller's disk); `start_scan` only with actions on (`MCP_ALLOW_ACTIONS=true` over HTTP, `ROQUESHIELD_MCP_ACTIONS=1` over stdio). A failed or incomplete scan comes back as an error with the reason, not an empty list |
| DefectDojo | `POST /reports/{id}/export/defectdojo` | Generic Findings Import |

The loop an agent builds with these: scan, read the bundle, patch, scan again, compare `deduped_key` between the two runs. A finding that disappeared was fixed; one that stayed goes back to the patch; a new one is a regression. A scanner that stopped running between rounds shows up in `scanners_skipped` instead of looking like a fix. There is no reusable GitHub Action in this repository. Details in [INTEGRATIONS](INTEGRATIONS.md).

## 10. Scope and authorization

`domain/target_validator.py`, `validate_target_value()`, runs before any scan is enqueued, any target is created, and any agent command runs. It refuses:

- a value starting with `-` (argv injection into a scanner subprocess), and values with backslash, whitespace or control characters (parsers disagree on the host of such URLs);
- URL schemes other than `http` and `https`; repository URLs with embedded credentials;
- **always**, whatever `LAB_ONLY` says: link-local addresses (the cloud metadata service, `169.254.169.254`), and loopback unless the allow list carries the loopback address itself (`127.0.0.1`, `::1`, `localhost`). Inside a container, loopback is RoqueShield itself;
- with `LAB_ONLY=true` (default): hosts in private, loopback, link-local, reserved, CGNAT and similar ranges, IPv6 forms that wrap an IPv4, names that resolve to any of those, and names that do not resolve at all (fail closed), unless the host matches `TARGET_ALLOWLIST`.

`LAB_ONLY=true` does not restrict scans to lab targets: a public host that resolves to a public address passes. What it closes is the internal network. `TARGET_ALLOWLIST` accepts hostnames, IPs, CIDRs and `*.domain` wildcards, comma separated or as a JSON array, and is empty by default; in a regulated deployment it holds the written scope of the engagement. The same gate covers repo hosts (`git clone` runs inside the worker's network) and image registries.

`REQUIRE_AUTH_REF=true` makes `authorization_ref` mandatory on `POST /scans`; the value goes into the audit record. It defaults to `false` in `Settings` and to `true` in `docker/compose.prod.yml`.

Scope and the AI settings can be edited at runtime through `PUT /settings/scope` and `PUT /settings/ai` (`runtime_settings.py`, table `app_settings`). **The environment wins:** a variable set in the process environment locks the field, and the API reports it in `locked`. Policy comes from the deployment, not from whoever has access to the screen. The worker applies the stored values at the start of each job.

## 11. The standalone image and deployment

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/diagramas/infra.en.escuro.svg">
  <img alt="Deployment: the RoqueOS-provisioned stack, the compose stack and the standalone container" src="assets/diagramas/infra.en.claro.svg">
</picture>

There are three ways to run it, from one engine image:

**Standalone, one container** (`docker/images/standalone/Dockerfile`). Built on top of the engine image so the two never diverge in scanner, rules or version. It adds the web UI (`web/`, Vue 3 and Quasar, served at `/`; `/ui` redirects there), Redis, ZAP with the AJAX spider's Firefox, and a `roqueshield` wrapper. The entrypoint is `orchestrator.standalone.supervisor`, a Python process running as UID 1000 that:

1. creates the first-boot secrets in `/data/secrets` (`APP_TOKEN`, `SESSION_SECRET`, `SECRETS_KEY`, `ZAP_API_KEY`, `REDIS_PASSWORD`, `SETUP_CODE`) without printing them;
2. runs `alembic upgrade head` before the API;
3. starts Redis (127.0.0.1 only), ZAP, the API and the worker, restarting any that falls with growing backoff;
4. keeps `APP_TOKEN`, `SESSION_SECRET` and `SETUP_CODE` out of the worker's environment, because the scanners are the worker's children and process hostile content.

Data lives in the `/data` volume, SQLite by default (`/data/shield.db`). The supported install is `install.sh` at the repository root, which publishes the port on `127.0.0.1` only. A variable already present in the environment wins: an external `REDIS_URL` or `ZAP_BASE_URL` turns off the embedded one.

**Production compose** (`docker/compose.prod.yml`). The same standalone image, split into `shield` (API, which migrates), scalable `worker`s, Postgres, Redis and ZAP, with `cap_drop: [ALL]`, `no-new-privileges`, `REQUIRE_IMMUTABLE_AUDIT=true`, `REQUIRE_AUTH_REF` defaulting to `true` and `ALLOW_CLOUD_FALLBACK` defaulting to `false`.

**Development compose** (`docker/compose.yml` plus the opt-in files `compose.scanners.yml`, `compose.greenbone.yml`, `compose.lab.yml` with Juice Shop, DVWA and WebGoat, `compose.observability.yml`, `compose.proxy.yml`, `compose.agent.yml`). Published ports bind to `127.0.0.1`. See [DEVELOPMENT](DEVELOPMENT.md).

**Under RoqueOS**, `roqueos-server` provisions the stack on its own network and reaches the orchestrator through a reverse proxy that injects `X-API-Token` server side; no RoqueShield port is published on the host. That side lives in the RoqueOS repositories, not here.

The engine image builds for amd64 and arm64 and checks each binary's `--version` during the build; the nuclei templates have the same 2000 floor.

## 12. The product inside RoqueOS

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/diagramas/telas.en.escuro.svg">
  <img alt="Interface diagram of the RoqueShield app inside RoqueOS: scans, new scan, scan detail, AI and scope" src="assets/diagramas/telas.en.claro.svg">
</picture>

This figure is an interface diagram, not a capture. Inside RoqueOS the app is admin-only and talks to this API through `/pentest/api/*` on `roqueos-server`. The standalone web UI in `web/` is a port of the same screen, served by RoqueShield itself and authenticated by its own session cookie (with the `X-RoqueShield` header required on writes, against CSRF). The sections are the same in both: scans, new scan (with the authorization declaration and `authorization_ref`), scan detail (summary, execution, AI, findings), AI settings and scope, plus users in the standalone. Real captures of the standalone UI:

![Scan list in the standalone UI](assets/screens/en-US/02-scans.webp)

Two behaviours are security decisions, not UI choices. The stepper follows the phases over SSE with a polling fallback, so a stream that fails to open does not freeze the screen. And the scope screen edits the same gate the server applies at `POST /scans`: there is no path where the screen allows something the server refuses.

## 13. Security and compliance

| Control | Mechanism | Where |
| --- | --- | --- |
| Immutable audit trail | `audit_log` with the `audit_log_no_update` trigger (`audit_log_immutable()`) rejecting `UPDATE` in Postgres; every sensitive action writes before it mutates | migration `0004`, `audit/logger.py` |
| Refuse a mutable trail | On SQLite the trigger does not exist; the boot logs `audit.mutable_trail`, and `REQUIRE_IMMUTABLE_AUDIT=true` refuses to start | `main.py`, `config.py` |
| Refuse an example token | The boot refuses an empty or example `APP_TOKEN`, which maps to a service ADMIN; `ALLOW_INSECURE_APP_TOKEN=true` is the dev-only escape | `config.insecure_boot_errors` |
| Scope | `validate_target_value`, section 10 | `domain/target_validator.py` |
| Authorization reference | `REQUIRE_AUTH_REF` | `api/routers/scans.py` |
| Identity | Service token (`hmac.compare_digest`), per-user tokens stored as SHA-256, OIDC (Entra ID, Keycloak, Okta via authlib), password login with a session cookie in the standalone | `api/deps.py`, `auth/` |
| RBAC | `admin`, `operator` (runs and reads), `auditor` (reads and `audit:read`), `viewer` (reads) | `domain/roles.py` |
| PII and card data | Scrubber before any external LLM, on the bundle and on audit metadata | `domain/scrubber.py` |
| Data sovereignty | Local model via `LLM_API_BASE`; `ALLOW_CLOUD_FALLBACK=false` forbids the local to cloud crossing | `ai/gateway.py` |
| Secrets at rest | AI keys saved through the screen are encrypted with Fernet (`SECRETS_KEY`) and never returned | `runtime_settings.py` |
| Logs | A structlog processor redacts credentials before stdout and the SSE stream | `domain/redaction.py` |
| HTTP headers | CSP on the UI, `X-Frame-Options: DENY`, `nosniff`, `no-referrer` | `main.py` |
| Rate limit | `RATE_LIMIT_PER_MINUTE` (20) per principal on `POST /scans`, `/exposure/scan`, `/investigate` | `api/ratelimit.py` |

Before testing a real asset: written authorization and an agreed window. Metasploit ships in the Kali toolbox since 0.7.7, by a dedicated approval of the maintainer: its reach is bounded by the targets the operator can route to, not by leaving it out. Threats, actors and data flows are in [THREAT-MODEL](THREAT-MODEL.md); to report a vulnerability, [SECURITY](../SECURITY.md).

## 14. Design decisions

| Decision | Discarded alternative | Why |
| --- | --- | --- |
| Three coverage levels (`[]`, `ScanIntegrityError`, `coverage_gaps`) | Empty list on any failure | A broken scanner and a clean target look the same otherwise |
| `coverage_gaps` turned into a finding in `_run_adapter` only | Each adapter emits its own warning | Fifteen adapters remembering is a convention; one place is a mechanism |
| `FAILED` when nothing ran | `DONE` with zero findings | Green is the colour of a clean target |
| Scanner list resolved and filtered by asset type | Instantiate whatever was asked | The incompatible scanner raised, was swallowed, and closed the scan with zero findings |
| Semgrep ruleset in the image, validated at build | `--config auto` or registry packs | `auto` does not run with metrics off; packs need egress a bank does not have |
| Orchestrator and worker from one image | Separate images | One build, one set of binaries; the API answers 202 while the worker scans |
| Report rendered before persistence | Persist first | The report path has to exist to go on the scan row |
| Triage every finding, low and info included | Skip info | Hardened targets produce only low and info; the AI never ran |
| The leash in the executor, a pure function | Rules in the system prompt | A prompt does not contain an agent with a shell |
| Hermes with a shell, bounded by a perimeter around the container (2026-12-03) | Keep only the leashed loop | The leash refused most of what an attacker would try; a defence tool should reach as far as the attack. The perimeter is the part still to build |
| The runner returns raw lines; the orchestrator parses, scrubs and publishes | The runner talks to Redis and parses | No Redis credential and none of the orchestrator's packages in the container that runs an agent with a shell |
| A scope refusal never falls back to the other engine | Try the leashed loop when Hermes refuses | A second engine for a refused target routes around the scope check |
| Subagent nodes from Hermes's own transcript files | Our own delegation tool streaming child events | Hermes v0.23 streams no subagent events; its transcripts already exist, and replacing its delegation tool was not needed |
| argv list, never a shell | Command string | No shell, no metacharacter to escape into |
| `AGENT_LIVE_EXECUTION` off by default | Live execution on request | Each review round found another way for an argv to read a file or leave the target; in one container the command is born next to the secrets |
| Scope fails closed on DNS failure | Allow what does not resolve | A defence that approves on error is the silence defect again |
| Environment locks runtime settings | Screen overrides everything | Policy comes from the deployment |
| Standalone built on the engine image | A separate image | The two never diverge |
| Diagrams as code with `--check` | Hand-drawn figures | A stale diagram fails CI |

**Where the agent came from.** The first agents were built on [CAI, the Cybersecurity AI framework](https://github.com/aliasrobotics/cai), which is why the engine and its package are still called `cai`. The `agentic` extra that installed `cai-framework` was removed on 2026-10-23: its latest release (0.5.10) carries GHSA-4996-996j-2m9r and pinned `openai==1.75`, which held `litellm` on a vulnerable version. Today the loop is this project's own (`litellm` plus the executor), and since 0.7.12 Hermes is the second engine. The `cai-expert` container is what is left of that period, and nothing in the pipeline calls it.

### Extension points

| To add | Where | What the gates require |
| --- | --- | --- |
| A scanner | a `*_adapter.py` implementing `ScannerAdapter` in `orchestrator/adapters/`, registered in `_build_adapters` | a `health()` with a round trip, the three coverage levels, a fixture test, a line in this document ([EXTENDING](EXTENDING.md)) |
| A Semgrep rule | `orchestrator/adapters/regras_semgrep/` | a case in the ruler's answer key that it catches |
| A model | any OpenAI-compatible endpoint in `LLM_API_BASE`, or a provider `litellm` knows | nothing: `litellm` is the only entry point to an LLM |
| A consumer of findings | the AI Fix Bundle, the REST API, MCP or the CLI exit codes | the bundle schema version ([AI-FIX-BUNDLE](AI-FIX-BUNDLE.md)) |
| A report | `orchestrator/reporting/` | the `Finding` canonical shape, never a variant |

## 15. Known limits

- **Two adapters are never constructed.** `censys` and `kube_bench` exist and are tested, but no production path instantiates them. A `k8s_resource` target therefore has no scanner in the scan pipeline: `POST /scans` refuses it with 422, and a direct `run_scan` ends `FAILED` with the reason under `scanners_skipped`.
- **One host per scan.** The adapters of one scan run together in the same worker, up to `SCAN_ADAPTER_CONCURRENCY`; there is no distributed scan. The production compose can run more workers (`--scale worker=N`), which spreads scans, not the adapters of one scan. With ZAP and nuclei together the load on the target doubles: set `SCAN_ADAPTER_CONCURRENCY=1` when the window agreed with the owner asks for one tool at a time.
- **No scheduling and no diff between runs.** Each scan is one-shot; comparison between runs is left to the caller (the `deduped_key` makes it possible).
- **DNS rebinding.** The scope gate resolves names at validation time; it does not resolve again at scan time.
- **Authenticated scanning** covers headers and an OpenAPI URL for `zap` and `nuclei`. There is no login flow recording, and no multi-tenancy (isolation per organization or project).
- **Live logs.** The SSE ring buffer belongs to the orchestrator process. Worker logs (where the scanners run) do not reach it in the compose stack; the standalone carries every process's output through Redis to the execution tab.
- **The Kali sidecar** uses `|| true` and fallbacks on several installs, and some downloads are pinned to amd64 file names, so a tool can be missing from a build without failing it. The operator image is amd64 only.
- **The Hermes engine** has no network perimeter yet, receives the model key in its process environment, and does not pass what it reads from the target through the scrubber before the model. The full list is in [HERMES.md, section 8](HERMES.md#8-known-limits).
- **Agent effectiveness is measured once.** The first comparative run of `scripts/placar_agentes.py` (2026-12-05, lab Juice Shop, the same local model for both engines, one run each, difficulty 1 only) gave Hermes 3 solved challenges in 1,800 s (stopped by the time cap) and the leashed loop 1 in 319 s. A directional signal, not a verdict.
- **`_cai_framework_available()`** only returns `AGENT_ENABLED`; the name is historical.
- **Unused code:** `render_pdf()` and `semantic_dedup()`. The `cai-expert` container is not operational.
- **Greenbone** needs its stack and a feed sync of 30 minutes to 3 hours. **DefectDojo** export uses the generic import and may need field mapping.
- **No reusable GitHub Action.** CI integration is done with the CLI's exit codes.
- **The `ask` approval mode is not wired to any execution** (section 8): the approval API works, approvals are bound to the exact command and spent once (`consumir`), but no code path creates a pending request before running a command. That is Frente M.

## 16. How the diagrams are made

The SVGs in `docs/assets/diagramas/` (light and dark, Portuguese and English) are generated, not drawn by hand:

```bash
python scripts/gen_diagrams.py           # writes the SVGs
python scripts/gen_diagrams.py --check   # fails if an SVG is stale, missing or orphaned
```

- One module per diagram in `scripts/diagrams/` (`d01_context.py` to `d10_hermes.py`), on a small drawing library, `c4lib.py`. Each text is a `tr("pt", "en")` pair inside the module, and each module produces four files: `<name>.claro.svg` and `<name>.escuro.svg` (Portuguese), `<name>.en.claro.svg` and `<name>.en.escuro.svg` (English).
- `d10_hermes.py` reads its numbers (children per delegation, turn cap, poll intervals, expiry, runner port, Hermes version) from the files that set them and raises when one is not found, so a change in the code makes `--check` fail until the diagram is regenerated. Tested by changing the Dockerfile's child cap from 4 to 5: `--check` reported the four `hermes-subagentes` files stale.
- `--check` runs in CI. It fails on a file changed by hand, a missing file, and a file in the folder that no module generates. It disables bytecode caching, because a restored module with a stale `.pyc` once made the check compare against code that was no longer there.
- Text is measured from `scripts/diagrams/metrics.json`, a per-character advance table extracted once from the real fonts and versioned. The same input gives the same SVG on any machine, with or without the font installed.
- If a diagram and the code disagree, the code wins and the diagram is fixed in the same change.

The rest of the documentation is guarded the same way: `scripts/check_docs_fresh.py` (CI job "Documentação em dia") fails when a buildable scanner is not named here or in the README, when the adapter count written here is wrong, when a `Settings` field is missing from `.env.example`, or when the installer, package and web versions diverge.

---

## When something does not work

- A scan ended with zero findings: check `coverage_complete` and `scanners_skipped` before believing it.
- A scanner is in `scanners_skipped`: the reason is the message; [WHEN-IT-BREAKS](WHEN-IT-BREAKS.md) maps the common ones.
- A target is refused: section 10 says which rule; the screen offers "allow in scope" only where that makes sense.
- The investigation only plans: that is `AGENT_LIVE_EXECUTION=false`, the default (section 8).
