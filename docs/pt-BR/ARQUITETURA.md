# Arquitetura

*Tradução de [ARCHITECTURE.md](../ARCHITECTURE.md), a versão principal, em inglês. Se as duas divergirem, vale a em inglês.*

> Como o RoqueShield é feito por dentro: os processos, os módulos, o caminho de um scan do `POST` até o relatório, onde mora cada decisão de segurança e o que acontece quando um scanner falha. Para quem vai operar, auditar, estender ou contribuir. Cada afirmação daqui foi conferida no código deste repositório; onde uma capacidade é parcial, o texto diz.
>
> Este documento descreve o desenho. Para cada comando, rota, campo e variável, veja a [REFERÊNCIA](REFERENCIA.md); para instalar e rodar o primeiro scan, [COMEÇAR](COMECAR.md); para adicionar um scanner, [ESTENDER](ESTENDER.md).

Sobre os nomes: **RoqueShield** é o produto. `cai` é o nome interno do motor e sobrevive no pacote Python (`cai-orchestrator`), nos containers de desenvolvimento (`cai-*`) e na CLI de administração (`cai`). A CLI do usuário final é `roqueshield`.

## Sumário

1. [A ideia em um parágrafo](#1-a-ideia-em-um-parágrafo)
2. [Contexto: quem usa e do que depende](#2-contexto-quem-usa-e-do-que-depende)
3. [Containers: os processos](#3-containers-os-processos)
4. [Componentes: dentro da imagem do orchestrator](#4-componentes-dentro-da-imagem-do-orchestrator)
5. [O ciclo de vida do adapter e o contrato do silêncio](#5-o-ciclo-de-vida-do-adapter-e-o-contrato-do-silêncio)
6. [A esteira do scan](#6-a-esteira-do-scan)
7. [Triagem por IA e o scrubber](#7-triagem-por-ia-e-o-scrubber)
8. [O agente: Hermes, o laço com coleira e o sidecar Kali](#8-o-agente-hermes-o-laço-com-coleira-e-o-sidecar-kali)
9. [Superfícies de integração](#9-superfícies-de-integração)
10. [Escopo e autorização](#10-escopo-e-autorização)
11. [A imagem standalone e o deploy](#11-a-imagem-standalone-e-o-deploy)
12. [O produto dentro do RoqueOS](#12-o-produto-dentro-do-roqueos)
13. [Segurança e compliance](#13-segurança-e-compliance)
14. [Decisões de design](#14-decisões-de-design)
15. [Limites conhecidos](#15-limites-conhecidos)
16. [Como os diagramas são feitos](#16-como-os-diagramas-são-feitos)

---

## 1. A ideia em um parágrafo

O RoqueShield nasceu depois de uma invasão ao RoqueOS, a plataforma do mantenedor, que terminou com Bitcoin sendo minerado no servidor principal; o [README](../../README.pt-BR.md#por-que-existe) conta essa história. O que saiu dela é uma ferramenta de defesa que ataca: as ferramentas do Kali comandadas por uma IA em modelos locais, da máquina de quem desenvolve até a produção. Um scanner quebrado produz exatamente a mesma saída de um alvo seguro: zero achados. Num relatório que vai para auditoria de banco, essa é a única diferença que importa, e o RoqueShield é construído em volta de distinguir as duas. Ele roda scanners contra um alvo autorizado, normaliza tudo num formato único de `Finding`, deduplica, tria cada achado com um LLM (depois de redigir dado pessoal e de cartão) e emite um relatório técnico, um relatório executivo, um mapeamento de compliance e o AI Fix Bundle, um JSON versionado que outro agente lê para corrigir o código. Scanner que não rodou aparece em `scanners_skipped` com o motivo; execução parcial vira achado INFO; scan em que nada rodou termina `FAILED`. Zero achado só quer dizer "limpo" quando `coverage_complete` é `true`.

## 2. Contexto: quem usa e do que depende

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="../assets/diagramas/contexto.escuro.svg">
  <img alt="Contexto do sistema: o operador, o time de desenvolvimento e um agente de IA em volta do RoqueShield, com alvos autorizados, provedor de LLM, RoqueOS e DefectDojo do lado de fora" src="../assets/diagramas/contexto.claro.svg">
</picture>

Três tipos de ator chegam ao sistema:

- **O operador de segurança** registra o alvo, declara a autorização (`authorization_ref`), dispara o scan e revisa os achados antes de assinar o relatório.
- **O time de desenvolvimento** recebe achado já triado, com impacto de negócio e remediação sugerida, sem abrir a ferramenta.
- **Um agente de IA** (Claude Code, Cursor, um job de CI) lê o AI Fix Bundle pela CLI, pela API REST ou por MCP, corrige o código e pede outro scan. É por isso que o bundle é um contrato versionado e não uma página renderizada.

Fora da fronteira: os **alvos**, de sete tipos de ativo (`host`, `url`, `domain`, `port`, `image`, `repo`, `k8s_resource`, em `orchestrator/domain/schemas.py`); o **provedor de LLM** (Anthropic, OpenAI, OpenRouter, ou um endpoint local como Ollama ou LM Studio, todos via `litellm`); o **RoqueOS**, que pode embarcar o RoqueShield como app de admin; e o **DefectDojo**, destino opcional de exportação.

## 3. Containers: os processos

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="../assets/diagramas/containers.escuro.svg">
  <img alt="Containers: orchestrator e worker da mesma imagem, Postgres, Redis, ZAP, Trivy, o Kali toolbox e os serviços opt-in" src="../assets/diagramas/containers.claro.svg">
</picture>

| Processo | Imagem | Papel |
| --- | --- | --- |
| orchestrator | `docker/images/orchestrator/Dockerfile` | FastAPI em `:8080`. Valida escopo, grava o registro de auditoria, enfileira o job, transmite o progresso por SSE, serve a tela web |
| worker | mesma imagem, `arq orchestrator.jobs.queue.WorkerSettings` | Roda `run_scan_job` e `run_exposure_job`: executa os adapters, chama o LLM, escreve o relatório |
| postgres | `postgres:16-alpine` | `targets`, `scans`, `findings`, `finding_status`, `assets`, `asset_observations`, `evidence_snapshots`, `evidence_links`, `command_approvals`, `users`, `ai_runs`, `audit_log`, `app_settings`. SQLite em desenvolvimento e no standalone padrão |
| redis | `redis:7-alpine` | A fila do `arq` |
| zap | `zaproxy/zap-stable` | DAST. Spider e varredura passiva; varredura ativa só com o profile `full` ou `active` |
| trivy | `aquasec/trivy` em modo server | Imagem de container e dependência de repositório |
| kali-toolbox | `docker/images/kali-toolbox/Dockerfile` | Sidecar opcional, o container do operador: o Hermes e o runner dele quando `HERMES_RUNNER_TOKEN` está definido, e onde rodam os comandos do laço com coleira (seção 8) |
| greenbone, ollama, phoenix, caddy | `docker/compose.*.yml` | Opt-in: VAS de rede, LLM local, rastreio de chamadas de LLM, proxy TLS |

A divisão que importa é **orchestrator contra worker**: a mesma imagem com outro entrypoint. É o que deixa o `POST /scans` responder `202` em milissegundos enquanto o scan leva meia hora.

O `docker/compose.agent.yml` declara um container `cai-expert` da época em que a investigação rodava no `cai-framework` externo. Ele não é operacional: a linha de instalação do Dockerfile termina em `|| true`, o compose roda `sleep infinity` e nada no código o chama. O laço de investigação roda hoje dentro do orchestrator (seção 8).

## 4. Componentes: dentro da imagem do orchestrator

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="../assets/diagramas/componentes.escuro.svg">
  <img alt="Componentes do orchestrator: camada de API, regras de domínio, orquestração, adapters, IA e relatórios" src="../assets/diagramas/componentes.claro.svg">
</picture>

| Módulo | O que mora ali |
| --- | --- |
| `api/routers/` | 17 routers: `targets`, `assets`, `scans`, `findings`, `evidence`, `approvals`, `reports`, `exposure`, `investigate`, `health`, `ui`, `users`, `auth`, `conta`, `settings`, `system`, `mcp`. O contrato fica congelado em `docs/openapi.json` e é conferido por `scripts/openapi_snapshot.py --check` |
| `api/deps.py` | `get_principal`: resolve `X-API-Token` (token de serviço ou por usuário), `Authorization: Bearer` (sessão OIDC) ou o cookie `rs_session` da tela, e `require_permission` para o RBAC |
| `domain/schemas.py` | `Target`, `Finding`, `AITriage`, `RawResults`, `AssetType`. O `Finding.deduped_key` é `sha256(alvo::regra[::discriminador])[:32]` |
| `domain/target_validator.py` | O portão de escopo (seção 10) |
| `domain/scrubber.py` | Redação antes de qualquer texto ir para um LLM externo (seção 7) |
| `domain/dedup.py` | `heuristic_dedup`: mantém a maior severidade por `deduped_key` (empate: confidence, depois ferramenta, regra e id) e devolve a lista ordenada por severidade e chave, igual para qualquer ordem de entrada |
| `jobs/pipelines.py` | `resolve_scanners`, a fábrica de adapters em `_build_adapters`, `_run_adapter` (o ciclo de vida) e `run_scan` |
| `jobs/exposure.py` | A esteira OSINT, que instancia os adapters dela diretamente |
| `adapters/` | 15 adapters implementando o Protocol `ScannerAdapter` de `adapters/base.py` |
| `ai/` | `gateway.py` (litellm), `analyzer.py` (triagem), `agentic/` (os dois motores de investigação: o launcher, o parser do stream e o agregador ao vivo do Hermes, e o laço próprio com a coleira), `observability.py` (ring buffer de log e SSE), `eventos.py` (o canal de eventos do worker para a API, pelo Redis), `ao_vivo.py` (a triagem enquanto o modelo escreve), `agente_ao_vivo.py` (cada tentativa da investigação enquanto acontece) |
| `reporting/` | `renderer.py` (HTML técnico e executivo), `compliance.py` (OWASP, PCI DSS, LGPD), `exporters/ai_bundle.py`, `exporters/defectdojo.py` |
| `persistence/` | Modelos SQLModel e as migrations Alembic `0001` a `0014` |
| `audit/logger.py` | `log_audit_event`, append-only |
| `standalone/` | O supervisor e os segredos de primeiro boot da imagem de container único (seção 11) |

**O que roda, e quando.** A lista de scanners nunca é livre. `resolve_scanners(pedido, asset_type, profile)` aplica, nesta ordem: a lista explícita de quem chamou, depois o profile da tela (`web`, `network`, `full` em `_PROFILE_SCANNERS`), depois o default do tipo de ativo (`_DEFAULT_SCANNERS`). O resultado é sempre filtrado pelo que cada adapter aceita (`_SCANNER_ASSET_SUPPORT`). Antes desse filtro, um scanner incompatível era instanciado, levantava `ValueError`, o erro era engolido e o scan fechava com zero achados. Nome desconhecido e alvo que scanner nenhum aceita voltam com o motivo de `resolve_scanners_com_motivo`: o `POST /scans` recusa com 422, e o `run_scan` grava em `scanners_skipped`. Scanner conhecido que não se aplica ao tipo de alvo só fica de fora (vai para o log, não é lacuna de cobertura): a tela do RoqueOS manda `["nmap", "zap"]` para todo tipo, e o scan roda os que se aplicam. O profile precisa ser um dos `PERFIS_DO_SCAN` (`web`, `network`, `full`, `active`, `exposure`); o `exposure` entrega o domínio do alvo ao pipeline OSINT (`jobs/exposure.py`) e grava o resultado no mesmo scan. O `cai scan` passa pelos mesmos portões e pelo mesmo evento de auditoria do `POST /scans` (`gates_do_scan`, `scanners_do_scan`).

A fábrica constrói nove scanners. Os outros seis adapters pertencem à esteira OSINT ou a esteira nenhuma:

| Scanner | Quem constrói | Tipos de ativo | O que encontra |
| --- | --- | --- | --- |
| `semgrep` | fábrica | repo | SAST: injection, SSRF, path traversal, cripto fraca, desserialização. O único que lê o código-fonte |
| `gitleaks` | fábrica, exposure | repo | Segredo commitado |
| `trufflehog` | fábrica, exposure | repo | Segredo commitado, conferindo se a credencial ainda vale |
| `checkov` | fábrica | repo | Misconfiguração de IaC (Terraform, CloudFormation, Kubernetes, Dockerfile) |
| `trivy` | fábrica | image, repo | CVE de dependência e de pacote do SO, segredo embutido, misconfiguração |
| `nmap` | fábrica | host, port, url, domain | Porta aberta e versão de serviço |
| `zap` | fábrica | url, host, domain | DAST; varredura ativa (payload real de injection) só com o profile `full` ou `active`. O daemon é compartilhado: cada scan primeiro tira o nó do site e os alertas do seu alvo (sem isso o re-scan não percorria e o alerta velho voltava), e o header de autenticação vale só para a origem do alvo e sai no cleanup |
| `nuclei` | fábrica | url, host, domain | Templates de CVE conhecida, painel exposto, credencial padrão |
| `greenbone` | fábrica | host, domain | VAS de rede (OpenVAS). Precisa da stack Greenbone e do feed |
| `github_exposure` | exposure | n/a | Dorks contra repositórios públicos do GitHub |
| `dnstwist` | exposure | domain | Typosquatting |
| `shodan` | exposure | domain | Exposição na internet, precisa de `SHODAN_API_KEY` |
| `subdomain_takeover` | exposure | domain | Subdomínio pendurado |
| `censys` | nenhum | n/a | Implementado e testado, não construído por caminho de produção nenhum |
| `kube_bench` | nenhum | k8s_resource | Implementado e testado, não construído por caminho de produção nenhum |

**SAST sem o registry.** O `--config auto` do Semgrep se recusa a rodar com `--metrics off`, que este projeto exige; os packs `p/...` são baixados na hora do scan e, numa rede restrita, o Semgrep sai com código 0 e zero regras. Por isso a imagem embarca o `semgrep-rules` em `/opt/semgrep-rules`, pinado por commit, com `semgrep --validate` por diretório de linguagem como gate de build (`docker/images/orchestrator/Dockerfile`). O adapter carrega só os diretórios das linguagens presentes no checkout; TypeScript carrega também o diretório de JavaScript, onde mora quase toda regra que pega TS (só com TypeScript o conjunto pinado rodava 13 regras e não achava nada). `orchestrator/adapters/regras_semgrep/` soma as regras próprias do RoqueShield a todo scan, uma por lacuna que a régua de efetividade mediu (injeção de comando em Java e C#, `InsecureSkipVerify` do Go, aleatório previsível e XSS em Flask no Python), e o `_corrigir_cwes` conserta regra do pacote com a CWE errada (execução de comando marcada como injeção de código). A imagem e a régua do CI montam o ruleset pelo mesmo script, `scripts/semgrep_ruleset.sh`. `SEMGREP_RULES_DIR` aponta para outro lugar quando há ruleset próprio. As licenças estão no `NOTICE` (motor LGPL-2.1, regras sob a Semgrep Rules License v1.0).

## 5. O ciclo de vida do adapter e o contrato do silêncio

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="../assets/diagramas/codigo.escuro.svg">
  <img alt="Ciclo de vida do adapter em _run_adapter: health, start_scan, poll, fetch_results, normalize, lacunas de cobertura e cleanup, cada um com sua saída de erro" src="../assets/diagramas/codigo.claro.svg">
</picture>

Todo adapter implementa cinco métodos assíncronos (`health`, `start_scan`, `poll`, `fetch_results`, `normalize`) e um `cleanup` opcional. O `_run_adapter` de `jobs/pipelines.py` conduz os passos, e cada um tem uma saída de erro explícita:

1. `health()` falso → `AdapterUnavailableError`. O `health()` faz round-trip de verdade e nunca levanta: construir um cliente de SDK não prova nada sobre a credencial.
2. `start_scan()` devolve handle sem `native_id` → `AdapterUnavailableError`.
3. `poll()` a cada 5 s, até 1800 s. `FAILED`, `CANCELED` ou timeout → `AdapterUnavailableError`. O `poll()` lê o resultado da task, não só `task.done()`: terminar não é dar certo.
4. `fetch_results()` levanta `ScanIntegrityError` com report ausente, vazio ou ilegível, nunca devolve `{}`.
5. `normalize()` produz `Finding` canônico.
6. `RawResults.coverage_gaps` vira um achado INFO, neste lugar só.
7. `cleanup()` roda no `finally`, mesmo quando um passo anterior levantou.

Toda falha cai em `scanners_skipped[nome] = motivo`, que a API, o relatório, o AI Fix Bundle e a tela mostram.

Os três níveis, e nunca o silêncio:

| Situação | O que o adapter faz | Onde o usuário vê |
| --- | --- | --- |
| Rodou e não achou | devolve `[]` | achado nenhum, cobertura completa |
| Não deu para verificar | `raise ScanIntegrityError` | `scanners_skipped`, `coverage_complete: false` |
| Verificou em parte | preenche `RawResults.coverage_gaps` | achado INFO no relatório |

A regra existe porque o defeito apareceu em nove adapters com a mesma forma: a ferramenta não rodava, o erro virava `[]`, `{}` ou um dicionário de sucesso fabricado, e o relatório apresentava isso como alvo limpo. A história e as regras concretas (ler o returncode, usar `read_jsonl`, paginar, egress fechado por padrão) estão em [ESTENDER](ESTENDER.md).

**O mecanismo.** O `scripts/check_no_silence.py` (job "Contrato do silencio" no CI) lê a AST de `adapters/`, `jobs/` e `reporting/exporters/` e reprova `except` que termina em vazio dentro do ciclo de vida do scan, `poll()` que decide só por `task.done()` e dicionário de sucesso fabricado dentro de `except`. O único escape é `# silencio-ok: <motivo>` na linha do `except`. As quatro formas com que uma auditoria adversarial burlou a primeira versão viraram testes em `tests/unit/test_gate_do_silencio.py`. O outro lado, provar que as ferramentas acham de verdade, é o job `efetividade` do CI (`tests/integration/test_efetividade_e2e.py`).

**O sinal precisa chegar à tela.** Consertar os adapters foi metade. O `_persist_findings` agora grava `scanners_ran`, `scanners_skipped` (migration `0007`), `errors`, `report_path` e `finished_at`, e põe `FAILED` quando nada rodou. Os testes de cobertura afirmam sobre o dado persistido (`tests/integration/test_cobertura_persistida.py`), porque um mock da estrutura já manteve a suíte verde enquanto a API respondia `coverage_complete: true` para um scan em que nada rodou.

## 6. A esteira do scan

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="../assets/diagramas/esteira.escuro.svg">
  <img alt="A esteira do scan: três portões no POST /scans, 202 e a fila, as fases do run_scan e as quatro saídas" src="../assets/diagramas/esteira.claro.svg">
</picture>

**Três portões antes de qualquer pacote sair** (`api/routers/scans.py`):

1. **Escopo.** `validate_target_value()` no alvo, de novo na hora do scan, e em qualquer `openapi_url`. Fora do escopo é 403 (`target rejeitado pela policy: ...`) e o scan não nasce.
2. **Autorização.** Com `REQUIRE_AUTH_REF=true`, scan sem `authorization_ref` é 403.
3. **Auditoria.** O `scan.create` entra no `audit_log` no mesmo commit da linha do scan. Ou os dois existem, ou nenhum.

As opções de scanner passam por uma lista fechada (`domain/opcoes.py`, 422 caso contrário): um dicionário livre virava argv do `nmap` e caminho do `nuclei` ou do `semgrep`.

A credencial do scan autenticado (`auth.headers`, `auth.openapi_url`) é separada pelo `split_scan_auth`: ela viaja até o worker como argumento efêmero do job, chega só ao `zap` e ao `nuclei`, nunca é gravada em `scans` e sai redigida do registro de auditoria pelo `redact_audit_auth`.

Depois a API responde `202`, o `arq` enfileira o `run_scan_job` (job id `scan-<uuid>`) e o worker roda o `run_scan`. A fase é gravada em `scans.current_phase` e emitida no stream:

| Fase | O que acontece |
| --- | --- |
| `queued` | A linha do scan vai para `RUNNING` |
| `<scanner>_running` | Até `SCAN_ADAPTER_CONCURRENCY` adapters rodam juntos (padrão 3; 1 roda em sequência). A fase é o primeiro scanner da ordem pedida que ainda não terminou, então ela só anda para a frente e nunca marca como feito um scanner que está rodando; um scanner posterior que já começou ainda aparece como pendente |
| `dedup` | `heuristic_dedup` |
| `ai_triage` | `triage_batch` em todo achado, low e info incluídos (seção 7) |
| `reporting` | O HTML técnico é renderizado **antes** da persistência, de propósito: o caminho precisa existir para entrar na linha do scan, senão `GET /reports/{id}` devolve 404 |
| `persisting` | `_persist_findings`: achados, cobertura, erros, estado final e o inventário de ativos |
| `done` ou `failed` | `failed` quando houve scanner pulado e nenhum rodou |

**O inventário de ativos** (`domain/assets.py`, `assets` e `asset_observations`, `GET /inventory`) guarda o que o engagement vê **entre** scans. Cada finding carrega no próprio `target` o ativo de que trata (o nmap emite um ativo `port`, o ZAP um `url`), então o `_persist_findings` lê essa identidade estruturada, faz upsert de uma linha por ativo com `asset_key` determinística (mesmo host, porta ou URL em dois scans é a mesma linha, mesmo id estável), registra uma observação por scan e preenche `FindingRow.asset_id`. O valor passa pelo scrubber antes de virar chave e de chegar ao banco, então uma URL com `?cpf=` ou `?access_token=` nunca entra em claro no inventário (ela sobreviveria ao scan, porque o ativo persiste). O alvo do scan só conta como visto quando rodou um scanner que enxerga o tipo dele: um scan `failed` com o nmap pulado não marca o host como presente. O `coverage_complete` de cada observação é por tipo de ativo, pela mesma regra. A busca (`q=`) ignora maiúsculas nos dois bancos, com `%` e `_` escapados. Vale o contrato do silêncio: um ativo ausente num scan posterior só é "sumiu" se um scanner que enxerga aquele tipo rodou; com esse scanner pulado é "não verificado", nunca "sumiu" (`classificar_presenca`). O veredito cross-scan em si é servido pelo diff (Frente B); o inventário é o dado em que ele se apoia.

**Evidência que se sustenta** (`evidence/`, `evidence_snapshots` e `evidence_links`, `GET /evidence/*`) é endereçada por conteúdo e write-once. Ao persistir os achados, cada `Evidence` vira um blob nomeado pelo sha256 do que é gravado: o corpo passa pelo scrubber **antes** de ser cortado em 16 KB, hasheado e escrito, então o que fica em disco não tem CPF, número de cartão ou token, nem um token partido pelo corte. O `original_sha256` é um HMAC com chave do original (`hmac-sha256:v1:`, chave derivada da `SECRETS_KEY`, vazio sem ela), nunca um SHA-256 puro: o original só difere do redigido nos campos de baixa entropia, e um hash puro deixaria qualquer um descobrir o CPF por força bruta. O modo com o original cifrado é opt-in, `EVIDENCE_ENCRYPT_ORIGINAL`, e exige `SECRETS_KEY` (o boot recusa sem ela); ler um original decifrado exige `config:manage` e fica na trilha como `evidence.read_original`. Toda leitura confere o hash e recusa um corpo que não bate (`store.get`), e o bundle (`GET /evidence/bundle/{scan_id}`) é um zip com manifesto de hashes onde um corpo ausente ou corrompido derruba o download inteiro; um corpo compartilhado por dois achados entra uma vez só, e um bundle acima de 5.000 corpos ou 256 MB é recusado com 413 em vez de ser montado em memória. A linha do snapshot é append-only (o trigger `evidence_snapshots_no_update` no Postgres, migration `0011`); a retenção (`EVIDENCE_RETENTION_DAYS`, `POST /evidence/purge`) apaga o corpo e mantém o hash e o registro, auditada como `evidence.purge` mesmo quando falha no meio, e roda sozinha uma vez por dia no worker (`evidence_retention_job`, 03:17 UTC; `EVIDENCE_RETENTION_DAYS=0` guarda tudo). Corpo ainda usado por snapshot dentro da retenção fica, e também o corpo gravado ou reaproveitado na última hora, para uma captura que ainda não comitou não perder a prova. O texto da evidência também fica redigido nos dois outros lugares em que repousa: o `findings.payload` e o relatório técnico HTML (`domain/redacao.py`); a captura de evidência continua recebendo o original, porque é ela que escolhe entre redigir e cifrar. Inventário e evidência são acessórios dos achados: cada um roda num savepoint dentro do `_persist_findings`, então uma falha neles não custa os achados do scan, e vai para os `errors` do scan (não só para o log).

**Saídas.** O HTML técnico (gravado em `REPORTS_DIR`, `GET /reports/{id}`), o HTML executivo (montado sob demanda, `GET /reports/{id}/executive`, com um bloco de cobertura antes da nota de postura), o JSON de compliance (`GET /reports/{id}/compliance`: OWASP Top 10 2021, PCI DSS 4.0, LGPD, CWE Top 25 e uma nota de postura de A a F que nunca é melhor que D com crítico aberto) e o AI Fix Bundle (`GET /reports/{id}/ai-bundle`, schema 1.0.0, veja [AI-FIX-BUNDLE](AI-FIX-BUNDLE.md)). PDF, Markdown e CSV são montados no navegador pela tela, a partir do bundle (`web/src/utils/pentest/`); o orchestrator tem um `render_pdf()` que ninguém chama.

**Progresso ao vivo.** O `GET /ui/api/events` transmite eventos `phase` e `log` em `text/event-stream`. Os eventos vêm de um ring buffer de 1000 entradas no processo do orchestrator (`ai/observability.py`). Quem roda o scan é o worker, então o worker publica cada fase e linha de log no canal pub/sub `roqueshield:eventos` do Redis (`ai/eventos.py`) e a API assina o canal no lifespan; antes disso, tudo o que o worker emitia ficava no worker e o stream levava só o log da própria API. O job amarra o `scan_id` em toda linha de log, e o stream aberto com `?scan_id=` leva só as linhas daquele scan. É telemetria ao vivo, não registro: o que sai sem ninguém ouvindo se perde, e a fase vai também para o banco. O parâmetro `?token=` é aceito só nessa rota, e só com o `APP_TOKEN`, porque o `EventSource` não manda cabeçalho; a tela standalone usa o cookie de sessão.

**Código enviado** (`POST /code/{projeto}/uploads`, `domain/codigo.py`, `codigo_enviado.py`) é como se escaneia uma árvore que nenhuma URL git alcança: código que o agente ainda não commitou, ou um repositório privado para o qual o worker não tem credencial. O cliente manda um `.tar.gz` cru; a API lê só o índice e recusa, antes de extrair qualquer coisa, caminho fora da raiz, link apontando para fora, device, bomba de compressão (contagem de arquivos e tamanho descomprimido pelos cabeçalhos) e arquivo sem nenhum arquivo dentro. O tarball espera em `DATA_DIR/code/` (compartilhado entre API e worker) e é de uso único. O alvo do scan é `code://<projeto>`, e o `POST /scans` exige o `code_upload_id` correspondente: um alvo `code://` sem código fecharia com zero achados. O worker extrai de novo sob as mesmas checagens mais o filtro `data` do `tarfile`, transforma a pasta num repositório git com um commit (os scanners de repositório clonam e percorrem histórico), roda os adapters nessa pasta e reescreve o alvo de cada achado do caminho temporário para `code://<projeto>/<arquivo>`, tirando o commit do snapshot do discriminador de dedup (o fingerprint do gitleaks começa por ele). Assim o `deduped_key` de um achado fica estável entre uploads. O histórico não veio, e um achado INFO de cobertura diz isso. O tarball e a pasta são apagados quando o scan termina; upload nunca escaneado vai embora depois de `CODE_UPLOAD_TTL_HOURS` (cron de hora em hora). Upload que não pode ser preparado põe todos os scanners em `scanners_skipped` e o scan termina `failed`.

**O gate** (`GET /scans/{id}/gate`) transforma um scan terminado num veredito para o CI ou para um agente: `aprovado`, `reprovado`, `nao_medido` (cobertura incompleta ou desconhecida, nunca aprovado) ou `em_andamento`. Por padrão só reprova achado ausente da linha de base (o último scan `done` anterior do mesmo alvo com cobertura completa) no `fail_on` ou acima, para que a dívida que o repositório já tem não reprove o gate no primeiro dia. Achados com status já decidido (`false_positive`, `risk_accepted`, `wont_fix`, `resolved`) ficam de fora.

**O scan de exposição** (`POST /exposure/scan`, `jobs/exposure.py`) é uma esteira separada, só de leitura, sobre dado público: dorks no GitHub, depois `gitleaks` e `trufflehog` nos principais repositórios achados (cada segredo guarda o repositório de onde veio em `Target.label` e, em `Target.public`, a visibilidade que o GitHub respondeu, porque um token também pode enxergar repositório privado), `shodan` quando há chave (`hostname:` para os domínios, mais `org:` quando a empresa tem nome próprio), `subdomain_takeover` em cada domínio e o `dnstwist` por último. O `dnstwist` é quem mais consulta DNS: ele passa pelo `adapters/_dnstwist_ritmo.py`, que limita a 40 consultas por segundo (cerca de 100 segundos por domínio), e só começa depois da triagem por IA de todo o resto, para um resolvedor lento não derrubar os outros vetores. Os achados dele são triados em seguida. Cada vetor que não roda vai para `scanners_skipped`, o mesmo contrato.

## 7. Triagem por IA e o scrubber

**O gateway** (`ai/gateway.py`) é a única porta para um LLM, via `litellm`: `complete`, `complete_json` e `complete_with_tools`. Ele marca system prompts grandes para o prompt caching da Anthropic, omite o `response_format` para endpoint local que o rejeita e grava cada chamada (modelo, tokens, latência, sucesso, erro) em `ai_runs`, falhas incluídas. Quando o modelo primário falha com erro de rede ou de serviço, ele tenta o `LLM_FALLBACK_MODEL`. Fallback com nome cru de modelo (sem provedor que o litellm reconheça, como `qwen3.6-35b-200k`) é outro modelo do mesmo servidor OpenAI-compat do primário: herda o `LLM_API_BASE` e vai como `openai/<nome>`, então continua local. Se o primário era local (`LLM_API_BASE` definido) e o fallback é nuvem, a travessia é registrada no log e, com `ALLOW_CLOUD_FALLBACK=false`, recusada: a triagem falha em vez de mandar os achados para fora.

**A triagem** (`ai/analyzer.py`, `triage_batch`) manda os achados em lotes de 6, vários lotes ao mesmo tempo (`AI_TRIAGE_CONCURRENCY`; em `0`, 1 para endpoint local e 4 para provedor de nuvem; lote que falha recebe a triagem determinística com o motivo, sem levar os outros junto), e preenche `Finding.ai_triage`: severidade ajustada, justificativa, impacto de negócio, remediação sugerida, categoria OWASP, provável falso positivo. A `Finding.severity` do próprio scanner nunca é sobrescrita. O modelo recebe também o repositório e se ele é público: chave de assinatura, chave de API ou login de aplicação em repositório público já vazou e fica em `high` ou acima. Fora do scan de exposição ninguém verifica a visibilidade, então ela vai como `null` e o modelo é instruído a não supor. O `run_scan` passa `skip_severities=set()`, então todo achado é triado: alvo endurecido rende só achado low e info, e pular esses fazia a IA nunca rodar. Sem chave e sem endpoint local, a triagem nem é tentada; cada achado recebe uma triagem determinística que diz que a IA não está configurada, em vez de um erro vermelho em todo scan.

**A triagem ao vivo** (`ai/ao_vivo.py`). Um lote num modelo local leva perto de um minuto, e a tela mostrava "lote enviado" e, um minuto depois, a chamada registrada, sem nada no meio. Quando o `triage_batch` passa `ao_vivo` (número do lote, total de lotes, achados no lote), o gateway pede a resposta em streaming e publica um retrato de cada chamada a cada meio segundo: o estado (`aguardando` até o primeiro token, `gerando`, `concluida`, `falhou`), o tempo até o primeiro token, os pedaços recebidos, o raciocínio (o `reasoning_content` do provedor, ou o bloco `<think>` que o Qwen e o DeepSeek escrevem dentro do texto) e a resposta. No fim, o `stream_chunk_builder` remonta a mesma resposta que a chamada sem stream devolveria, então o parse e o `ai_runs` não mudam; stream que fecha sem nenhum pedaço é falha, não resposta vazia. A triagem roda no worker e a tela lê a API, que é outro processo, então o retrato mora no Redis (`rs:ia_ao_vivo:<scan_id>`, um hash com um campo por chamada, que expira em 6 horas) e é lido por `GET /ui/api/scans/{id}/ai-live`. Ele nunca vai para o log do container nem para o banco. O texto passa pelo scrubber antes de ser publicado, e cada campo guarda só os últimos 24.000 caracteres. Se o Redis não responder, a triagem segue e a rota devolve `disponivel: false`, para a tela dizer que o ao vivo está indisponível em vez de mostrar um modelo calado. Cada retrato leva também o que foi pedido (`pedido`): os achados do lote (id, título, ferramenta, severidade) e as mensagens de sistema e de usuário inteiras, já redigidas quando o achado foi compactado e redigidas de novo na saída, guardando os primeiros 16.000 caracteres. Depois de reconciliar a resposta, o `analyzer.py` publica o resultado por achado (`rs:ia_ao_vivo:<scan_id>:resultados`, pela `rodada` do lote): severidade antes e depois, falso positivo, categoria OWASP e a justificativa, ou `sem_triagem` para o achado que o modelo não respondeu, que vai receber a triagem determinística. A rota junta o resultado na chamada do lote que respondeu, para a tela ler a decisão sem parsear o JSON do modelo.

**O scrubber** (`domain/scrubber.py`) redige CPF, CNPJ, número de cartão (com checagem de Luhn), CVV, e-mail, telefone brasileiro, JWT, chave AWS, token do GitHub (`ghp_`, `gho_`, `ghu_`, `ghs_`, `ghr_`, `github_pat_`), token do Slack (`xox?-`), o valor de atribuições de senha e segredo, cabeçalho `Authorization` e valores de `Cookie` / `Set-Cookie`. Ele roda nos campos de texto livre que a triagem envia (título, descrição, evidência), no que o laço de investigação envia, no AI Fix Bundle antes de ser servido e nos metadados da auditoria. Com modelo local, os achados não saem da máquina; com modelo de nuvem, o scrubber é a barreira. Mudar os padrões dele exige revisão do DPO (veja o `CLAUDE.md`).

**Deduplicação.** O `heuristic_dedup` é determinístico. Existe um `semantic_dedup`, por LLM, em `domain/dedup.py`, e a esteira não o chama.

## 8. O agente: Hermes, o laço com coleira e o sidecar Kali

O `POST /investigate/{finding_id}` pega um achado e investiga a fundo, em um de dois motores. O `investigate_finding()` em `ai/agentic/cai_expert.py` escolhe a cada pedido:

| Motor | Quando | O que o limita |
| --- | --- | --- |
| **Hermes** ([Hermes Agent](https://github.com/NousResearch/hermes-agent) no container do operador) | `AGENT_ENABLED`, `HERMES_RUNNER_URL` + `HERMES_RUNNER_TOKEN` e `LLM_API_BASE` definidos, e alvo de rede | a checagem de escopo antes do lançamento, o `cap_drop: ALL` do container, `--max-turns`, teto de 30 minutos; sem coleira por comando |
| **O laço próprio** (litellm mais o executor) | nos outros casos, e quando o runner não responde | a coleira, o `dry_run`, o `AGENT_LIVE_EXECUTION` |
| **Um parecer de prompt único** | `AGENT_ENABLED=false`, ou o laço levantou | sem execução |

Alvo fora do escopo é recusa nos dois motores; nunca passa para o outro.

### O Hermes e os subagentes

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="../assets/diagramas/hermes-subagentes.escuro.svg">
  <img alt="O orchestrator valida o escopo e lança; o runner no container do operador roda o Hermes e devolve linhas cruas; o Hermes delega a subagentes que escrevem o próprio transcript" src="../assets/diagramas/hermes-subagentes.claro.svg">
</picture>

Decidido em 03/12/2026 e em produção dentro do RoqueOS desde a 0.7.16: o agente ganha um shell e o arsenal inteiro do Kali no lugar de uma allowlist de comandos, e o escopo deve ser segurado por um perímetro em volta do container. Quatro peças, cada uma com uma função. O `hermes_launcher.py` confere o alvo com `validate_target_value` antes de tudo, pede o lançamento ao runner, lê o runner a cada 0,8 s e publica o documento ao vivo no Redis. O `docker/images/kali-toolbox/runner.py`, dentro do container do operador, sobe `hermes chat --format stream-json --yolo`, acompanha os arquivos que o Hermes escreve por subagente e devolve toda linha crua por HTTP com token, sem porta no host; ele nunca fala com o Redis nem parseia nada. O `hermes_stream.py` parseia o stream e os transcripts dos subagentes, levantando numa linha ilegível. O `hermes_ao_vivo.py` agrega os eventos no mesmo documento ao vivo que o laço usa, com dois tipos novos de passo: `ferramenta` (uma chamada de ferramenta) e `delegacao` (um `delegate_task`, com uma entrada por subagente levando o objetivo e o contexto que ele recebeu, os passos internos ao vivo e o resultado). Quem decide delegar é o Hermes; a imagem permite 4 subagentes por execução, com um nível de profundidade, e cada lançamento fixa quantos rodam ao mesmo tempo em `HERMES_SUBAGENTES_SIMULTANEOS` (2 por padrão, os pedidos em paralelo que o modelo da casa atende). A tela desenha um nó por subagente. O `POST /investigate/{finding_id}/stop` alcança o processo dentro do container, e o runner, como PID 1, colhe os zumbis que o Hermes deixa. O objetivo é de atacante: explorar a brecha, explorá-la, pivotar e medir até onde se chega — não só confirmar que existe. O resultado de cada execução (confirmado, explorado, acesso conquistado, impacto, cadeia de ataque) é persistido na tabela `exploitations` e compilado na cadeia de exploração do laudo. O [HERMES](HERMES.md) tem o fluxo inteiro.

Como os subagentes são criados, o ciclo de vida, o que os limita, como se comunicam, o grafo ao vivo, a parada, o contrato HTTP do runner, a configuração e os limites estão no **[HERMES.md](HERMES.md)**. Desde a 0.7.18, `dry_run=true` nunca vai para o Hermes (ele não tem modo de planejar sem executar, então quem planeja é o laço com coleira), uma execução do Hermes grava os comandos em `investigate.commands` na trilha de auditoria, e o veredito chega ao `final_assessment`. Um limite importa antes de ligar o motor: ainda não há filtro de egress, então depois da checagem de escopo no lançamento o container alcança o que a `cai-net` alcança.

### O laço próprio e a coleira

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="../assets/diagramas/agente-kali.escuro.svg">
  <img alt="O sidecar Kali toolbox, a coleira do executor e o laço de investigação" src="../assets/diagramas/agente-kali.claro.svg">
</picture>

Quando o motor não é o Hermes, o `ai/agentic/cai_expert.py` roda um laço ReAct sobre o `complete_with_tools` (modelo `LLM_INVESTIGATION_MODEL`, ou `LLM_MODEL` quando vazio): o modelo propõe um comando pela ferramenta `run_command`, o executor decide, a saída volta ao contexto, e repete até o modelo chamar `conclude` ou chegar ao `max_steps` (padrão 10, teto 12). Com `AGENT_ENABLED=false`, ou se o laço levantar, cai para um prompt só, sem ferramenta.

Quando o alvo do achado não é um host (tipo de ativo `repo`, `image` ou `k8s_resource`, ou um alvo `code://<projeto>/<arquivo>` de projeto enviado), o laço roda como revisor de código: o modelo recebe só o `conclude`, o prompt de sistema manda julgar o código da evidência (origem do dado, sanitização, alcance, caminho de exploração, conserto), e o executor recusa qualquer comando de rede contra esse alvo com um motivo que diz a causa. Antes da 0.7.9 o agente tentava `curl`, `nmap` e `whois` contra o nome do projeto e a coleira respondia com um erro de validação de projeto que enganava.

**A investigação ao vivo** (`ai/agente_ao_vivo.py`). Uma investigação no modo invasor leva minutos (o Hermes explorando, pivotando e delegando a subagentes), então desde a 0.7.21 o `POST` responde 202 na hora e a investigação roda como tarefa em segundo plano no processo da API (`?aguardar=true` mantém o 200 bloqueante antigo para scripts). Enquanto ela roda, ele publica no Redis um documento por investigação (`rs:agente_ao_vivo:<id>`, mais `rs:agente_ao_vivo:achado:<finding_id>` apontando para a mais recente, os dois expirando em 6 horas), reescrito inteiro a cada passo: o que foi pedido ao agente (redigido), o estado (`pensando` enquanto espera o modelo, `agindo` com um comando na coleira, `concluida`, `falhou`), a volta e os passos em ordem, cada um com a volta em que nasceu: `pensamento` (o texto que o modelo escreveu antes de agir), `comando` (argv, fase, hipótese e a decisão da coleira: `pendente`, `recusado`, `planejado` em dry_run ou `executado` com o código de saída e a saída redigida, guardando os últimos 6.000 caracteres), `veredito`, `limite` e `erro`. O `GET /ui/api/findings/{id}/agent-live` lê o documento, e a tela desenha um grafo de tentativas (uma coluna por volta, um nó por comando, colorido pela decisão da coleira) sobre uma linha do tempo. Cada volta também vai ao modelo em streaming com o `scan_id` do scan, então o texto do modelo aparece palavra a palavra no painel ao vivo da triagem, marcado com a volta; o `stream_chunk_builder` remonta os `tool_calls` como a chamada sem stream faria. Antes da 0.7.21 o `POST` segurava a request a execução inteira e o proxy do RoqueOS desistia antes, então a tela dizia que a investigação não tinha começado com o motor ainda rodando; agora a tela acompanha o documento ao vivo desde o primeiro segundo até o estado publicado ser final. Se a execução em segundo plano morrer, o documento fecha como `falhou` com o erro (nasce um novo quando o motor nem chegou a publicar), e a falha vai para a trilha como `investigate.failed`. Limite conhecido: a tarefa vive no processo da API, então reiniciar a API no meio de uma execução a perde. A tela também tem um campo de instruções com pontos de partida prontos (delegar a subagentes, pivotar até onde der, provar impacto em dados), que nasce preenchido com a delegação: sem pedir, o Hermes resolve um achado simples sozinho e não abre subagente. O documento ao vivo é janela, não registro: o que é auditado continua sendo o `investigate.run` e o `investigate.commands` no `audit_log`.

**A execução real vem desligada neste laço.** O `dry_run` do pedido é `true` por padrão: os comandos são planejados e devolvidos, nunca executados. `dry_run=false` exige `AGENT_LIVE_EXECUTION=true`, que é `false` por padrão, e quem chama com `config:manage` (admin). Com a flag desligada, a rota responde 403 com:

```
execução real do agente desligada (AGENT_LIVE_EXECUTION=false): use dry_run=true para ver os comandos planejados
```

O `run_in_kali` aplica a mesma trava de novo, para qualquer outro chamador. A rota exige `scans:run`, tem limite de taxa, grava `investigate.run` na trilha antes de rodar e grava `investigate.commands` com cada decisão depois.

**Aprovação humana, modo `ask`** (`approvals/`, `command_approvals`, `GET /approvals`, `POST /approvals/{id}/approve`|`/deny`) fica entre o plano e a execução sem tocar na coleira: a coleira decide primeiro, e o que ela libera vira uma pendência que uma pessoa aprova ou nega. O tempo limite nega: uma pendência além do `expires_at` é marcada `expired` e o `esta_aprovado` responde não, então a trava fecha fechado, não passa. Quatro olhos (`APPROVAL_FOUR_EYES`, ligado por padrão) impede quem propôs de aprovar o próprio comando: aprovar exige um usuário nomeado (o principal de serviço do `APP_TOKEN` nunca aprova), um propositor registrado e um e-mail diferente (sem diferenciar maiúsculas). Toda transição é um único `UPDATE ... WHERE status = 'pending'`, então duas decisões simultâneas não ganham as duas. A pendência e cada decisão vão para a trilha (`command.request`, `command.approve`, `command.deny`); decidir exige `commands:approve` (só ADMIN). Nada de juiz LLM, de propósito: modelo aprovando modelo não é aprovação humana. A aprovação fica presa ao comando exato e vale uma vez: a pendência guarda um HMAC do comando original, e o ponto de execução tem de chamar `consumir(approval_id, comando)`, um único `UPDATE ... approved -> consumed` condicionado ao HMAC; outro comando, ou o mesmo duas vezes, recebe não. Quem aprova lê o original por `GET /approvals/{id}/command` (na trilha como `command.read`; o original fica cifrado com a `SECRETS_KEY`); aprovar um comando redigido cujo original não foi guardado é recusado, porque aprovar o que não se vê não é aprovação humana. **Ainda não está ligado à execução:** hoje nada no orchestrator chama `criar_pendencia` nem `consumir`, então nenhum comando espera aprovação, e um `GET /approvals` vazio quer dizer que ninguém pediu. O executor da Frente M é quem vai chamá-lo; até lá isto é o mecanismo, não o controle. A rota só move o estado da pendência; nunca roda o comando.

**A coleira** é o `ai/agentic/executor.py`, `check_command()`, uma função pura. Na ordem:

1. **Binário.** Uma lista negra nomeada, em qualquer fase: força bruta (`hydra`, `medusa`, `patator`, `ncrack`), exploração não dirigida (`msfconsole`, `msfvenom`), fuzzing pesado (`ffuf`, `gobuster`, `dirsearch`, `wfuzz`), DoS (`slowhttptest`, `hping3`, `t50`), comando destrutivo (`rm`, `dd`, `mkfs`, `shutdown`, `reboot`, `kill`) e shell ou interpretador (`bash`, `sh`, `zsh`, `python`, `python3`, `perl`, `ruby`, `nc`, `ncat`). Depois, uma lista do que pode, por fase: `recon` permite `nmap`, `naabu`, `httpx`, `subfinder`, `dig`, `host`, `nslookup`, `whois`, `curl`, `openssl`; `exploit` permite `sqlmap`, `nuclei`, `nikto`, `curl`, `openssl`.
2. **Alvo obrigatório.** Sem alvo, sem comando.
3. **Argumentos.** Recusados: metacaractere de shell (`; | & $ \` > <` e quebra de linha); flag que escreve em disco, lê arquivo local ou abre shell, casada por prefixo (`-o*`, `--output`, `--os-*`, `--sql-shell`, `--script`, `-iL`, `-iR`, `--proxy`, `--resolve`, `-L`, entre outras); no `curl`, qualquer opção fora de uma lista explícita do que pode, e qualquer `@arquivo`; e qualquer URL, host, IP, forma numérica de endereço, CIDR ou caminho local no argv que não seja o próprio alvo do achado.
4. **Escopo.** O alvo passa pelo mesmo `validate_target_value` dos scanners (seção 10).

Cada decisão vira um `ExecDecision` com o motivo, e o `to_audit()` põe a decisão na trilha, recusas incluídas.

**Onde o comando roda.** O `resolve_executor()` com `AGENT_EXECUTOR=auto` (padrão) usa o container `cai-kali-toolbox` quando o Docker o vê rodando e, senão, roda no próprio processo (`local`). Nos dois casos o argv vai como lista para o `asyncio.create_subprocess_exec`, nunca por shell, com timeout de no máximo 180 s e saída truncada. No modo local o filho recebe um ambiente mínimo (`PATH`, `HOME`, `LANG`, `LC_ALL`, `TZ`, `TMPDIR`), então o `APP_TOKEN` e o segredo da sessão não chegam a um `nmap` ou a um `curl`.

**O sidecar.** O `docker/images/kali-toolbox/Dockerfile` parte do `kalilinux/kali-rolling` (não do metapacote `kali-linux-large`, de 12 GB) e instala um conjunto escolhido: nmap, masscan, naabu, amass, subfinder, whois e dnsutils; ffuf, gobuster, dirsearch, sqlmap, nikto, httpx, nuclei; gitleaks, trufflehog; checkov, trivy, kube-bench; dnstwist; gvm-tools e python-gvm; metasploit-framework; e o [Hermes Agent](https://github.com/NousResearch/hermes-agent) (Nous Research, MIT), pinado por tag e commit (`HERMES_VERSION`, `HERMES_COMMIT`) e instalado para o UID 1000 pelo instalador dele, que traz o Python 3.14 que ele exige. O build falha abaixo de 2000 templates do nuclei (`NUCLEI_TEMPLATES_MIN`) e quando `msfconsole --version` ou `hermes --version` não executa. Desde a 0.7.11 a imagem traz também o `runner.py`, e desde a 0.7.16 fixa em 4 o teto de delegação one-shot do Hermes e confere no build. Com `HERMES_RUNNER_TOKEN` no ambiente, o container roda o runner como PID 1; sem ele, `sleep infinity`, e o laço com coleira segue usando o container por `docker exec`. A imagem é publicada separada do motor (`scripts/release-docker.sh --operador`, `roqueribeiro1988/roqueos-shield-operador`). O `scripts/placar_agentes.py` mede os dois agentes contra o Juice Shop do lab pelos desafios que o placar do próprio Juice Shop marca como resolvidos, e rodada que não deu para medir sai como não medida, nunca como zero. Ele sobe pelo `docker/compose.scanners.yml`, e dentro do RoqueOS o `roqueos-server` o sobe a partir da imagem do operador. A imagem standalone não o inclui, então ali o agente sempre roda o laço com coleira em modo local, com os binários que a imagem do orchestrator traz (nmap, nuclei, curl e os scanners).

## 9. Superfícies de integração

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="../assets/diagramas/integracoes.escuro.svg">
  <img alt="Superfícies de integração (CLI, REST, AI Fix Bundle, MCP) e o laço scan, conserto, novo scan" src="../assets/diagramas/integracoes.claro.svg">
</picture>

| Superfície | Onde | Observações |
| --- | --- | --- |
| CLI `roqueshield` | `orchestrator/cliente/cli.py` | Cliente da API. `scan start <alvo> --wait --fail-on high` sai com 0 (ok), 1 (achado no limite ou acima), 2 (erro de uso), 3 (scan não terminou `done` ou cobertura incompleta). `scan code <pasta>` empacota uma árvore local (`cliente/empacotar.py`) e sai pelo veredito do gate |
| CLI `cai` | `orchestrator/cli.py` | Motor no próprio processo, dentro da imagem: `scan`, `exposure`, `serve`, `bundle` |
| REST | `orchestrator/api/` | OpenAPI em `/docs`, fotografia em `docs/openapi.json` |
| AI Fix Bundle | `GET /reports/{id}/ai-bundle` | JSON, schema 1.0.0, ids estáveis via `uuid5(deduped_key)` |
| MCP | `roqueshield mcp` (stdio) e `POST /mcp` (HTTP) | Ferramentas `list_scans`, `get_scan`, `get_findings`, `get_ai_bundle`, `list_targets`, `gate_verdict`; `scan_code` só no stdio (ele lê o disco de quem chama); `start_scan` só com as ações ligadas (`MCP_ALLOW_ACTIONS=true` no HTTP, `ROQUESHIELD_MCP_ACTIONS=1` no stdio). Scan que falhou ou veio incompleto volta como erro com o motivo, não como lista vazia |
| DefectDojo | `POST /reports/{id}/export/defectdojo` | Generic Findings Import |

O laço que um agente monta com isso: scan, leitura do bundle, conserto, novo scan, comparação do `deduped_key` entre as duas rodadas. Achado que sumiu foi corrigido; achado que ficou volta para o conserto; achado novo é regressão. Scanner que deixou de rodar entre uma rodada e outra aparece em `scanners_skipped` em vez de parecer conserto. Não existe GitHub Action reutilizável neste repositório. Detalhes em [INTEGRAÇÕES](INTEGRACOES.md).

## 10. Escopo e autorização

O `domain/target_validator.py`, `validate_target_value()`, roda antes de qualquer scan entrar na fila, de qualquer alvo ser criado e de qualquer comando do agente rodar. Ele recusa:

- valor que começa com `-` (injeção de argv no subprocesso do scanner), e valor com barra invertida, espaço ou caractere de controle (os parsers discordam sobre o host dessas URLs);
- esquema de URL que não seja `http` ou `https`; URL de repositório com credencial embutida;
- **sempre**, diga o `LAB_ONLY` o que disser: endereço link-local (o serviço de metadata da nuvem, `169.254.169.254`) e loopback, a não ser que a allowlist traga o próprio endereço de loopback (`127.0.0.1`, `::1`, `localhost`). Dentro de um container, loopback é o próprio RoqueShield;
- com `LAB_ONLY=true` (padrão): host em faixa privada, loopback, link-local, reservada, CGNAT e afins, forma IPv6 que embrulha um IPv4, nome que resolve para qualquer uma delas e nome que não resolve (fail closed), a não ser que o host case com a `TARGET_ALLOWLIST`.

`LAB_ONLY=true` não restringe o scan a alvos de laboratório: um host público que resolve para endereço público passa. O que ele fecha é a rede interna. A `TARGET_ALLOWLIST` aceita hostname, IP, CIDR e curinga `*.dominio`, separados por vírgula ou como array JSON, e vem vazia; num deploy regulado ela guarda o escopo escrito do engagement. O mesmo portão cobre o host de repositório (o `git clone` roda dentro da rede do worker) e o registry de imagem.

`REQUIRE_AUTH_REF=true` torna o `authorization_ref` obrigatório no `POST /scans`; o valor entra no registro de auditoria. O padrão é `false` no `Settings` e `true` no `docker/compose.prod.yml`.

O escopo e a configuração de IA podem ser editados em tempo de execução por `PUT /settings/scope` e `PUT /settings/ai` (`runtime_settings.py`, tabela `app_settings`). **O ambiente vence:** variável definida no ambiente do processo trava o campo, e a API informa isso em `locked`. A política vem do deploy, não de quem tem acesso à tela. O worker aplica os valores gravados no começo de cada job.

## 11. A imagem standalone e o deploy

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="../assets/diagramas/infra.escuro.svg">
  <img alt="Deploy: a stack provisionada pelo RoqueOS, a stack de compose e o container standalone" src="../assets/diagramas/infra.claro.svg">
</picture>

São três formas de rodar, a partir de uma imagem de motor:

**Standalone, um container** (`docker/images/standalone/Dockerfile`). Construída por cima da imagem do motor, para as duas nunca divergirem em scanner, regra ou versão. Acrescenta a tela web (`web/`, Vue 3 e Quasar, servida em `/`; `/ui` redireciona para lá), o Redis, o ZAP com o Firefox do AJAX spider e um invólucro `roqueshield`. O entrypoint é o `orchestrator.standalone.supervisor`, um processo Python rodando como UID 1000 que:

1. cria os segredos de primeiro boot em `/data/secrets` (`APP_TOKEN`, `SESSION_SECRET`, `SECRETS_KEY`, `ZAP_API_KEY`, `REDIS_PASSWORD`, `SETUP_CODE`) sem imprimi-los;
2. roda `alembic upgrade head` antes da API;
3. sobe o Redis (só em 127.0.0.1), o ZAP, a API e o worker, e reinicia quem cair, com espera crescente;
4. deixa `APP_TOKEN`, `SESSION_SECRET` e `SETUP_CODE` fora do ambiente do worker, porque os scanners são filhos do worker e processam conteúdo hostil.

Os dados ficam no volume `/data`, em SQLite por padrão (`/data/shield.db`). A instalação suportada é o `install.sh` da raiz do repositório, que publica a porta só em `127.0.0.1`. Variável que já vem no ambiente vence: um `REDIS_URL` ou `ZAP_BASE_URL` de fora desliga o embutido.

**Compose de produção** (`docker/compose.prod.yml`). A mesma imagem standalone, separada em `shield` (a API, que migra), `worker`s escaláveis, Postgres, Redis e ZAP, com `cap_drop: [ALL]`, `no-new-privileges`, `REQUIRE_IMMUTABLE_AUDIT=true`, `REQUIRE_AUTH_REF` com padrão `true` e `ALLOW_CLOUD_FALLBACK` com padrão `false`.

**Compose de desenvolvimento** (`docker/compose.yml` mais os arquivos opt-in `compose.scanners.yml`, `compose.greenbone.yml`, `compose.lab.yml` com Juice Shop, DVWA e WebGoat, `compose.observability.yml`, `compose.proxy.yml`, `compose.agent.yml`). As portas publicadas ficam em `127.0.0.1`. Veja [DESENVOLVIMENTO](DESENVOLVIMENTO.md).

**Dentro do RoqueOS**, o `roqueos-server` provisiona a stack na rede dele e alcança o orchestrator por um proxy reverso que injeta o `X-API-Token` do lado do servidor; nenhuma porta do RoqueShield é publicada no host. Esse lado mora nos repositórios do RoqueOS, não aqui.

A imagem do motor é construída para amd64 e arm64 e confere o `--version` de cada binário no build; os templates do nuclei têm o mesmo piso de 2000.

## 12. O produto dentro do RoqueOS

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="../assets/diagramas/telas.escuro.svg">
  <img alt="Diagrama de interface do app RoqueShield dentro do RoqueOS: scans, novo scan, detalhe do scan, IA e escopo" src="../assets/diagramas/telas.claro.svg">
</picture>

Esta figura é um diagrama de interface, não uma captura. Dentro do RoqueOS o app é só de admin e fala com esta API por `/pentest/api/*` no `roqueos-server`. A tela standalone em `web/` é um porte da mesma tela, servida pelo próprio RoqueShield e autenticada pelo cookie de sessão dela (com o cabeçalho `X-RoqueShield` exigido nas escritas, contra CSRF). As seções são as mesmas nas duas: scans, novo scan (com a declaração de autorização e o `authorization_ref`), detalhe do scan (resumo, execução, IA, achados), configuração de IA e escopo, e usuários no standalone. Captura real da tela standalone:

![Lista de scans na tela standalone](../assets/screens/pt-BR/02-scans.webp)

Dois comportamentos são decisão de segurança, não de interface. O stepper acompanha as fases por SSE com um polling de reserva, para um stream que não abre não congelar a tela. E a tela de escopo edita o mesmo portão que o servidor aplica no `POST /scans`: não existe caminho em que a tela libere algo que o servidor recusa.

## 13. Segurança e compliance

| Controle | Mecanismo | Onde |
| --- | --- | --- |
| Trilha de auditoria imutável | `audit_log` com o trigger `audit_log_no_update` (`audit_log_immutable()`) recusando `UPDATE` no Postgres; toda ação sensível grava antes de mudar o recurso | migration `0004`, `audit/logger.py` |
| Recusar trilha editável | No SQLite o trigger não existe; o boot loga `audit.mutable_trail`, e `REQUIRE_IMMUTABLE_AUDIT=true` se recusa a subir | `main.py`, `config.py` |
| Recusar token de exemplo | O boot recusa `APP_TOKEN` vazio ou de exemplo, que vale ADMIN de serviço; `ALLOW_INSECURE_APP_TOKEN=true` é a saída só para desenvolvimento | `config.insecure_boot_errors` |
| Escopo | `validate_target_value`, seção 10 | `domain/target_validator.py` |
| Referência de autorização | `REQUIRE_AUTH_REF` | `api/routers/scans.py` |
| Identidade | Token de serviço (`hmac.compare_digest`), token por usuário guardado como SHA-256, OIDC (Entra ID, Keycloak, Okta via authlib), login por senha com cookie de sessão no standalone | `api/deps.py`, `auth/` |
| RBAC | `admin`, `operator` (dispara e lê), `auditor` (lê e tem `audit:read`), `viewer` (lê) | `domain/roles.py` |
| Dado pessoal e de cartão | Scrubber antes de qualquer LLM externo, no bundle e nos metadados da auditoria | `domain/scrubber.py` |
| Soberania de dados | Modelo local via `LLM_API_BASE`; `ALLOW_CLOUD_FALLBACK=false` proíbe a travessia local → nuvem | `ai/gateway.py` |
| Segredo em repouso | Chave de IA gravada pela tela é cifrada com Fernet (`SECRETS_KEY`) e nunca volta | `runtime_settings.py` |
| Logs | Um processor do structlog redige credencial antes do stdout e do stream SSE | `domain/redaction.py` |
| Cabeçalhos HTTP | CSP na tela, `X-Frame-Options: DENY`, `nosniff`, `no-referrer` | `main.py` |
| Limite de taxa | `RATE_LIMIT_PER_MINUTE` (20) por principal em `POST /scans`, `/exposure/scan`, `/investigate` | `api/ratelimit.py` |

Antes de testar um ativo real: autorização por escrito e janela combinada. O Metasploit vai na imagem do Kali desde a 0.7.7, por aprovação dedicada do mantenedor: o que limita o alcance dele são os alvos que o operador alcança pela rede, não deixá-lo de fora. Ameaças, atores e fluxos de dado estão no [MODELO DE AMEAÇAS](MODELO-DE-AMEACAS.md); para relatar uma vulnerabilidade, [SECURITY](../../SECURITY.md).

## 14. Decisões de design

| Decisão | Alternativa descartada | Por quê |
| --- | --- | --- |
| Três níveis de cobertura (`[]`, `ScanIntegrityError`, `coverage_gaps`) | Lista vazia em qualquer falha | Senão scanner quebrado e alvo limpo ficam iguais |
| `coverage_gaps` vira achado só no `_run_adapter` | Cada adapter emite o próprio aviso | Quinze adapters lembrarem é convenção; um lugar é mecanismo |
| `FAILED` quando nada rodou | `DONE` com zero achados | Verde é a cor de alvo limpo |
| Lista de scanners resolvida e filtrada por tipo de ativo | Instanciar o que foi pedido | O scanner incompatível levantava, era engolido e fechava o scan com zero achados |
| Ruleset do Semgrep na imagem, validado no build | `--config auto` ou packs do registry | `auto` não roda com métricas desligadas; os packs precisam de egress que um banco não tem |
| Orchestrator e worker da mesma imagem | Imagens separadas | Um build, um conjunto de binários; a API responde 202 enquanto o worker varre |
| Relatório renderizado antes da persistência | Persistir primeiro | O caminho do relatório precisa existir para entrar na linha do scan |
| Triar todo achado, low e info incluídos | Pular info | Alvo endurecido só rende low e info; a IA nunca rodava |
| A coleira no executor, como função pura | Regras no system prompt | Prompt não contém um agente com shell |
| Hermes com shell, limitado por um perímetro em volta do container (03/12/2026) | Ficar só com o laço com coleira | A coleira recusava quase tudo o que um atacante tentaria; uma ferramenta de defesa deve alcançar até onde o ataque alcança. O perímetro é a parte que falta construir |
| O runner devolve linhas cruas; o orchestrator parseia, redige e publica | O runner fala com o Redis e parseia | Nenhuma credencial do Redis e nenhum pacote do orchestrator no container que roda um agente com shell |
| Recusa de escopo nunca cai para o outro motor | Tentar o laço com coleira quando o Hermes recusa | Um segundo motor para um alvo recusado contorna a checagem de escopo |
| Nós dos subagentes a partir dos arquivos de transcript do próprio Hermes | Uma ferramenta de delegação nossa transmitindo eventos dos filhos | O Hermes v0.23 não transmite eventos de subagente; os transcripts dele já existem, e trocar a ferramenta de delegação não foi preciso |
| argv em lista, nunca shell | String de comando | Sem shell, não há metacaractere para escapar |
| `AGENT_LIVE_EXECUTION` desligado por padrão | Execução real a pedido | Cada rodada de revisão achou outro jeito de um argv ler arquivo ou sair do alvo; num container só, o comando nasce ao lado dos segredos |
| Escopo falha fechado quando o DNS falha | Liberar o que não resolve | Uma defesa que aprova no erro é o defeito do silêncio de novo |
| O ambiente trava a configuração de runtime | A tela sobrescreve tudo | A política vem do deploy |
| Standalone construído sobre a imagem do motor | Uma imagem à parte | As duas nunca divergem |
| Diagramas como código, com `--check` | Figuras desenhadas à mão | Diagrama velho reprova no CI |

**De onde veio o agente.** Os primeiros agentes foram feitos sobre o [CAI, o Cybersecurity AI framework](https://github.com/aliasrobotics/cai), e é por isso que o motor e o pacote ainda se chamam `cai`. O extra `agentic` que instalava o `cai-framework` saiu em 23/10/2026: a última versão (0.5.10) carrega o GHSA-4996-996j-2m9r e pinava `openai==1.75`, o que prendia o `litellm` numa versão vulnerável. Hoje o laço é deste projeto (`litellm` mais o executor), e desde a 0.7.12 o Hermes é o segundo motor. O container `cai-expert` é o que sobrou dessa época, e nada na esteira o chama.

### Pontos de extensão

| Para acrescentar | Onde | O que os gates exigem |
| --- | --- | --- |
| Um scanner | um `*_adapter.py` implementando `ScannerAdapter` em `orchestrator/adapters/`, registrado no `_build_adapters` | `health()` com ida e volta, os três níveis de cobertura, teste com fixture, uma linha neste documento ([ESTENDER](ESTENDER.md)) |
| Uma regra do Semgrep | `orchestrator/adapters/regras_semgrep/` | um caso no gabarito da régua que ela pegue |
| Um modelo | qualquer endpoint compatível com OpenAI no `LLM_API_BASE`, ou um provedor que o `litellm` conheça | nada: o `litellm` é a única porta para um LLM |
| Um consumidor de achados | o AI Fix Bundle, a API REST, o MCP ou os códigos de saída da CLI | a versão do schema do bundle ([AI-FIX-BUNDLE](AI-FIX-BUNDLE.md)) |
| Um relatório | `orchestrator/reporting/` | o formato canônico de `Finding`, nunca uma variante |

## 15. Limites conhecidos

- **Dois adapters nunca são construídos.** `censys` e `kube_bench` existem e têm teste, mas caminho de produção nenhum os instancia. Por isso um alvo `k8s_resource` não tem scanner na esteira do scan: o `POST /scans` o recusa com 422, e um `run_scan` direto termina `FAILED` com o motivo em `scanners_skipped`.
- **Um host por scan.** Os adapters de um scan rodam juntos no mesmo worker, até `SCAN_ADAPTER_CONCURRENCY`; não há scan distribuído. O compose de produção pode rodar mais workers (`--scale worker=N`), o que espalha scans, não os adapters de um scan. Com ZAP e nuclei juntos a carga sobre o alvo dobra: use `SCAN_ADAPTER_CONCURRENCY=1` quando a janela acordada com o dono pedir uma ferramenta de cada vez.
- **Sem agendamento e sem diff entre execuções.** Cada scan é avulso; a comparação entre rodadas fica com quem chama (o `deduped_key` é o que permite).
- **DNS rebinding.** O portão de escopo resolve o nome na validação; não resolve de novo na hora do scan.
- **O scan autenticado** cobre cabeçalhos e uma URL de OpenAPI para `zap` e `nuclei`. Não há gravação de fluxo de login, nem multi-tenancy (isolamento por organização ou projeto).
- **Logs ao vivo.** O ring buffer do SSE é do processo do orchestrator. Na stack de compose, o log do worker (onde rodam os scanners) não chega até ele; o standalone leva a saída de cada processo pelo Redis até a aba de execução.
- **O sidecar Kali** usa `|| true` e alternativas em várias instalações, e alguns downloads estão presos a nomes de arquivo amd64, então uma ferramenta pode faltar num build sem reprovar o build. A imagem do operador é só amd64.
- **O motor Hermes** ainda não tem perímetro de rede, recebe a chave do modelo no ambiente do processo, e não passa pelo scrubber o que lê do alvo antes de mandar ao modelo. A lista completa está no [HERMES.md, seção 8](HERMES.md#8-limites-conhecidos).
- **A efetividade do agente foi medida uma vez.** A primeira rodada comparativa do `scripts/placar_agentes.py` (05/12/2026, Juice Shop do lab, o mesmo modelo local nos dois motores, uma rodada de cada, só dificuldade 1) deu ao Hermes 3 desafios resolvidos em 1.800 s (cortado pelo teto de tempo) e ao laço com coleira 1 em 319 s. Sinal direcional, não veredito.
- **`_cai_framework_available()`** só devolve o `AGENT_ENABLED`; o nome é histórico.
- **Código sem uso:** `render_pdf()` e `semantic_dedup()`. O container `cai-expert` não é operacional.
- **Greenbone** precisa da stack dele e de uma sincronização de feed de 30 minutos a 3 horas. A exportação para o **DefectDojo** usa o import genérico e pode precisar de ajuste de campos.
- **Sem GitHub Action reutilizável.** A integração com CI se faz pelos códigos de saída da CLI.
- **O modo de aprovação `ask` não está ligado a nenhuma execução** (seção 8): a API de aprovação funciona, a aprovação fica presa ao comando exato e vale uma vez (`consumir`), mas nenhum caminho de código cria uma pendência antes de rodar um comando. Isso é a Frente M.

## 16. Como os diagramas são feitos

Os SVGs de `docs/assets/diagramas/` (claro e escuro, em português e em inglês) são gerados, não desenhados à mão:

```bash
python scripts/gen_diagrams.py           # escreve os SVGs
python scripts/gen_diagrams.py --check   # reprova se um SVG está velho, faltando ou órfão
```

- Um módulo por diagrama em `scripts/diagrams/` (`d01_context.py` a `d10_hermes.py`), sobre uma pequena biblioteca de desenho, o `c4lib.py`. Cada texto é um par `tr("pt", "en")` dentro do módulo, e cada módulo gera quatro arquivos: `<nome>.claro.svg` e `<nome>.escuro.svg` (português), `<nome>.en.claro.svg` e `<nome>.en.escuro.svg` (inglês).
- O `d10_hermes.py` lê os números dele (filhos por delegação, teto de turnos, intervalos de leitura, expiração, porta do runner, versão do Hermes) dos arquivos que os definem e levanta quando não acha um, então uma mudança no código faz o `--check` reprovar até o diagrama ser regerado. Testado trocando o teto de filhos do Dockerfile de 4 para 5: o `--check` acusou os quatro arquivos `hermes-subagentes` desatualizados.
- O `--check` roda no CI. Reprova arquivo alterado à mão, arquivo faltando e arquivo na pasta que nenhum módulo gera. Ele desliga o cache de bytecode, porque um módulo restaurado com um `.pyc` velho já fez o check comparar contra um código que não estava mais lá.
- O texto é medido pelo `scripts/diagrams/metrics.json`, uma tabela de avanço por caractere extraída uma vez das fontes reais e versionada. A mesma entrada dá o mesmo SVG em qualquer máquina, com ou sem a fonte instalada.
- Se um diagrama e o código discordarem, o código vence e o diagrama é corrigido na mesma mudança.

O resto da documentação é vigiado do mesmo jeito: o `scripts/check_docs_fresh.py` (job "Documentação em dia" no CI) reprova quando um scanner construível não aparece aqui ou no README, quando a contagem de adapters escrita aqui está errada, quando um campo do `Settings` falta no `.env.example`, ou quando as versões do instalador, do pacote e da tela divergem.

---

## Quando algo não funciona

- O scan terminou com zero achados: confira `coverage_complete` e `scanners_skipped` antes de acreditar.
- Um scanner está em `scanners_skipped`: o motivo é a mensagem; o [QUANDO QUEBRA](QUANDO-QUEBRA.md) mapeia os comuns.
- Um alvo foi recusado: a seção 10 diz qual regra; a tela só oferece "liberar no escopo" onde isso faz sentido.
- A investigação só planeja: é o `AGENT_LIVE_EXECUTION=false`, o padrão (seção 8).
