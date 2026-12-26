# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.7.31] - 2026-12-26

### Fixed

- **Dois scans ao mesmo tempo não perdem mais o semgrep.** O worker roda até 4 scans, e cada semgrep abre um processo por núcleo: em 2 GB, dois juntos faziam o sistema matar um deles, e o scan saía com cobertura incompleta. Agora roda um por vez no worker (`SEMGREP_MAX_CONCURRENT`, padrão 1) e os outros esperam. Medido em 352 scans: sozinho, nenhuma falha em 232; acompanhado, 19 em 120.
- **Semgrep morto pelo sistema aparece como falha, com o código no log.** O sinal vinha como código negativo e passava por sucesso; o scan parava depois, dizendo só que o relatório não foi escrito.
- **O semgrep não deixa processos para trás.** Cancelado, ou morto pelo sistema, os processos que ele abriu seguiam rodando e ocupando memória. Agora eles terminam antes de o próximo scan começar.
- **Esperar a vez não conta como scanner pendurado.** A espera tem teto próprio, de 25 minutos, e o motivo aparece na cobertura do scan.

## [0.7.30] - 2026-12-23

### Fixed

- **A triagem por IA sabe de que repositório veio o segredo e se ele é público.** No perfil Exposição o achado levava só `arquivo:linha`, e a IA rebaixava chave que assina login porque "dependia de acesso ao repositório", mesmo com ele aberto na internet. A visibilidade é a que o GitHub responde na busca. Senha de banco que só serve na rede interna e segredo em arquivo de teste continuam baixos.
- **A triagem não confunde mais a nossa máscara com placeholder.** O valor chega à IA como `REDACTED`, e ela lia isso como "valor de exemplo commitado" e rebaixava o achado.
- **O achado do `github_exposure` não chama mais repositório privado de público.** O texto era fixo, e um token com acesso a repositório privado também os encontra.

## [0.7.29] - 2026-12-23

### Fixed

- **O `dnstwist` não derruba mais o DNS dos outros scanners no perfil Exposição.** Ele limitava threads, não ritmo: com um DNS rápido passava do que a rede aguenta, e o resolvedor recusava tudo por mais de 20 segundos. O Shodan, a busca de subdomínios e a triagem por IA falhavam nessa janela. Agora são no máximo 40 consultas por segundo, e o `dnstwist` roda por último, depois da triagem do resto; os achados dele são triados em seguida. A parte dele leva cerca de 100 segundos por domínio.
- **O Shodan procura o domínio, não uma organização com o nome do domínio.** A busca era `org:"exemplo.com.br"`, que dá zero para qualquer alvo e parecia um resultado limpo. Agora é `hostname:exemplo.com.br`, mais `org:"Nome"` quando a empresa tem nome próprio.
- **O `shodan` pulado diz o motivo certo**: chave ausente, chave recusada, Shodan sem resposta ou plano sem busca. O plano gratuito aceita a chave e recusa a busca.

## [0.7.28] - 2026-12-23

- A CLI e o MCP exigem HTTPS para servidores remotos. HTTP continua disponível em localhost, 127.0.0.1 e ::1. Configuração gravada atomicamente e segredos locais protegidos contra links.
- OpenAPI documenta a autenticação e as rotas públicas. Cada lista de entrada em POST /exposure/scan aceita até 100 itens.
- Atualizações de segurança em OpenTelemetry e vue-i18n, filtros de arquivos sem regex dinâmica e ações de CI fixadas por commit.
- Jenkins executa os testes da interface antes de gerar o pacote. As regras locais de análise ganharam os metadados de impacto e probabilidade.

## [0.7.27] - 2026-12-23

### Security

- O Git temporário dos envios e da régua recebe um ambiente mínimo, sem configuração global ou índice herdado.
- O orquestrador recusa chaves reais para o operador que usa argumentos de processo. O operador requer um modelo local sem autenticação.
- O relatório identifica o arquivo dos achados de configuração do Trivy para permitir exceções restritas ao gabarito.

### Fixed

- **O `github_exposure` pulado diz o motivo certo.** Token vencido e GitHub fora do ar também apareciam como "GITHUB_TOKEN ausente", o que mandava configurar um token que já existia. Agora o relatório separa os três: token ausente, token recusado (inválido ou vencido) e GitHub que não respondeu.

## [0.7.26] - 2026-12-22

### Fixed

- **No perfil Exposição, `gitleaks` e `trufflehog` não somem mais do relatório.** Sem o `GITHUB_TOKEN`, os dois eram pedidos e não apareciam nem como rodados nem como pulados. Agora saem como pulados, com o motivo. Se a busca no GitHub roda e não acha repositório, um achado INFO diz que não havia o que varrer, e a cobertura segue completa. Falha em parte dos repositórios aparece só como pulado, com quantos foram varridos.
- **A varredura de segredo nos repositórios achados diz o que ficou de fora.** Os repositórios além dos 5 primeiros eram descartados sem aviso, e a lacuna declarada pelo `github_exposure` era enviada ao `gitleaks` como se fosse um repositório.

## [0.7.25] - 2026-12-22

Primeira versão da correção do perfil Exposição a virar release. As imagens `v0.7.24` chegaram ao Docker Hub, mas o SAST da esteira reprovou antes do merge: a tela da `v0.7.24-standalone` tem as CVEs abaixo. Use a 0.7.25.

### Security

- **Quatro CVEs altas saem das dependências.** `vue-i18n` 11.4.19 (CVE-2026-144407 e CVE-2026-144408) e `dompurify` 3.5.1 (CVE-2026-144292) na tela da imagem standalone; `mcp` 1.30.0 (CVE-2026-115563) no lock de desenvolvimento, onde o `semgrep` fixava a 1.29.0. A imagem do motor já usava o `mcp` corrigido e não leva a tela.
- **As exceções do SAST da esteira ficam escritas, com motivo e validade.** `.roqueos-shield/excecoes.yml` cobre as chamadas de subprocesso em lista e os defeitos plantados no gabarito de testes, até 30/06/2027. `tests/unit/test_excecoes_sast.py` limita o alcance: IaC fora do gabarito, Dockerfile como root ou exceção de arquivo que não existe mais reprovam.

### Changed

- A regra de `random` previsível passa de CWE-330, que o MITRE desaconselha por ser genérico, para CWE-338.

## [0.7.24] - 2026-12-22

### Fixed

- **O perfil Exposição (OSINT) volta a rodar.** No RoqueOS, um scan de Exposição em `orgavisto.com.br` fechou em **Falhou** em 5 s com os quatro vetores pulados. Dois eram defeito da imagem: o `dnstwist` saía com código 2 (`missing ssdeep library`) porque a imagem não levava o `ppdeep`, e o `subdomain_takeover` não achava `subfinder` nem `httpx`, que só existiam no kali-toolbox. A imagem agora leva o `ppdeep` e o `dnspython` (pins; sem o segundo o dnstwist não lê MX, que decide a severidade) e os dois binários da ProjectDiscovery, em `/opt/projectdiscovery/bin` na frente do PATH: o pacote Python `httpx` instala um script `/usr/local/bin/httpx` homônimo que o sombrearia. O build reprova se qualquer um deles não executar. Os outros dois (`github_exposure`, `shodan`) são as chaves `GITHUB_TOKEN` e `SHODAN_API_KEY`, configuração e não defeito.
- **O dnstwist que falha diz por quê.** O adapter lia o stderr e o descartava; a tela mostrava só "terminou com status failed". Agora o fim do stderr vai no motivo do vetor pulado. A flag depreciada `--ssdeep` virou `--lsh ssdeep`, e o próprio domínio do alvo (`*original`) deixou de virar achado "Typosquat detectado". O `!ServFail`, que o dnstwist conta como registrado, deixou de virar typosquat e passa a ser lacuna de cobertura, e o alvo que não resolve também declara lacuna. A similaridade da página é lida do campo certo (`ssdeep`, não `ssdeep_score`): um clone com MX nunca chegava a HIGH. O dnstwist roda com 4 threads: o padrão dele chegou a 1042 consultas de DNS por segundo na medição, contra 180 com o teto, e uma rajada assim pode saturar o resolvedor da rede. Testes em `tests/unit/test_dnstwist_adapter.py`, com mutação em cada ponta.
- **A fotografia do código enviado não escapa para outro repositório.** `fotografar_em_git` rodava `git init/add/commit` herdando o ambiente do processo; dentro de um hook do git (o pre-push do `roqueos-gate`), `GIT_DIR` e `GIT_INDEX_FILE` apontavam o repositório de quem dava push, e os testes fizeram cinco commits "codigo enviado" na branch dele, um apagando a árvore inteira (21/12/2026). O git agora roda sem as variáveis locais de repositório (`git rev-parse --local-env-vars`). Teste em `tests/unit/test_codigo_enviado.py`.

### Security

- **Os scanners em Go saem compilados do fonte, e a lista de aceites do Trivy zera.** As releases oficiais de nuclei, gitleaks, trivy, subfinder e httpx saíam com Go anterior ao 1.27.5 e com `x/net` e `klauspost/compress` vulneráveis, e o Trivy do release barraria a 0.7.24. Os cinco passam a ser compilados no build do mesmo tag oficial, com o commit conferido, Go 1.27.5 e as dependências corrigidas; no nuclei sobem também kin-openapi, go-git e grpc. A versão de cada ferramenta não muda. Os aceites do `.trivyignore.yaml`, que venciam em 23/12/2026, saíram todos.

### Added

- **Esteira Jenkins.** `Jenkinsfile` (só chama a biblioteca da família) e `scripts/gate.sh`, com os jobs do `ci.yml` que cabem num agente Linux sem Docker: lockfile, ruff, docs, diagramas, silêncio, mypy, pytest com o piso e a tela standalone.

## [0.7.23] - 2026-12-11

### Fixed

- **O relato parcial chega inteiro ao laudo, e o executivo diz que é parcial.** Na prova da 0.7.22 (Juice Shop do lab, 2 subagentes, 60 min), a cadeia saiu nos dois laudos com 8 etapas, do erro do SQLite ao bypass de login como admin, mas o resumo do relato parcial parou em "…respondem com o perfil do": `max_tokens=1500` cortou antes do `IMPACTO`, e o impacto do Hermes não chegou ao laudo. O resumo agora tem 4.000 tokens e pede no máximo 8 etapas de uma linha. O laudo executivo marcava a brecha "confirmada" sem dizer que o relato era parcial; agora mostra "relato parcial" e uma linha explicando que o tempo acabou antes do veredito.
- **O trivy que falha diz por quê.** O adapter roda com `--quiet` e descartava o stderr: a régua do CI caiu duas vezes com "trivy terminou com status failed" e mais nada. Agora o fim do stderr vai ao log (`trivy.falhou`, com o código de saída). Teste em `tests/unit/test_silencio_adapters.py`.

## [0.7.22] - 2026-12-11

### Fixed

- **O teto de tempo do Hermes não apaga mais o que os subagentes alcançaram.** Na 0.7.21, no Juice Shop do lab, o Hermes delegou a 3 subagentes (SQLi por UNION, pivô e superfície), eles trabalharam 26 minutos com um modelo local lento (524 do Cloudflare, esperas de 160 s) e o teto de 30 min fechou tudo como `falhou` com veredito vazio: o laudo dizia só "TimeoutError". Agora o teto é `HERMES_TETO_MINUTOS` (60 por padrão) e, ao bater, o que o orquestrador e cada subagente alcançaram vira **relato parcial**: o modelo resume no bloco fixo da cadeia (até 4 min), ou a transcrição fica bruta se ele não responder; o documento fecha `concluida` com `parcial: true` e o veredito abre com "RELATO PARCIAL", então o laudo diz o que é. Sem nada alcançado, continua `falhou`. "Explorada" só sai se o relato disser.
- **O grafo dos subagentes não congela mais.** O subagente escreve texto de várias linhas e o log é por linha física: só a primeira traz `HH:MM:SS tipo |`. As outras caíam em `live_linha_ilegivel` e o documento ficou 28 minutos parado com 3 subagentes trabalhando. Linha sem cabeçalho agora continua o passo anterior do subagente. Testes em `tests/unit/test_hermes_teto_parcial.py`.
- **Subagentes simultâneos casam com as vagas do modelo.** Medido no servidor2: a DGX Spark lê ~22 mil tokens em ~20 s e atende 2 pedidos por vez; três subagentes em paralelo esperaram 20,7 / 55,3 / 85,1 s pelo primeiro byte, e com o pai ou contexto maior o último passava de 100 s e o Cloudflare devolvia 524 (três vezes na prova, cada uma custando ~100 s mais 120 s de espera do Hermes). `HERMES_SUBAGENTES_SIMULTANEOS` (padrão 2) vai ao runner, que fixa `delegation.max_concurrent_children` antes de subir o Hermes (se não conseguir, o Hermes não sobe), e o objetivo pede para delegar em rodadas desse tamanho.

## [0.7.21] - 2026-12-10

### Changed

- **`POST /investigate/{id}` responde 202 e a investigação roda em segundo plano.** No RoqueOS, a investigação do modo invasor (o Hermes explorando, pivotando e delegando a subagentes) passava de dois minutos e o proxy do roqueos-server desistia antes do fim: a tela dizia "a investigação não começou" com o motor ainda rodando. A rota agora valida, audita `investigate.run` e responde na hora (`estado: aceita`, `acompanhar`); a tela segue pelo documento ao vivo (`GET /ui/api/findings/{id}/agent-live`). A trilha `investigate.commands` e a linha em `exploitations` são gravadas ao fim. Se a execução morrer, o documento fecha como `falhou` com o erro e a falha vai para a trilha como `investigate.failed` (contrato do silêncio). `?aguardar=true` mantém o 200 bloqueante para scripts (o `scripts/placar_agentes.py` passa a usá-lo). Limite: a tarefa vive no processo da API; reiniciar a API no meio perde a execução.

### Added

- **Campo de instruções na investigação.** A tela ganha "Instruções para o agente", com três pontos de partida prontos (delegar a subagentes, pivotar até onde der, provar impacto em dados), nascendo preenchido com a delegação: sem pedir, o Hermes resolve achado simples sozinho e o grafo fica sem subagentes. 10 idiomas. O mesmo campo foi para o RoqueOS (roqueos-front PR 393).

## [0.7.20] - 2026-12-10

### Fixed

- **A cadeia inteira do Hermes chega ao laudo.** Na 0.7.18, no Juice Shop do lab, o Hermes explorou a SQL injection da busca em cinco etapas (injeção confirmada, filtro quebrado, colunas contadas, linha forjada por UNION, versão do SQLite) e o laudo executivo saiu com o cartão "explorada" vazio: sem acesso, sem impacto, sem etapas. O resultado do Hermes marcava só `exploited`. Agora acesso, impacto e etapas saem do relato do Hermes (`orchestrator/ai/agentic/hermes_cadeia.py`, parse determinístico sobre texto já redigido): pelo bloco fixo que o objetivo passa a pedir (`CADEIA DE ATAQUE:`, `ACESSO ALCANÇADO:`, `IMPACTO:`, `EXPLORADA:`) ou, quando o modelo não o entrega, pelos cabeçalhos `## Etapa N` e pelos itens "Contas", "Dados alcançados" e "Impacto" do markdown. O executivo e o técnico mostram os três.
- **O relato do Hermes guarda o começo.** O veredito passava por um teto de 2.000 caracteres que guardava o FIM, e o laudo técnico mostrava o relato a partir de `…g","createdAt"`, sem as etapas 1 a 4. O teto agora é 60.000 e, acima dele, guarda começo e fim com o meio marcado. Testes em `tests/unit/test_hermes_cadeia_completa.py`, com mutação: voltar ao teto antigo ou ao `attack_chain: []` reprova.

### Documentation

- **README reescrito para contar por que o projeto existe.** A abertura e o "Por que existe" contam a história do mantenedor: a invasão ao RoqueOS com mineração de Bitcoin, a busca por soluções caras e desconectadas, o Kali com uma IA no comando das ferramentas, o Hermes como invasor que explora e pivota, o gate local no editor via MCP, e os modelos locais por custo e profundidade. O README segue a ordem do padrão aidlc-harness (começar, por que existe, como funciona, o que vem no projeto, estado, limites) e cai de 275 para 174 linhas; o detalhe que saiu dele foi para onde já era a casa: a tabela da régua de efetividade para `docs/TESTING.md`, a história do CAI e os pontos de extensão para `docs/ARCHITECTURE.md`. Os limites do Hermes que a 0.7.18 consertou (`dry_run`, auditoria por comando, `final_assessment`) saem do README e da arquitetura, que ainda os listavam.
- **O Hermes e os subagentes documentados contra o código.** Doc novo `docs/HERMES.md` (com o par `docs/pt-BR/HERMES.md`): quando a investigação usa o Hermes, o caminho de uma investigação, como os subagentes são criados (`delegate_task`, até 4 por delegação, um nível), ciclo de vida, o que os limita, como se comunicam, o grafo ao vivo, a parada, o contrato HTTP do runner, configuração, auditoria e limites conhecidos. A arquitetura, o README, a referência, o glossário, o modelo de ameaças e o "quando quebra" deixam de dizer que o Hermes é "fase 0" fora da rota de investigação. Os limites que a doc agora declara: o `dry_run` não segura o Hermes (`--yolo` sempre), não há perímetro de egress, não há `investigate.commands` para execução do Hermes, a chave do modelo entra no ambiente do processo no container do operador, e o veredito não chega ao `final_assessment` do `POST` (o agregador guarda objeto, o adaptador lê string). Diagrama novo `hermes-subagentes`, gerado por `scripts/diagrams/d10_hermes.py`, com os números lidos do código (teto de filhos do Dockerfile, teto de turnos, intervalos e prazos), então o `--check` do CI reprova quando o código muda e o desenho não. O `agente-kali` passa a mostrar os dois motores. O estado do projeto no README sai da 0.5.1 para a 0.7.17, com a suíte medida hoje (1098 passam, 22 pulados).

## [0.7.19] - 2026-12-10

### Added

- **Standalone em um comando, com o modelo e o laboratório.** O `install.sh` aceita o modelo por variável (`ROQUESHIELD_MODEL` com a chave do provedor, ou `ROQUESHIELD_LLM_URL` para um servidor local, com `localhost` trocado por `host.docker.internal`), `--lab` sobe o OWASP Juice Shop fixado por digest numa rede própria e já no escopo como `http://juice-shop:3000`, e o fim imprime o endereço neste computador e na rede. A chave vai ao container por nome (`docker run -e NOME`), nunca na linha de comando, e nunca é impressa. Rodar de novo sem variável não recria (não corta scan); outra configuração recria mantendo o volume; `--update` herda modelo, chave e laboratório. Testes em `tests/unit/test_install_um_comando.py`, contra um `docker` falso.
- **Código (SAST) pelo navegador e veredito do gate na tela do standalone**, portados da tela do RoqueOS: escolher a pasta ou um `.tar.gz`, enviar e acompanhar; o resumo de um scan de código mostra o veredito do gate.
- **A cadeia de exploração na tela ao vivo.** O veredito do agente mostra se explorou, o acesso obtido, o impacto e a cadeia em ordem (os campos da 0.7.18, que a tela não exibia).

### Changed

- **Templates do nuclei pinados na tag `v10.5.4`** e clonados no build das duas imagens, em vez do `nuclei -update-templates`, que pergunta a "latest" à API do GitHub sem token: no runner do CI o limite anônimo fazia baixar 2 templates em vez de ~14 mil, e o piso do build barrava a imagem.
- **O instalador publica a porta na rede por padrão**, para um celular ou um colega abrirem a tela; `--local` volta ao `127.0.0.1`. A tela pede login e o primeiro admin exige o código de primeiro uso.
- **A tela do standalone recebe os consertos do QA do RoqueOS de 05 a 07/12**: a aba da IA conta só a triagem, erro do agente traduzido em vez do texto cru do servidor, 504/524 de proxy não encerram uma investigação viva, confiança e situação do achado no idioma, perfil escondido em scan de código, fases na ordem do engine (relatório antes de salvar), números no formato do idioma e sem as faixas coloridas laterais.

## [0.7.18] - 2026-12-10

### Changed

- **O agente explora e invade o achado, não só confirma.** A etapa de IA deixa de parar no veredito "é real": o Hermes (e o laço com coleira) recebe ordem de ataque — explorar a brecha, pivotar dentro do alvo autorizado e medir até onde um atacante chega. O `conclude` ganha `exploited`, `access_gained`, `impact` e `attack_chain`; a exploração persiste na tabela nova `exploitations` (migração 0016); o laudo executivo compila a seção "Cadeia de exploração ofensiva" e o técnico mostra a cadeia por achado.

### Fixed

- **`dry_run` honrado com o Hermes.** `dry_run=true` nunca cai no Hermes (que roda em `--yolo`); vai ao laço com coleira, que planeja sem executar.
- **Veredito do Hermes chega ao `final_assessment`.** O adaptador lê o veredito-objeto do agregador, não só string.
- **Comandos do Hermes na auditoria.** `investigate.commands` passa a somar ferramentas, delegações e passos de subagente.

## [0.7.17] - 2026-12-08

### Fixed

- **Credencial recusada para a triagem no primeiro lote.** Com a chave errada, cada lote ia ao gateway e voltava em 0,1 s com o mesmo 401: no RoqueOS, em 08/12/2026, foram 54 cartões vermelhos de "LiteLLM Virtual Key expected" numa varredura só. Agora o primeiro `AuthenticationError`/`PermissionDeniedError` corta os lotes que ainda não saíram, os achados recebem a triagem determinística com o motivo, e o motivo e o cartão do "Modelo ao vivo" dizem o que fazer (configurar a chave da conexão de IA; no LiteLLM, uma chave virtual `sk-`). Erro passageiro (timeout, 5xx) segue sem interromper. Teste de mutação em `tests/unit/test_triagem_credencial_recusada.py`: sem o corte, 54 chamadas em vez de 1.

## [0.7.16] - 2026-12-07

### Fixed

- **A delegação com mais de dois subagentes deixa de ser recusada.** Numa execução one-shot (o modo do runner) o Hermes limita a delegação a `delegation.oneshot_max_children`, 2 por padrão, e recusa a delegação INTEIRA quando o agente pede mais: em produção, uma investigação de três frentes virou zero subagentes e o agente principal fez tudo sozinho. A imagem do operador agora fixa o limite em 4 e confere no build. Medido em produção com o limite em 4: a mesma investigação abriu três subagentes, e os três fecharam como concluídos no grafo (8, 25 e 48 passos).
- **O grafo mostra por que a delegação falhou.** Antes, uma recusa do `delegate_task` virava só `erro`, sem motivo, e os subagentes pedidos ficavam "em andamento" para sempre. Agora o motivo vai para o passo da delegação (`erro`) e os subagentes que nunca rodaram fecham como erro, também quando o Hermes devolve `{"error": ...}` sem marcar `is_error`.
- **`release-docker.sh --operador` publica depois do motor.** A checagem "o motor desta versão já está no Hub" rodava antes do caminho do operador, então publicar o motor primeiro (a ordem natural) barrava a imagem do operador da mesma versão. Agora ela vale só para o motor; o operador tem a checagem própria. A 0.7.15 do operador saiu com este script.

## [0.7.15] - 2026-12-07

### Fixed

- **O subagente fecha no grafo ao vivo quando termina.** O manifesto que o Hermes v0.23.6 escreve marca a tarefa só com `status`/`exit_reason` (`"completed"`), sem o campo `completed` que o parser lia: em produção a delegação concluía e os subagentes ficavam "em andamento" para sempre. O parser agora lê o `status` (concluída, ou erro para `failed`/`timeout`/`cancelled`), o runner reemite o manifesto toda vez que ele muda (antes só a primeira leitura, ainda `running`, chegava ao orchestrator) e o subagente que falhou aparece como erro.
- **Uma delegação antiga não sequestra a atual.** O cache de delegações do Hermes no container do operador sobrevive entre execuções: o runner passava a pasta de um lançamento anterior como se fosse desta investigação, e o agregador a adotava na delegação aberta. O runner agora ignora pasta que não foi tocada desde o início da execução, e o agregador só adota manifesto numa delegação aberta que ainda não tem id.
- **Sem processo zumbi no container do operador.** O runner é o PID 1 do container: ao parar uma investigação o Hermes morto ficava `<defunct>`. O runner passa a colher os filhos órfãos já encerrados a cada 5 s, sem tocar no processo da execução em andamento.

## [0.7.14] - 2026-12-07

### Security

- **O filelock corrigido chega de fato à imagem.** A 0.7.13 subiu o lock para o filelock 4.3.3, mas a imagem rebaixa o litellm para `<1.106` (o semgrep prende o mcp na 1.x), e esse litellm declara `filelock<4`: o downgrade trazia o filelock 3.32.7 de volta e o Trivy do release barrou de novo (CVE-2026-112940). O Dockerfile agora faz o downgrade com o filelock do lock como override e confere no build que o filelock instalado é 4.x. Medido: o litellm 1.105.7 importa e o semgrep 1.182.1 roda com o filelock 4.3.3. A tag v0.7.13 existe no git, mas só a imagem do operador dela foi publicada; o motor sai nesta.

## [0.7.13] - 2026-12-07

### Security

- **A imagem volta a passar no Trivy (CRITICAL/HIGH com correção) sem exceção nova.** A 0.7.12 foi barrada no release porque três aceites venceram hoje: filelock 3.32.7 (CVE-2026-112940) e, no binário do nuclei, go-jose 4.1.4 (CVE-2026-116587) e x/net 0.56 (CVE-2026-78661). Os três foram consertados, não prorrogados: o litellm sobe para 1.109.5, a primeira versão que aceita filelock 4, e o lock leva o filelock para 4.3.3; o nuclei passa a ser compilado do tag oficial v3.11.1 no build da imagem, com go-jose 4.1.6, x/net 0.62.0 e Go 1.27.4, porque a última release do nuclei ainda sai com as versões vulneráveis. As três entradas saíram do `.trivyignore.yaml`. A tag v0.7.12 existe no git, mas a imagem final dela nunca foi publicada: só a candidata ficou no Hub.

## [0.7.12] - 2026-12-07

### Added

- **O motor Hermes passa a rodar de verdade na investigação ao vivo.** As peças do Hermes (parser, agregador, launcher, runner) já estavam na 0.7.11, mas nenhum fluxo real as chamava: a investigação rodava sempre no loop próprio (litellm). Agora `investigate_finding` (`orchestrator/ai/agentic/cai_expert.py`) roteia para o motor Hermes quando o runner está configurado (`HERMES_RUNNER_URL`/`HERMES_RUNNER_TOKEN`), há endpoint OpenAI-compatível (`LLM_API_BASE`) e o alvo é de rede — e é aí que a árvore de subagentes aparece no grafo ao vivo. A trava de escopo é a porta de entrada: alvo fora da allowlist levanta `AlvoForaDoEscopo` antes de o runner ser contatado, e isso é uma recusa que sobe (não cai para outro motor); só o runner indisponível degrada para o loop próprio. Testes em `tests/unit/test_hermes_motor_investigacao.py`.
- **`scripts/release-docker.sh --operador` publica a imagem do operador.** Publica `roqueribeiro1988/roqueos-shield-operador:vX.Y.Z` (kali-toolbox: Kali + Hermes + runner), amd64, Trivy em modo relatório (um toolbox ofensivo tem CVE de propósito e o que o segura é o perímetro, não o Trivy), e nunca move `:latest`. É o que a stack de produção precisa para subir o container do operador.

## [0.7.11] - 2026-12-06

### Added

- **O agente ao vivo mostra a árvore de subagentes do Hermes, clicável e em tempo real.** Para o Hermes virar o motor ao vivo (decisão de 03/12/2026) sem a coleira, o doc ao vivo passou a carregar a hierarquia orquestrador→subagentes: `orchestrator/ai/agentic/hermes_stream.py` parseia o `--format stream-json` e os transcripts que o Hermes grava por subagente (`~/.hermes/cache/delegation/live/`), e `orchestrator/ai/agentic/hermes_ao_vivo.py` monta o documento com passos `delegacao` (um por `delegate_task`, com `subagentes[]`: o objetivo e o contexto que o orquestrador mandou, o resultado quando chega e os passos internos de cada subagente ao vivo) e `ferramenta`. A tela standalone (`ROSPentestAgente.vue`) desenha o grafo de subagentes e a linha do tempo (pt-BR, en-US, es-ES). Testes contra as linhas cruas de um run real no Kali.
- **Runner do Hermes no Kali + launcher no orchestrator, com o perímetro no lugar da coleira.** `docker/images/kali-toolbox/runner.py` (só stdlib) lança o Hermes, tailha os transcripts e devolve as linhas cruas por HTTP com token, sem porta no host (cai-net) — nem o segredo nem o Redis entram no container do operador. `orchestrator/ai/agentic/hermes_launcher.py` valida o escopo por `validate_target_value` ANTES de lançar (alvo fora da allowlist não lança e o runner nem é contatado), consome o stream, redige com `scrub`, publica no doc ao vivo e, no stop, alcança o processo no Kali reusando a marca de cancelamento persistida (`rs:agente_ao_vivo:cancelar:<id>`). Config nova: `HERMES_RUNNER_URL`/`HERMES_RUNNER_TOKEN`; o kali-toolbox sobe o runner quando o token está no ambiente, senão segue em `sleep infinity`.

## [0.7.10] - 2026-12-06

### Added

- **Parar uma investigação sem parar o pentest, e um cancelamento que não ressuscita.** Antes, para interromper o agente num achado o operador tinha de cancelar o scan inteiro, e o scan voltava a rodar quando a stack reiniciava (o job do arq era re-executado sem checar nada). Agora `POST /investigate/{finding_id}/stop` para só aquela investigação (o laço lê a marca no Redis a cada volta e fecha como `cancelada`), e `POST /scans/{scan_id}/cancel` persiste o pedido em `scans.cancel_requested`: o job checa a marca ao começar e não resume, o arq aborta o job em curso (`allow_abort_jobs`), e o scan fecha como `canceled` em vez de ressuscitar. A tela ganhou botão de parar no agente ao vivo e de parar o pentest na lista de scans (pt-BR, en-US, es-ES). Migração `0015_scan_cancel_requested`. Testes em `tests/unit/test_agente_ao_vivo.py` e `tests/integration/test_cancelar_scan.py`.

## [0.7.9] - 2026-12-05

### Fixed

- **O agente não sabia investigar achado de código.** Num achado do semgrep (alvo `code://lab-sast-qa/src/app.js`, tipo `repo`), o laço oferecia `run_command` e o modelo tentava `curl`, `nmap` e `whois` contra o nome do projeto; a coleira recusava com uma mensagem de validação de projeto que não dizia o motivo real. Agora alvo que não é host (`repo`, `image`, `k8s_resource` ou esquema `code://`) roda o agente como revisor de código, só com `conclude` e um prompt que pede origem do dado, sanitização, alcance, exploração e conserto; e o executor recusa comando de rede contra esse alvo dizendo que o alvo é código, não host (`executor.alvo_de_rede`). Testes em `tests/unit/test_agent_loop.py` e `tests/unit/test_agent_executor.py`.
- **A triagem escrevia "Confidence firme" no meio do texto em português.** O prompt do pentester agora exige todo texto livre em português ("confiança firme/provável/tentativa"); só os nomes de campo do JSON ficam em inglês.

## [0.7.8] - 2026-12-04

### Fixed

- **A API estourava TypeError em toda requisição com o opentelemetry-api 1.46.** A fastapi chama `opentelemetry._logs.get_logger` com a versão posicional e a 1.46 (saiu em 04/12/2026) passou a aceitar só o nome posicional. A imagem estava a salvo pelo lock, mas quem instala sem lock (o CI da tela standalone, `pip install -e .`) quebrava. Teto `opentelemetry-api<1.46` no `pyproject.toml`.
- **O fallback de IA com modelo local nunca funcionava, e ninguém via.** Com o primário num servidor OpenAI-compat (LM Studio, vLLM, DGX) e o `LLM_FALLBACK_MODEL` com nome cru (`no2-qwen3.6-35b-200k`, como no RoqueOS apontando para o DGX), o gateway mandava o fallback sem `api_base` e sem prefixo de provedor: o litellm recusava com "LLM Provider NOT provided", ou o fallback era barrado como se fosse nuvem pelo `ALLOW_CLOUD_FALLBACK=false`. O defeito ficava escondido enquanto o primário respondia e aparecia justo no dia em que ele caísse. Agora o fallback sem provedor reconhecido herda o endpoint e a chave do primário e vai como `openai/<nome>`, sem cruzar a soberania de dados; fallback com provedor de nuvem segue a regra de antes. Teste de mutação em `tests/unit/test_gateway_sovereignty.py`.
- **O `release-docker.sh` não fechava num Mac com Colima.** O builder padrão (`docker-container`) emula amd64 com o QEMU embutido do BuildKit, que derruba binário Go (`gitleaks nao executa em amd64`). O script aceita `BUILDER` por variável de ambiente (default o de antes); com `BUILDER=colima` o amd64 roda pelo Rosetta. Como o Colima registra o Rosetta sem a flag `P` (preservar o argv0) e o `semgrep-core` escolhe o modo pelo `argv[0]`, o novo `scripts/colima-rosetta-argv0.sh` registra de novo com `POCF` (idempotente; o registro some a cada restart do Colima) e o release valida uma regra com o semgrep amd64 antes do build. Foi assim que a v0.7.7 saiu.

## [0.7.7] - 2026-12-03

### Added

- **Hermes Agent e Metasploit no Kali (fase 0 do agente com poder de atacante).** O `kali-toolbox` traz o [Hermes Agent](https://github.com/NousResearch/hermes-agent) v0.23.6 (pinado também pelo commit `a6d60ed`, instalado pelo instalador oficial para o UID 1000, com o Python 3.14 que ele exige) e o `metasploit-framework`, que tinha ficado de fora da v1 até a aprovação dedicada de 03/12/2026. O build falha se `hermes --version` ou `msfconsole --version` não executar. Nada muda na rota de investigação ainda: o Hermes entra no caminho do usuário quando o perímetro de escopo do operador existir (fase 1).
- **Placar de efetividade dos agentes** (`scripts/placar_agentes.py`). Roda o Hermes e o agente atual contra o Juice Shop do lab, com o mesmo objetivo e o mesmo teto de tempo, e conta os desafios que o placar do próprio Juice Shop marca como resolvidos; o relato do agente vai junto e não entra na conta. Placar ilegível, Juice Shop fora do ar, Hermes sem o envelope `result` ou investigação recusada saem como rodada não medida, com o motivo, e o script termina com código 3. A chave do modelo entra no container por `docker exec -e` e não aparece na linha de comando do host.
- **Benchmark com nota e comparativo no placar.** O placar agora lê também a dificuldade e a categoria de cada desafio do catálogo do Juice Shop e dá uma nota de efetividade por agente: a soma das dificuldades dos desafios resolvidos (como o próprio Juice Shop pontua, um insano vale mais que um trivial), a quebra por tier de dificuldade e por categoria, e métricas de qualidade (pontos por minuto, por mil tokens e por comando, com denominador zero virando "não medido"). O JSON ganha os blocos `catalogo`, `pontuacao` por rodada e `comparativo`, que mede o ganho do Hermes sobre o agente atual só quando os dois foram medidos. Desafio sem nota entra como `0` sem derrubar a contagem.

### Fixed

- **O build da imagem quebrava em qualquer máquina sem cache (CI incluído).** A etapa de regras do `orchestrator` instalava `semgrep>=1.100.0` sem teto e o `semgrep_ruleset.sh` usa `--validate` como gate de cada diretório de regras. A 1.188.0 (publicada em 02/12/2026) removeu o `--validate` do `semgrep-core`, e o build morria com `semgrep-core: unknown option '--validate'`. A imagem fica em `semgrep>=1.100.0,<1.188` até o script trocar o gate de validação.
- **A investigação do agente ao vivo nunca rodava, e a falha saía como 200 vazio.** A partir da 1.106 o `litellm` importa `mcp.types.CacheableResult`, símbolo que só existe no `mcp` 2.x; a imagem está presa no `mcp` 1.x pelo semgrep, então com o `litellm` 1.108 a primeira chamada do loop agêntico com ferramenta estourava `APIConnectionError`. O `investigate_finding` engolia a exceção e caía num parecer sem ferramenta devolvido como sucesso (`final_assessment` vazio, zero comando): "não rodou" aparecia como "rodou e não achou", na demo e na produção. Dois consertos: a imagem pina `litellm<1.106` (compatível com o `mcp` 1.x), e o fallback narrativo deixou de poder devolver parecer vazio como sucesso — quando o modelo não escreve nada, `_investigate_fallback` levanta e o `/investigate` responde HTTP 500 em vez de 200 vazio. O fallback continua valendo como degradação honesta (agente desligado, ou motor agêntico indisponível com erro registrado em `cai.framework_failed_fallback`), mas não mascara mais o silêncio. É o contrato do silêncio (`.claude/rules/60`) no loop agêntico, com teste de mutação (`tests/unit/test_agente_ao_vivo.py`). O pin do `litellm` some junto com o pin do `mcp` quando o semgrep subir para o `mcp` 2.x.

## [0.7.5] - 2026-12-02

### Added

- **Triagem de IA ao vivo.** A aba de IA mostrava "lote enviado" e, um minuto depois, a chamada registrada, sem nada no meio. Agora o gateway pede a resposta em streaming e a aba ganha o painel **Modelo ao vivo**: uma entrada por lote, preenchendo enquanto o modelo escreve, com o estado (aguardando o primeiro token, gerando, concluída, falhou), o tempo até o primeiro token, pedaços e ritmo, o raciocínio (o `reasoning_content` do provedor ou o `<think>` do Qwen e do DeepSeek) e a resposta. Rota nova `GET /ui/api/scans/{id}/ai-live` (`scans:read`). O retrato fica no Redis por 6 horas, passa pelo scrubber antes de sair e nunca vai para o log nem para o banco. A triagem, o parse e o `ai_runs` continuam os mesmos.
- **O que foi pedido e o que a IA decidiu, no lote ao vivo.** Cada lote mostra os achados que foram ao modelo e, sob demanda, o prompt inteiro (já redigido); depois da resposta, uma lista por achado com a severidade antes e depois, falso positivo e a justificativa, ou "sem resposta da IA" para o achado que vai receber a triagem determinística. A tela lê a decisão sem parsear o JSON do modelo.
- **A investigação do agente ao vivo.** O ciclo de tentativas do agente (pensa, pede um comando, a coleira recusa, planeja ou executa, tenta de novo, conclui) só aparecia no fim do `POST /investigate`. Agora cada passo é publicado enquanto acontece (`orchestrator/ai/agente_ao_vivo.py`, Redis por 6 horas, saída de comando pelo scrubber) e lido por `GET /ui/api/findings/{id}/agent-live` (`scans:read`). No detalhe do achado, **Investigar com IA** abre um grafo de tentativas (uma coluna por volta, um nó por comando colorido pela decisão da coleira) e a linha do tempo de cada passo; o texto do modelo de cada volta também aparece no Modelo ao vivo. Planeja por padrão; executar de verdade continua exigindo admin e `AGENT_LIVE_EXECUTION=true`. O contrato do `POST /investigate` não muda.

### Changed

- **Triagem de IA em lotes paralelos.** Os lotes de 6 achados iam ao modelo um por vez: 346 achados (58 lotes) no shield central em 19/11/2026 passaram do `job_timeout` de 3600 s do arq e o scan morreu na triagem. Agora vários lotes vão juntos, até `AI_TRIAGE_CONCURRENCY`; em `0` (padrão), 1 para endpoint local (LM Studio e Ollama atendem um pedido por vez por padrão) e 4 para provedor de nuvem. Gateway local com vários slots declara o seu número. Lote que falha recebe a triagem determinística com o motivo, sem levar os outros.
- **Scanners de um scan rodam juntos.** Até `SCAN_ADAPTER_CONCURRENCY` (padrão 3) de cada vez. Em série, um scan de REPO somava cinco scanners com teto de 1800 s cada contra o `job_timeout` de 3600 s do arq; agora leva o tempo do mais lento. Scanner que falha vai para `scanners_skipped` sem derrubar os outros, e o resultado sai na ordem pedida. A fase é o primeiro scanner da lista que ainda não terminou, então o passo a passo da tela (aqui e no RoqueOS) continua andando em ordem sem mudar nada no front. `SCAN_ADAPTER_CONCURRENCY=1` volta ao comportamento em série.

### Fixed

- **Progresso ao vivo que vem do worker.** O buffer do SSE era memória de processo e o scan roda no worker: no compose e no standalone, o `/ui/api/events` transmitia só o log da API, e a tela andava porque o polling de 4s lia o banco. Agora o worker publica fase e log no canal `roqueshield:eventos` do Redis (`orchestrator/ai/eventos.py`) e a API assina no lifespan. O stream com `?scan_id=` leva só as linhas daquele scan (o job amarra o `scan_id` em toda linha), em vez de misturar os até quatro jobs que o arq roda juntos.
- **Log do worker sem redação.** A configuração do structlog morava só no lifespan da API; o worker rodava com o default, sem o `redaction_processor` (credencial em URL `user:senha@` ia crua para o stdout do processo que fala com os scanners) e ignorando `LOG_FORMAT=json`. Os dois processos agora usam `orchestrator/logs.py`.

## [0.7.4] - 2026-11-20

### Security

- **`mcp` 1.30.0 na imagem (CVE-2026-115563).** O semgrep fixa o `mcp==1.29.0` em todas as versões publicadas, e a 1.29.0 tem uma CVE alta no cliente OAuth do SDK. A imagem instala a 1.30.0 por cima: o semgrep só usa o `mcp` no subcomando `semgrep mcp`, que o RoqueShield não chama, e o scan foi medido igual com ela. O gate do Trivy do release recusou a 0.7.3 por isso; a 0.7.3 não tem imagem publicada, e tudo o que ela trazia sai nesta.

## [0.7.3] - 2026-11-20 (não publicada: o gate do Trivy recusou a imagem)

### Added

- **Régua de efetividade completa.** A régua media SAST em Python, IaC Terraform e segredos. Agora mede, com gabarito, linha de base em catraca e "não medido" que nunca vira verde:
  - **SAST em oito linguagens** (Python, JavaScript, TypeScript, Java, Go, PHP, Ruby, C#), uma camada por linguagem, com controles limpos em cada uma;
  - **IaC** de Kubernetes e Dockerfile, além de Terraform;
  - **dependências com CVE** (npm, pip, Go, Maven, Bundler) pelo Trivy;
  - **imagem de container** (CVEs de uma imagem antiga e pinada);
  - **DAST** contra um alvo de laboratório próprio (`tests/regua/alvo_web/app.py`: XSS, SQLi, injeção de comando, path traversal, open redirect, cookie sem HttpOnly, `.git` e `.env` expostos, cada um com a versão segura como controle), com ZAP em active scan, nuclei e nmap; job `regua-dast` no CI;
  - **DAST contra o OWASP Juice Shop**, aplicação real de terceiros (régua noturna);
  - **OWASP Benchmark** Python e Java, o gabarito de terceiros, pontuado como o scorecard oficial (acerto menos falso positivo), por categoria (`scripts/regua.py benchmark`);
  - **a triagem da IA**, com o Benchmark como gabarito: o modelo descarta o falso positivo sem descartar o real? (`--com-ia`).
  `--metricas` grava tudo no formato do Prometheus para a régua noturna da produção.
- **Regras próprias do semgrep** (`orchestrator/adapters/regras_semgrep/`), uma por lacuna medida: injeção de comando em Java (`Runtime.exec`) e C# (`Process.Start`), TLS sem verificação em Go, número aleatório previsível e XSS em resposta Flask em Python.

### Fixed

- **SAST de projeto só em TypeScript rodava 13 regras e achava zero.** As regras que pegam TS moram na pasta de JavaScript do ruleset; o adapter agora carrega as duas.
- **CWE de execução de comando e de `eval`.** Go, Ruby e PHP saíam como CWE-94 (injeção de código) em vez de CWE-78, e o `eval` do PHP como CWE-78: a CWE errada tira o achado da linha certa do relatório OWASP/PCI/LGPD.
- **O ZAP compartilhado vazava credencial entre scans.** A regra do replacer com o header de autenticação (`Cookie`, `Authorization`) valia para toda requisição do daemon e nunca era removida: ia junto nos scans seguintes de qualquer alvo. Agora vale só para a origem do alvo e sai no cleanup.
- **Re-scan com o ZAP compartilhado não percorria a aplicação e devolvia alertas velhos.** O spider do segundo scan do mesmo alvo parava em "No seeds available" (página nova nunca era achada) e o relatório trazia os alertas do scan anterior. Cada scan agora começa limpo para o seu alvo (nó do site e alertas), sem sessão nova, que derrubaria os scans em paralelo. Limpeza que falha vira lacuna declarada.
- **A régua do CI media um ruleset diferente da produção.** CI e imagem montam o ruleset do semgrep pelo mesmo script (`scripts/semgrep_ruleset.sh`).


## [0.7.2] - 2026-11-19

### Fixed

- **Scan cujo job morre não fica `running` para sempre.** Quando o arq cancela o job no `job_timeout` (ou o worker cai no meio), o `run_scan_job` fecha o scan como `failed`, com o motivo nos `errors`. Antes ninguém o fechava: a tela mostrava "em andamento" e o roqueos-server, que não recria a stack com scan ativo, deixava de atualizar o shield. Medido no shield central em 19/11/2026: 346 achados na triagem de IA, 3600 s, job morto, scan preso e reconcile adiado para sempre.

## [0.7.1] - 2026-11-19

### Added

- **`ai` no `POST /scans`** (`roqueshield scan code --no-ai`, `scan_code` com `ai: false`): pula a triagem de IA, com a determinística mantida. O gate decide por severidade e linha de base; esperar o LLM triar 346 achados passou de 30 min no shield central.
- **Cliente atrás do Cloudflare Access.** `roqueshield` (CLI e MCP stdio) manda `CF-Access-Client-Id` e `CF-Access-Client-Secret` quando `CF_ACCESS_CLIENT_ID` e `CF_ACCESS_CLIENT_SECRET` estão no ambiente: é como um CI de fora da rede alcança um shield publicado por hostname protegido.

### Fixed

- **O ruleset offline do semgrep na imagem é só de segurança.** Os diretórios por linguagem traziam boa prática, desempenho, manutenção, correção e compatibilidade, e a produção marcava como MEDIUM código correto (`use-raise-for-status` num controle limpo). A régua noturna do shield central pegou a divergência com o CI, que mede pelos pacotes de segurança do registry: falso positivo de SAST 1 contra 0 na linha de base.
- **`llm_local` no `/health/full` manda a chave.** O gateway OpenAI-compatível pode exigir a `LLM_API_KEY` até para listar modelos (o proxy LiteLLM exige), e o painel mostrava a IA `down` com a triagem funcionando. Um 401/403 agora diz que foi a credencial.

## [0.7.0] - 2026-11-19

### Added

- **Código enviado para scan** (`POST /code/{projeto}/uploads`, `roqueshield scan code`, ferramenta MCP `scan_code` no stdio). Para a árvore que nenhuma URL git alcança: código ainda não commitado, repositório privado. O tarball é recusado antes de extrair quando sai da raiz, traz link para fora, dispositivo, bomba de compressão ou nenhum arquivo; o alvo é `code://<projeto>`, o `POST /scans` exige o `code_upload_id`, o envio é de uso único e o não escaneado sai em `CODE_UPLOAD_TTL_HOURS`. O achado guarda a mesma `deduped_key` entre envios (caminho temporário e commit da fotografia fora da chave). Variáveis novas: `CODE_UPLOAD_MAX_MB`, `CODE_UPLOAD_MAX_EXTRACTED_MB`, `CODE_UPLOAD_MAX_FILES`, `CODE_UPLOAD_TTL_HOURS`.
- **Veredito de gate** (`GET /scans/{id}/gate`, `roqueshield gate`, ferramenta MCP `gate_verdict`): `aprovado`, `reprovado`, `nao_medido` ou `em_andamento`. Por padrão só reprova achado **novo** em relação à linha de base (último scan completo do mesmo alvo); cobertura incompleta nunca aprova; achado com status assinado fica fora.

## [0.6.1] - 2026-11-19

### Security

- **Imagem: trivy 0.76.2**, que corrige o go-jose e o x/net/html aceitos com prazo na 0.5.0 (o caminho do trivy saiu desses dois aceites). A 0.6.0 não foi publicada no Docker Hub: o gate do Trivy do `release-docker.sh` reprovou a candidata por CVE-2026-97054 (stdlib Go antes de 1.26.11/1.27.4) nos binários de nuclei 3.11.1, gitleaks 8.30.1 e trivy. As últimas releases dos três saem com Go anterior, então o CVE entra no `.trivyignore.yaml` com prazo até 2026-12-23, só no caminho de cada binário: nenhum deles serve HTTP no RoqueShield, que é onde o defeito vive. O código é o mesmo da 0.6.0.

## [0.6.0] - 2026-11-19

### Added

- **Régua de efetividade** (`scripts/regua.py`, `orchestrator/regua/`, `tests/regua/`, jobs `regua-deteccao` e `regua-mutacao` no CI). Detecção: recall por camada, falsos positivos em controles limpos e classificação por CWE contra um gabarito de 19 defeitos plantados e 7 controles limpos, com linha de base em catraca e camada sem scanner marcada como "não medida". Testes: catálogo de mutações dos controles críticos, em que cada controle desfeito tem de derrubar o teste que diz protegê-lo.
- **Testes contra Postgres real** (`tests/postgres/`) e o job de CI "Postgres real (migrations, travas, concorrência)".
- **Inventário de ativos entre scans** (Frente A): tabelas `assets` e `asset_observations`, campo `asset_id` no `Finding` e no `FindingRow`, e as rotas `GET /inventory` e `GET /inventory/{id}` (`scans:read`). O ativo tem identidade determinística (`asset_key`), persiste entre scans e cada achado aponta para o seu. Vale o contrato do silêncio: ausência num scan posterior só é "sumiu" se um scanner que vê o tipo rodou, senão é "não verificado" (`orchestrator/domain/assets.py`). Migration `0010`. O veredito cross-scan (diff) vem na Frente B.
- **Aprovação humana por comando** (Frente E, modo `ask`): tabela `command_approvals`, permissão nova `commands:approve` (só ADMIN) e as rotas `GET /approvals`, `POST /approvals/{id}/approve` e `/deny`. A coleira decide primeiro; o que passa vira pendência que uma pessoa aprova ou nega. Tempo limite **nega** (`APPROVAL_TIMEOUT_SECONDS`, fecha fechado); quatro olhos impede quem propôs de aprovar o próprio (`APPROVAL_FOUR_EYES`, ligado). Cada decisão na trilha de auditoria. Sem juiz LLM. Migration `0012`. Mudança aditiva em `roles.py`/`deps.py`, sem remover nenhum gate existente.
- **Evidência que se sustenta** (Frente C): armazém endereçado por conteúdo (`orchestrator/evidence/`), tabelas write-once `evidence_snapshots` e `evidence_links`, e as rotas `GET /evidence/finding/{deduped_key}`, `GET /evidence/blob/{sha256}`, `GET /evidence/bundle/{scan_id}` (`scans:read`) e `POST /evidence/purge` (`config:manage`). O corpo é **redigido pelo scrubber antes de ser hasheado e gravado** (ao contrário do ARTEX, que grava tráfego em texto puro); toda leitura confere o hash; o bundle derruba o download inteiro se um corpo faltar ou estiver corrompido. Original cifrado é opt-in (`EVIDENCE_ENCRYPT_ORIGINAL`, exige `SECRETS_KEY`). Retenção auditada por `EVIDENCE_RETENTION_DAYS` (apaga o corpo, mantém hash e registro). Trigger append-only em `evidence_snapshots` no Postgres. Migration `0011`.

### Security

- **Aprovação presa ao comando exato, com consumo único.** A aprovação valia para o `approval_id`, não para o comando: quem aprovava via o texto redigido pelo scrubber (que pode esconder trecho executável) e a execução podia rodar outro comando, ou o mesmo várias vezes. Agora a pendência guarda o HMAC do comando original, a execução chama `consumir(approval_id, comando)` (`approved -> consumed` atômico, só com o comando idêntico), quem aprova lê o original em `GET /approvals/{id}/command` (auditado como `command.read`), e aprovar um comando redigido cujo original não foi guardado é recusado. Migration `0014`.
- **Evidência redigida também em `findings.payload` e no relatório técnico HTML.** O armazém de blobs já era redigido, mas a evidência crua do scanner ia para o banco e para o HTML gravado em disco.
- **Proveniência da evidência é HMAC, não SHA-256 puro.** O `original_sha256` era o hash sem chave do corpo original, que só difere do redigido nos campos de baixa entropia (CPF, PAN, CVV): dava para descobrir o dado redigido por força bruta. Agora é `hmac-sha256:v1:` com chave derivada da `SECRETS_KEY` (vazio sem ela).
- **O scrubber roda antes do corte em 16 KB.** Cortar antes deixava o começo de um token ou de um PAN, curto demais para as regex, em claro no disco.
- **Ler o original cifrado exige `config:manage`** e fica na trilha (`evidence.read_original`); antes qualquer `scans:read` recebia o original com PII sem registro.
- **O valor do ativo passa pelo scrubber** antes de virar chave e de ir ao banco (uma URL com `?cpf=` ou `?access_token=` chegava ao inventário em claro e sobrevivia ao delete do scan).
- **`ALLOW_INSECURE_APP_TOKEN` só libera o token de exemplo.** Antes ele desligava todas as checagens de boot, inclusive o `REQUIRE_IMMUTABLE_AUDIT`. O boot também recusa `EVIDENCE_ENCRYPT_ORIGINAL=true` sem `SECRETS_KEY`.

### Fixed

- **Injeção de SQL do semgrep sai com a CWE-89.** A regra `tainted-sql-string` vem do pacote com uma CWE de conversão de tipo, e a injeção de SQL entrava no mapeamento OWASP/PCI/LGPD como outra coisa. Achado pela régua (classificação 90% antes, 100% depois).
- **`GET /scans` expõe a cobertura** (`scanners_ran`, `scanners_skipped`, `coverage_state`, `coverage_complete`, `coverage_note`). Quem integra pela API REST via `state=done` com zero achados e não tinha como distinguir alvo limpo de scanner que não rodou: a cobertura só chegava à tela e ao bundle.
- **A retenção de evidência roda sozinha**, uma vez por dia no worker (`evidence_retention_job`). Antes só rodava se alguém chamasse `POST /evidence/purge`.
- **Uma falha no inventário ou na captura de evidência não apaga mais os findings do scan.** Sem savepoint, um erro de banco invalidava a sessão, o commit final falhava e o scan terminava com 0 findings preso em `running`. A falha agora vai para os `errors` do scan.
- **Corrida no insert de ativo** (savepoint que não isolava): o `add` ficava fora do `begin_nested()`, que faz flush antes de abrir o savepoint, e dois scans no mesmo ativo novo derrubavam um deles. Achado pelo teste contra Postgres real.
- **Migration `0013`: índices que os modelos declaravam e as migrations nunca criaram** (`findings.scan_id`, `findings.target_id`, `scans.target_id`, `scans.current_phase`, e dois das frentes novas). O schema de produção divergia do standalone.
- O alvo do scan não conta mais como visto quando nenhum scanner que enxerga o tipo dele rodou; `coverage_complete` do inventário é por tipo de ativo; a busca `/inventory?q=` ignora maiúsculas nos dois bancos e escapa `%` e `_`.
- Expurgo: poupa blob tocado na última hora (captura em curso), reconfere antes de apagar e audita mesmo se falhar no meio. Dois workers gravando o mesmo blob não se atropelam mais no arquivo temporário.
- Bundle sem blob repetido e com teto (413 acima de 5.000 corpos ou 256 MB); `sha256` validado na rota.
- **`GET /findings` devolve o `asset_id`.** Estava gravado (132 de 132 no teste real) mas só aparecia dentro do `payload`; a tela não tinha como ligar o achado ao ativo. Achado pelo ponta a ponta com scan real.
- `DELETE /scans/{id}` de scan em andamento responde 409 (o worker recriava o scan apagado); `GET /approvals` paginado; `reason` da decisão limitado a 2.000 caracteres e redigido.

## [0.5.2] - 2026-11-08

### Changed (breaking)

- **`ALLOW_CLOUD_FALLBACK` is now `false` by default.** When the local model fails, the findings no longer go to a cloud model without notice. Set `true` to get the old behavior.
- **`POST /scans` refuses with `422`** what it used to run as something else: a profile that does not exist (such as `cloud`), an unknown scanner name, and a `k8s_resource` target (which used to fall back to nmap). A known scanner that does not apply to the target type still just stays out, so the RoqueOS UI, which sends `["nmap", "zap"]` for every type, keeps working; with `exposure` the list is ignored. The accepted profiles are `web`, `network`, `full`, `active` and `exposure`.
- `cai scan` goes through the same gates as `POST /scans` (scope, `--authorization-ref`) and writes `scan.create` to the audit trail; without a database it refuses.
- `make test`, `make lint` and the new `make typecheck` run on the checkout through `uv`, as the CI does. The local Ollama container left the default profile (`make ollama-up`), so `make up` works without an NVIDIA GPU.

### Security

- **The scrubber also redacts GitHub tokens** (`ghp_`, `gho_`, `ghu_`, `ghs_`, `ghr_`, `github_pat_`), **Slack tokens** (`xox?-`) and the value of password and secret assignments. No existing pattern was relaxed. It now runs on the AI Fix Bundle's title, rule name, remediation and AI triage too, not only on the evidence.
- **gitleaks runs with `--redact`**, and the adapter removes the secret from `Match` even if the flag has no effect. **trufflehog** findings show `Redacted`, never `Raw`. Findings that deduplicated on the raw secret now use a hash of it, so their id in the bundle changes once.
- **The old `/ui` dashboard (served only without the web build) gets a strict CSP and no CDN** (#10): `script-src 'self'` with no `unsafe-inline` or `unsafe-eval`; Alpine 3.17.5 (CSP build) and Chart.js 4.4.0 are vendored with their MIT licenses and SRI, Tailwind 3.4.19 is compiled into `styles.css`. The API token no longer lives in `localStorage` or in `?token=`: `/ui` uses the same HttpOnly session cookie as the new UI. `/ui/api/events` still accepts `?token=` for the RoqueOS proxy.
- **The ZAP API key and the Redis password left the command line** in the development and production compose files: the entrypoint writes them to a `0600` file and drops them from the environment.
- **Docker hardening** (#12): the orchestrator, the worker and the standalone image run with a read-only root and `tmpfs` for `/tmp`; ZAP and the API have healthchecks. nmap runs a connect scan (`-sT`, now explicit), so no container needs `NET_RAW`, and the separate nmap worker the issue proposed is not needed.
- The DefectDojo export and `POST /exposure/scan` write to the audit trail before acting. New `GET /audit` route (`audit:read`): the `auditor` role can read the trail through the API.
- The dead `kali_run_readonly` helper in `cai_expert.py`, which ran commands without the agent's leash, was removed.

### Fixed

- The `exposure` profile ran a plain web scan. It now runs the OSINT pipeline on the target's domain and writes to the same scan; each vector without credentials goes to `scanners_skipped`.
- An unknown scanner was only logged; it now goes to `scanners_skipped`. Deduplication and `/findings/queue` have a deterministic order.
- Semgrep findings in the AI Fix Bundle were filed as infrastructure (`host_port`) and counted as automatically patchable; they are now `sast` with file and line. `line` is filled for checkov, gitleaks and trufflehog too.
- `install.sh --help` works through `curl | sh`, and `ROQUESHIELD_NO_BROWSER` only means yes for `1`, `true` or `yes`.
- `make scan`, `scan-no-ai`, `exposure`, `scripts/smoke.sh` and the `.claude` skills that ran the CLI through `docker compose run` hit the `uvicorn` entrypoint; they call the CLI now. `make down` and `make clean` also stop Greenbone and the proxy. The GSA is `http://127.0.0.1:9392` (it was written as https).
- The adapter templates in `.claude/` contradicted the silence contract; they follow it now, and a test runs `check_no_silence.py` over them.

### Internal

- mypy runs in strict mode with no global `ignore_missing_imports` (#7), and the CI typecheck job blocks the merge. The legacy ruff ignores are gone (#8); `S101` is allowed only under `tests/`.
- CI actions: `actions/checkout` v7, `actions/setup-python` v7, `docker/build-push-action` v7, `docker/setup-buildx-action` v4, `astral-sh/setup-uv` v7, `docker/login-action` v4. ruff 0.17.4 (CI and the `dev` extra); the code needed no change.

### Documentation

- **The documentation follows the aidlc-harness standard.** One entry point per language ([docs/INDEX.md](docs/INDEX.md), [docs/pt-BR/INDEX.md](docs/pt-BR/INDEX.md)); every document in English under `docs/` with its Brazilian Portuguese pair under `docs/pt-BR/`; new GETTING-STARTED, OPERATIONS, WHEN-IT-BREAKS, REFERENCE, GLOSSARY, DEVELOPMENT, TESTING and EXTENDING; ARCHITECTURE merges the old architecture and C4 documents. Every claim was checked against the code, and the old documents that said otherwise (`docs/usage.md` still described "CAI") were removed.
- **Diagrams in both languages**, light and dark: 36 SVGs in `docs/assets/diagramas/`, still generated by `scripts/gen_diagrams.py` and checked by CI. Texts the code did not support were corrected: authentication is `X-API-Token`, Bearer OIDC or the session cookie (not `X-API-Key` + `X-API-Secret`), the API has 51 routes in 14 routers (not 33 in 10), and `LAB_ONLY` refuses internal addresses outside the allow-list (it does not limit scans to the lab targets).
- **Updating an existing clone on macOS or Windows.** Three documents changed only the case of their name (`architecture.md` to `ARCHITECTURE.md`, and the same for `INTEGRATIONS` and `THREAT-MODEL`). On a file system that ignores case, `git pull` or `git checkout` may refuse with "untracked working tree files would be overwritten". With no local changes (`git status` clean), `git checkout -f main` finishes it. A fresh clone is not affected.
- **Brand assets**: banner, social preview, logo and horizontal logo, generated by `docs/assets/marca/gen.py` from `carimbo.json` and the version in `pyproject.toml`.
- `scripts/check_docs_fresh.py` now enforces the form: every document has its pair and the language lines, both INDEX files reach every document, every link, anchor and image resolves, every `docs/*.md` cited in code exists, and the banner shows the current version. Nine mutants, all caught.

### Fixed

- The UI promised what the standalone does not do: the **Network** profile said "nmap + network checks" (it runs nmap), and the export hints said the PDF and Markdown "open in Roque PDF / Text Editor" (the browser downloads them). Corrected in the ten languages.
- `SECURITY.md` said secrets are kept out of the worker's environment. The worker does not get the service token, the session key or the first-run code, but it keeps the key that decrypts the stored AI key, the ZAP key and the database and Redis URLs; it now says so.
- Comments that contradicted the code: the Semgrep rules license in `orchestrator/config.py` (it is the Semgrep Rules License v1.0, as in `NOTICE`), and the grade rule in `_grade()` (an open critical caps the grade at D, an open high at C).

## [0.5.1] - 2026-11-08

### Security

- A imagem publicada atualiza os pacotes da base (`apt-get upgrade`) para fechar CVE-2026-76844 e CVE-2026-85091 no `zlib1g` da base `python:3.13-slim`, que o Trivy reprova na release.

### Security

Found by an independent review before the community release (2026-11-07), each one reproduced first and covered by a test that fails when the fix is removed:

- **The AI agent's command leash checked only the finding's target, not the arguments.** With a valid target, `curl file:///data/secrets/APP_TOKEN`, `curl -d @file`, `curl http://127.0.0.1:8080/`, `nmap 169.254.169.254` or `nmap --script` were allowed and, in the standalone image, ran next to the secrets. Every URL, host, IP, path and file in the argv must now be the target itself; `--script`, `-K/--config`, `--resolve`, `--proxy`, `-L`, curl `-T` and other flags that read files or redirect the connection are refused; commands run with a minimal environment. Running an investigation for real (`dry_run=false`) is now off by default (`AGENT_LIVE_EXECUTION=false`: the agent only plans) and admin-only when turned on. curl has an allowlist of options; sqlmap `--alert`, `--tamper`, `-r`, nmap `-iR` and relative paths are refused.
- **Scanner `options` were a free-form dict.** `nmap.nmap_args` became nmap's argv (extra targets out of scope, `-oN` over files, `--script`), `nuclei.templates` and `semgrep.config` took any path. `POST /scans` now accepts a closed list of options per scanner, with types and ranges, and rejects anything else by name (`422`).
- **`port` targets skipped the scope check** (`127.0.0.1:6379/tcp` reached the container's own Redis). They are validated like hosts now.
- **`auth.openapi_url` was not validated**, and ZAP fetches it from inside the container. It goes through the same scope check as the target.
- **Backslash, spaces and control characters in a target are refused**: Python's URL parser and the browser disagree on the host of `http://127.0.0.1:8090\@example.com/`.
- **Loopback and link-local (cloud metadata) are refused even for a name on the allowlist** (DNS rebinding) and even with `LAB_ONLY=false`. Loopback only with its own address on the allowlist. CGNAT (`100.64.0.0/10`), `198.18.0.0/15`, NAT64 and 6to4 are treated as internal.
- The ZAP API key goes to ZAP in a `0600` config file instead of its command line, which every process in the container can read.
- A wrong first-run code is throttled like a wrong password (it wrote an audit row per request with no limit).

### Added

- **One-command install**: `curl -fsSL https://raw.githubusercontent.com/roqueribeiro/roqueos-shield/main/install.sh | sh` checks Docker and its memory (6 GB), starts the standalone container on `127.0.0.1`, waits for the healthcheck and opens the browser with the first-run code in the address fragment (never sent to the server). Messages in Portuguese or English by `LANG`. The version in the script is checked against `pyproject.toml` by `scripts/check_docs_fresh.py`.
- **First run without copy and paste**: the UI reads `#setup=<code>`, fills the code, hides the field and removes the code from the address bar and history.
- **`POST /targets/check`**: the same scope validation as `POST /targets`, without creating anything, returning why a target is refused (`rede_local`, `nao_resolve`, `invalido`), whether it is the container itself (`loopback`) and whether the UI may offer to allow it (`liberavel`).
- **New scan explains a refused target on the first step**: `localhost` gets "that is RoqueShield itself" and a button to switch to `host.docker.internal`; an internal address gets **Allow in the scope** for admins (with confirmation), never for loopback or cloud metadata.
- **Scan list marks "Coverage incomplete"** on finished scans where a scanner was skipped (`coverage_state` in `GET /ui/api/scans`).

### Fixed

- **Every scan profile ran nmap + ZAP** in the standalone UI: it always sent `scanners: ['nmap','zap']`, overriding the profile. The shield now picks by profile (web: ZAP + nuclei; network: nmap; full: all, with ZAP's active scan). The `exposure` profile is no longer offered in the wizard: it is a separate job with no scan or report.
- `install.sh`: `--update` (recreates the container on the same volume and port), English variable names (`ROQUESHIELD_PORT`, `ROQUESHIELD_VERSION`, `ROQUESHIELD_NAME`, `ROQUESHIELD_NO_BROWSER`), a clear message for "permission denied" on the Docker socket, memory measured in MiB with a margin, the local page outside `/tmp` on Linux (snap browsers cannot see it), WSL via `explorer.exe`, port range check, paused containers, and the whole script runs from `main()` so a cut download runs nothing.
- `roqueshield reset-password <email>`: the recovery path for a forgotten admin password, from inside the container, with no token on screen.
- One version everywhere: `orchestrator/__init__.py` drives the API, `/health`, the MCP server and the AI Fix Bundle (`generator.version` was stuck at `0.3.0`), checked against `pyproject.toml`, `web/package.json` and `install.sh` by `check_docs_fresh.py`.
- `roqueshield status` called SQLite "postgres"; the CLI help showed `python -m orchestrator.cliente.cli`; users created with uppercase letters in the e-mail could not sign in; the standalone healthcheck ignored `PORT`.
- `scripts/release-docker.sh` pushes `vX.Y.Z-candidato` first and promotes to the final tags only after Trivy passes.

- **Dates in the future on SQLite.** SQLite stores no time zone, so the API returned `started_at` without one and the browser read it as local time: in São Paulo a scan just run showed "in 3 hours". Datetimes read from the database are now always UTC-aware.
- **Dates in Portuguese on the English UI.** The standalone UI did not publish the active locale for the date helpers.
- **AI triage tab said "the AI was not called"** when the model call failed before reaching the provider (missing or rejected key). The gateway now records any failed call as an `AIRun`, and the tab reads a failed batch as a failed triage.
- **nuclei failures now log the exit code and the end of stderr** (`rc=-9` is the OOM killer), instead of only "status failed".
- **AI triage without a key is "AI not configured", not a failure.** With no provider key and no local server, triage no longer calls the model (every batch failed with an auth error and every scan showed a red "triage failed"); it logs `ai.triage_skipped_no_credentials` and keeps the tool's classification. The tab shows the neutral state with a shortcut to configure AI, and no longer counts the default model name as "configured".
- **A queued scan looked finished in the standalone UI**: the shield calls it `pending`, the UI only knew `queued`, so it showed "Coverage incomplete" and did not follow it live.
- **"Start scan" on a refused target said only "Could not start the scan"**; it now shows the shield's reason.
- `scripts/web_e2e.sh` sets `LITELLM_MODE=PRODUCTION`: litellm's import-time `load_dotenv()` loaded the developer's `.env`, and every scope field showed as locked by the environment.

### Documentation

- `SECURITY.md`, `NOTICE`, `CONTRIBUTING.md` and the issue templates rewritten for RoqueShield: what the images actually bundle and under which license, the standalone image and `install.sh` in scope, and the hardening advice no longer says to turn `LAB_ONLY` off.
- Standalone guide: update, backup with restore, production compose command, a "When something goes wrong" table, the CLI's Python requirement. `docs/integrations.md` uses the real CLI, header and bundle fields.

- Screenshots of the standalone UI in the guide and the READMEs (`docs/assets/screens/{en-US,pt-BR}`), generated by `web/e2e/capturas.mjs` through `scripts/doc_capturas.sh`, never by hand.

## [0.5.0] - 2026-11-07

### Added

- **Standalone: RoqueShield without RoqueOS.** `roqueribeiro1988/roqueos-shield:v0.5.0-standalone` runs the engine, the web UI, the REST API with Swagger, the MCP server, Redis and OWASP ZAP in one container, under a small Python supervisor (UID 1000, no capabilities). `docker/compose.prod.yml` runs the same image with Postgres, Redis and ZAP as separate services. Guide: [docs/standalone.md](docs/standalone.md).
- **Web UI** (`web/`): the RoqueShield screen of the RoqueOS front, ported (Vue 3 + Quasar), with first-run setup, password login, a **Users** section, runtime AI and scope settings, and the Execution tab reading process logs and CPU/memory from inside the container.
- **CLI `roqueshield`** with a pipeline exit-code contract (`0` clean, `1` findings at `--fail-on`, `2` usage/connection, `3` failed or incomplete coverage) and **MCP** over stdio and `POST /mcp` (read tools; `start_scan` only with actions on).
- **Accounts**: optional password per user (scrypt), `PUT /users/{id}/password`, and the last active admin cannot be deactivated or demoted.
- **Runtime settings** (`/settings/ai`, `/settings/scope`) stored in the database, secrets encrypted with `SECRETS_KEY`; fields set by the environment are locked.

### Security

- First-run setup requires a one-time code (`/data/secrets/SETUP_CODE`) or the `APP_TOKEN`, and is serialized: whoever reached the port first could become admin, and concurrent setups created several admins.
- Sessions carry a version: logout, password change and deactivation end every session issued before.
- Password login is throttled per email+IP (5 failures), and per IP across emails (50).
- The ZAP API key goes in the `X-ZAP-API-Key` header, never in the URL: an HTTP error from ZAP put the key in the worker log, and `/health` had the same path.
- `LLM_API_KEY` from the environment locks `LLM_API_BASE` too, and listing models with an address from the request sends only the key from the request.
- Security headers (CSP on the UI, `X-Frame-Options: DENY`, `nosniff`); built-in and compose Redis with a password; each supervised process only gets the secrets it uses.
- The standalone image drops ZAP's Webswing (unused in daemon mode), removing a Jetty 9.4.56 with three HIGH CVEs.
- `.trivyignore.yaml`: go-jose and x/net in the nuclei and trivy binaries, and `filelock` 3.32.7 (litellm requires `<4`; `ReadWriteLock` is not used), accepted until 2026-12-07.

### Fixed

- **nuclei never ran since 0.4**: its templates were mode 0700 and the worker (UID 1000) saw none. The image build now fails below a template floor, checked as UID 1000.
- `scans.started_at` was never written.
- Migrations also run on SQLite in the standalone (the `create_all` boot did not add new columns to existing tables).

## [0.4.1] - 2026-10-23

### Security

- **Image passes Trivy.** 0.4.0 was published and failed the release Trivy gate (never deployed): scanner CLIs bumped to nuclei 3.11.1, gitleaks 8.30.1, trufflehog 3.99.2 and trivy 0.76.0; `pip` removed from the final image (pip 26.2.2 vendors msgpack 1.1.2 and setuptools 70.3.0). What upstream has not fixed in its own latest binaries (Go stdlib/deps in gitleaks, nuclei, trivy) is accepted in `.trivyignore.yaml`, per binary path, until 2026-12-23. The secret scanner skips the semgrep rules and nuclei templates, whose example keys are detection fixtures.

## [0.4.0] - 2026-10-23

### Security

- **Non-root images (Issue #12).** The orchestrator/worker image runs as `roqueos` (UID 1000); `kali-toolbox` and `cai-expert` too. Orchestrator and worker have no capabilities left (`cap_drop: ALL`, no `cap_add`); without root, `NET_RAW` would not reach nmap anyway, which now does a connect scan (`-sT`). Splitting a raw-socket worker only for nmap stays open in #12.
- **Rate limit (Issue #11a).** `POST /scans`, `POST /exposure/scan` and `POST /investigate/{id}` allow `RATE_LIMIT_PER_MINUTE` (default 20, `0` disables) per principal and route, over the existing Redis, with an in-process fallback when Redis is down; over the limit returns 429 with `Retry-After`.
- **Credential redaction in logs and SSE (Issue #11c).** A structlog processor before the SSE ring buffer redacts argv values after secret flags (`-H`, `--cookie`, `--token`…), URL userinfo, `Bearer` tokens, `key=value` secrets and secret dict keys.
- **Dependency CVEs (Issue #13).** `python-libnmap` replaced by a `defusedxml` parser (CVE-2022-30284, XXE); `python-jose` by PyJWT 2.15 (CVE-2024-33663/33664); litellm, pillow, urllib3, aiohttp, weasyprint, strawberry-graphql bumped; the unused `agentic` extra (`cai-framework`, GHSA-4996-996j-2m9r) removed. The image now installs exactly what `uv.lock` pins.

### Fixed

- **ZAP** reported `unhealthy` forever: `ZAP_PORT=8090` now matches the daemon port; a 500 on `accessUrl` (ZAP cannot reach the target) gets one retry and then becomes declared incomplete coverage instead of an adapter crash.
- **AI triage** that silently triaged nothing: raw model names on a custom `api_base` are routed as `openai/<name>`; findings the LLM did not return get a deterministic triage that says so; one `ai.triage_incomplete` with the reason replaces a warning per finding. LiteLLM uses its bundled cost map; Phoenix tracing needs `PHOENIX_ENABLED=true`.

### Changed

- Version unified at 0.4.0 (`pyproject.toml` said 0.1.0). `scripts/release-docker.sh` is the official image release path (multi-arch, Trivy hard fail).

### Added

- **Scanner selection by asset type (IMAGE / REPO scans now actually run their
  tools)** — `run_scan` used to hardcode `[nmap, zap]` and the API's `scanners`
  field was silently dropped, so a `POST /scans` with `asset_type=image`/`repo`
  ran web scanners (which skip those types) and produced nothing. Now the
  requested `scanners` (or an asset-type default) build the adapter list:
  `url/domain→[zap]`, `host/port→[nmap]`, `image→[trivy]`,
  `repo→[gitleaks, trufflehog, trivy, checkov]`. Trivy defaults its internal
  scanners to `vuln,secret,misconfig` (CVEs + embedded secrets + Dockerfile/IaC
  misconfig). Unknown scanner names are skipped with a warning; an empty
  resolution falls back to `[nmap, zap]`. Tests: `tests/unit/test_scanner_selection.py`.
- **Finding status tracking + AI-consumable paginated queue** — findings stay
  write-once, but their _remediation status_ now persists across re-scans.
  - New `finding_status` table (migration `0006`) keyed by **`deduped_key`**
    (not finding id) so a status survives the new rows a re-scan creates for the
    same problem. Statuses: `open`/`in_progress`/`resolved`/`false_positive`/
    `wont_fix`/`risk_accepted` (`FindingStatus`).
  - `GET /findings/queue` — paginated (`offset`/`total`/`has_more`), **compact**
    (no heavy payload), **deduped by key** (one row per problem),
    **severity-ordered**, filterable by `status` (default `open`) + `min_severity`
    - `source_tool`. Built for an AI remediation loop to page through findings
      without blowing its context window.
  - `GET /findings/summary` — counts by status × severity.
  - `POST /findings/resolve` — `{deduped_key, status, note}` upserts the status
    row and writes an `audit_log` event (`finding.status_change`); requires
    `scans:run`.
  - Legacy `GET /findings` + `GET /findings/{id}` preserved, now carrying the
    effective `status`. 7 unit tests in `tests/unit/test_findings_queue.py`.
- **Authenticated scanning** — scan behind login by passing an auth context.
  - `POST /scans` accepts an `auth: { headers, openapi_url }` block. The
    `headers` (Cookie / `Authorization: Bearer` / custom) are **secrets** and
    are handled accordingly: `split_scan_auth()` keeps them **out of the
    `scans` table** (only a non-secret `authenticated` marker + the public
    `openapi_url` persist) and they ride to the worker as an **ephemeral arq
    job arg** (Redis, consumed); `redact_audit_auth()` redacts the header
    **values** in the audit log (keeps the names); the scrubber gains a
    `Cookie`/`Set-Cookie` redactor so a session cookie can't leak into
    findings/evidence/AI prompts.
  - The ZAP adapter injects the headers into every request via the **replacer**
    add-on and imports an **OpenAPI/Swagger** spec (`openapi_url`) to enumerate
    the real API surface — both best-effort (a missing add-on never fails the
    scan). Wired for ZAP + nuclei (the HTTP scanners); nmap is skipped.
  - 10 new tests (`tests/unit/test_authenticated_scanning.py`) — the security
    invariant (secret never persisted), audit redaction, Cookie scrubbing, and
    the ZAP injection; 105 unit tests total.
- **Compliance & executive reporting** (`orchestrator/reporting/compliance.py`).
  - Deterministic mapping engine: every `Finding` →
    OWASP Top 10 2021 (CWE-derived, or the AI-triage `owasp_top10` when present)
    → PCI DSS 4.0 requirements + LGPD articles (Lei 13.709/2018), plus the
    CWE Top 25 (2023) flag and a CVSS base (real `cvss_v3.score` or a
    severity band). `build_compliance_report()` aggregates per-framework
    coverage + a risk-posture **grade A–F** (never better than D with an open
    critical) + the top risks ranked by CVSS.
  - `GET /reports/{scan_id}/executive` — on-demand executive HTML with the
    risk-posture badge, the OWASP→PCI→LGPD coverage tables, CWE-Top-25 hits,
    and a critical/high table carrying CVSS + PCI per finding. (The
    `render_executive` template existed but had no endpoint and no compliance
    section.)
  - `GET /reports/{scan_id}/compliance` — the same mapping as machine-readable
    JSON (frameworks + per-finding) for the client's GRC/SIEM/audit pipeline.
  - The AI Fix Bundle now carries a `compliance` block (risk grade + framework
    coverage) alongside the per-vulnerability classification.
  - 14 new tests (`tests/unit/test_compliance.py`); 95 unit tests total.
- **Identity & RBAC** — named users + roles + per-user API tokens.
  - `orchestrator.domain.roles` — `Role` (admin/operator/auditor/viewer) +
    granular `Permission` (`users:manage`, `scans:run`, `scans:read`,
    `audit:read`, `config:manage`) + the role→permission map. Segregation of
    duties: operator runs scans but can't read the audit log; auditor reads
    everything + the audit log but can't run scans.
  - `UserRow` (`users` table, migration `0005_add_users`) — email, role,
    SHA-256 of a per-user token (the plaintext token is shown only once),
    `idp_subject` reserved for OIDC.
  - `orchestrator.api.deps` rewritten to a `Principal`-based model:
    `get_principal` resolves `X-API-Token` to either a **service principal**
    (the global `APP_TOKEN` → ADMIN, no DB hit — keeps the RoqueShield
    integration working unchanged) or a **named user**. `require_permission()`
    gate enforced on scans/targets/findings/reports/exposure + `/users`. The
    `audit_log` `actor` is now the authenticated identity, not a free string.
  - `/users` router (admin-only): create, list, set-role, deactivate,
    rotate-token. 14 new tests (`tests/unit/test_rbac.py`,
    `tests/unit/test_auth_principal.py`); 70 unit tests total.
- **SSO / OIDC login** (`orchestrator/api/routers/auth.py` + `orchestrator/auth/`).
  - `GET /auth/login` → IdP redirect; `GET /auth/callback` validates the ID
    token via authlib (JWKS signature + nonce + aud + exp), find-or-provisions
    the user (`idp_subject` then `email`; new users get `OIDC_DEFAULT_ROLE`,
    fail-closed `viewer`), audits `user.login`, and issues a **session JWT**
    (HS256, `SESSION_TTL_HOURS`). `GET /auth/me` returns the current identity.
  - `get_principal` now also accepts `Authorization: Bearer <session-jwt>` — it
    re-fetches the user from the DB so role changes / deactivation revoke
    immediately. Enabled only when `OIDC_ISSUER`/`CLIENT_ID`/`CLIENT_SECRET`
    are set (else `/auth/*` → 503).
  - New settings: `OIDC_DEFAULT_ROLE`, `SESSION_SECRET` (falls back to
    `APP_TOKEN`), `SESSION_TTL_HOURS`. New deps: `itsdangerous` (session cookie
    for the OIDC state). 11 new tests (`test_session.py`, `test_provisioning.py`,
    Bearer cases in `test_auth_principal.py`); 81 unit tests total.
- `orchestrator.audit.log_audit_event` — append-only audit logging applied to
  `POST /scans` and `POST /targets`. Backed by `audit_log` table reintroduced
  by migration `0004_restore_audit_compliance`. In Postgres, UPDATE/DELETE on
  `audit_log` are rejected by trigger.
- `orchestrator.domain.target_validator.validate_target_value` — rejects
  argv-injection attempts (values starting with `-`) and SSRF to private,
  loopback, link-local, and IMDS networks when `LAB_ONLY=true`. Honors
  `TARGET_ALLOWLIST` (hostname, IP, CIDR, or `*.domain`).
- New settings: `LAB_ONLY` (default `true`), `TARGET_ALLOWLIST` (CSV or JSON
  array, default empty), `REQUIRE_AUTH_REF` (default `false`). When enabled,
  `REQUIRE_AUTH_REF` forces every `POST /scans` to include an
  `authorization_ref` recorded in the audit log.
- Optional `cleanup(handle)` method on all 9 subprocess scanner adapters.
  Backed by `orchestrator.adapters._cleanup.cleanup_subprocess_handle`,
  called automatically by the pipeline in a `finally` block to drain orphan
  asyncio tasks and remove temp directories (H7 in the security audit).
- `DELETE /scans/{id}` (204) — permanently removes a scan and its dependents
  (`findings`, `ai_runs` via the `scan_id` FK). Audits `scan.delete` into the
  append-only `audit_log` **before** deleting.
- Test suite expanded from 24 to 56 tests:
  scrubber-in-triage coverage, `target_validator` H4/H5 cases, the cleanup
  helper, and a `run_scan` scan-id regression test.

### Changed

- `run_scan` AI triage now runs on **every** finding (`skip_severities=set()`),
  not just `medium+`. Hardened targets often yield only `info`/`low` findings;
  skipping them meant the AI never ran ("connected a key but it isn't using
  AI"). The AI triage is the value prop, so it always runs.
- `orchestrator.ai.analyzer._finding_to_compact` now applies `scrub()` to
  `title`, `description`, and `evidence_snippets` before any payload leaves
  the orchestrator. Previously the scrubber lived in `reporting/exporters`
  only, so AI triage received unredacted PII/PCI (C1 in the security audit;
  LGPD Art. 46 / PCI DSS Req. 3).
- `orchestrator.api.deps.require_token` uses `hmac.compare_digest` to mitigate
  token timing attacks.
- `orchestrator.api.routers.ui._ui_token` accepts `?token=` query parameter
  only on `/ui/api/events` (SSE has no header support). All other UI endpoints
  now require `X-API-Token` header to prevent token leakage via logs,
  Referer, and browser cache.
- `orchestrator.domain.scrubber._PHONE_BR` regex anchored with `(?<!\d)` /
  `(?!\d)` boundaries to stop greedy matches inside long numeric tokens
  (closes issue #6).
- `orchestrator.adapters.greenbone_adapter` uses `defusedxml` instead of
  `xml.etree.ElementTree` to mitigate XXE / billion-laughs in untrusted XML
  (H6 in the security audit).
- Bumped `litellm` from `>=1.55.0` to `>=1.70.0` (rate-limit / prompt-handling
  fixes, addresses CVE backlog).
- Bumped `authlib` from `>=1.3.2` to `>=1.7.0` (CVE-2024-37568 — OIDC
  implicit grant).
- Added `defusedxml>=0.7.1` runtime dependency.

### Fixed

- `run_scan` now updates the `scan_id` it was given (created by `POST /scans`,
  the id the UI/SSE watches) instead of minting a fresh `uuid4()`. Before, the
  results landed under a different id and the requested scan stayed `pending`
  forever in the UI. `_ensure_scan_row` upserts the existing row. Regression:
  `tests/unit/test_pipeline_scan_id.py`.

### Security

- Closes C1, C2, H1, H4, H5, H6, H7 from the internal v0.1 security audit.
- AI triage path is now PII/PCI-safe by default. Operators should re-validate
  their custom `LLM_API_BASE` (e.g., LM Studio) but the scrubber runs
  unconditionally regardless of provider.

## [0.1.0] - 2026-05-11

### Added

- Initial public release of CAI (Continuous AI Security).
- FastAPI orchestrator + arq worker queue + Postgres persistence + Redis broker.
- 15 scanner adapters following the `ScannerAdapter` Protocol:
  Nmap, OWASP ZAP, Nuclei, Trivy, Checkov, Gitleaks, Trufflehog, dnstwist,
  kube-bench, Greenbone/OpenVAS, Shodan, GitHub Code Search, Censys,
  Subdomain Takeover (subfinder + httpx + nuclei), and a base Protocol.
- Canonical `Finding` schema (Pydantic v2) with dedup heuristics.
- PII / PCI scrubber that redacts CPF, CNPJ, PAN, JWT, AWS keys, and BR phone
  numbers before any prompt leaves the orchestrator.
- AI triage gateway via `litellm` supporting Anthropic, OpenAI, Ollama,
  LM Studio, and OpenRouter as a single backend abstraction.
- AI Fix Bundle JSON exporter (schema 1.0.0) for handoff to AI patchers
  (Claude Code, Cursor, Copilot).
- HTML technical and executive reports + optional DefectDojo export.
- Append-only audit log enforced both at the application and Postgres-trigger
  layer.
- Modular Docker Compose profiles: `default`, `scanners`, `lab`,
  `greenbone`, `obs`, `proxy`, `ai-agent`.
- Alembic migrations and SQLModel async support (SQLite for dev, Postgres
  for prod).
- `lab` profile with intentionally vulnerable test targets
  (Juice Shop, DVWA, WebGoat).
- Developer ergonomics: `make build/up/migrate/smoke/test/lint/down`, CLI
  via Typer (`cai`), structured logs via structlog.

### Security

- LGPD-aware compliance gates: `LAB_ONLY`, `TARGET_ALLOWLIST`,
  `REQUIRE_AUTH_REF`, mandatory `authorization_ref` for active scans in
  production mode.

[Unreleased]: https://github.com/roqueribeiro/roqueos-shield/compare/v0.1.0...HEAD
[0.1.0]: https://github.com/roqueribeiro/roqueos-shield/releases/tag/v0.1.0
