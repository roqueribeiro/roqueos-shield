<p align="center">
  <a href="https://github.com/roqueribeiro/roqueos-shield"><img src="docs/assets/marca/banner.pt.jpg" alt="RoqueShield: teste de segurança contínuo para ambientes regulados. Scan que não rodou não é scan limpo; zero achado tem que provar que rodou." width="100%"></a>
</p>

<p align="center">
  <a href="https://github.com/roqueribeiro/roqueos-shield/actions/workflows/ci.yml"><img alt="CI" src="https://github.com/roqueribeiro/roqueos-shield/actions/workflows/ci.yml/badge.svg"></a>
  <a href="https://github.com/roqueribeiro/roqueos-shield/tags"><img alt="Versão" src="https://img.shields.io/github/v/tag/roqueribeiro/roqueos-shield?label=vers%C3%A3o&sort=semver&color=007aff"></a>
  <a href="LICENSE"><img alt="Apache 2.0" src="https://img.shields.io/badge/licen%C3%A7a-Apache%202.0-007aff"></a>
  <img alt="Python 3.13" src="https://img.shields.io/badge/python-3.13-5856d6">
  <img alt="15 adapters de scanner" src="https://img.shields.io/badge/scanners-15-007aff">
  <img alt="Mac, Linux e Windows WSL" src="https://img.shields.io/badge/os-macOS%20%C2%B7%20Linux%20%C2%B7%20WSL-667eea">
  <a href="#estado-do-projeto"><img alt="Estado: alpha" src="https://img.shields.io/badge/estado-alpha-f59e0b"></a>
</p>

<p align="center">
  <a href="docs/pt-BR/COMECAR.md"><b>Começar</b></a> ·
  <a href="docs/pt-BR/INDEX.md"><b>Documentação</b></a> ·
  <a href="docs/pt-BR/REFERENCIA.md">Referência</a> ·
  <a href="docs/pt-BR/ARQUITETURA.md">Arquitetura</a> ·
  <a href="README.md">English</a>
</p>

---

**O RoqueShield coloca as ferramentas do Kali na mão de uma IA que ataca os seus próprios sistemas como um invasor faria, e diz até onde ela chegou.** É para quem constrói e mantém os próprios apps, sites e servidores e não tem como pagar um time de segurança: um container com tela web, API REST, CLI e servidor MCP, rodando em modelos locais, da primeira linha de código até a produção.

> [!NOTE]
> **Versão 0.7.23, alpha.** Tudo o que está descrito aqui existe e tem teste; o que foi medido, quando e em quê está em [Estado do projeto](#estado-do-projeto). Interfaces e o schema do banco ainda podem quebrar entre versões menores. Use só contra o que é seu ou que você tem autorização por escrito para testar ([SECURITY.md](SECURITY.md), em inglês).

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/assets/diagramas/contexto.escuro.svg">
  <img alt="Contexto do RoqueShield: quem usa, o que ele varre e do que depende." src="docs/assets/diagramas/contexto.claro.svg">
</picture>

## Sumário

- [Começar em um minuto](#começar-em-um-minuto)
- [Por que existe](#por-que-existe)
- [Como funciona](#como-funciona)
- [O que vem no projeto](#o-que-vem-no-projeto)
- [Estado do projeto](#estado-do-projeto)
- [Limites conhecidos](#limites-conhecidos)
- [Documentação](#documentação)
- [Contribuir, segurança e licença](#contribuir-segurança-e-licença)
- [Idiomas](#idiomas)

## Começar em um minuto

No macOS, no Linux ou no Windows com WSL, com o Docker rodando, um comando sobe o shield, o modelo de IA e um alvo de laboratório:

```bash
curl -fsSL https://raw.githubusercontent.com/roqueribeiro/roqueos-shield/main/install.sh \
  | ROQUESHIELD_MODEL=qwen3.6-35b ROQUESHIELD_LLM_URL=http://localhost:1234/v1 sh -s -- --lab
```

Esse é um modelo local (LM Studio, Ollama, vLLM, LiteLLM): os achados não saem da sua rede e não há conta por token. Com um modelo de nuvem, passe a chave do provedor no lugar do endereço: `ROQUESHIELD_MODEL=anthropic/claude-sonnet-4-6 ANTHROPIC_API_KEY=sk-ant-...`. Sem modelo, o `curl ... | sh` puro também funciona e o modelo se escolhe depois em **Configurações > IA**.

Ele confere o Docker e a memória dele, sobe o container, espera ficar saudável, abre o navegador com o código de primeiro uso já preenchido e termina com os dois endereços para abrir:

```text
  Neste computador:      http://localhost:8080
  Na rede:               http://192.168.1.20:8080
  Modelo de IA:          qwen3.6-35b (http://host.docker.internal:1234)
  Laboratório:           Juice Shop liberado como alvo: http://juice-shop:3000
```

Você escolhe um e-mail e uma senha, depois **Novo scan** com `http://juice-shop:3000`. O `--lab` sobe o OWASP Juice Shop ao lado do shield, já no escopo; sem ele, você testa só os seus alvos. A chave vai ao container pelo nome, nunca na linha de comando, e nunca é impressa. A tela fica na rede para um celular ou um colega abrirem; `--local` prende em `127.0.0.1`. Para testar uma aplicação na sua própria máquina, use `host.docker.internal` no lugar de `localhost`: a tela explica e troca para você.

Esse container é o produto inteiro: o motor, a tela, a API com Swagger, o servidor MCP, o Redis e o OWASP ZAP. O caminho passo a passo, com o que você deve ver na tela, é o [COMECAR.md](docs/pt-BR/COMECAR.md); atualizar, backup e o compose de produção estão no [OPERACAO.md](docs/pt-BR/OPERACAO.md). O [install.sh](install.sh) é curto e comentado, se preferir ler antes o que vai rodar.

![RoqueShield: o resumo de um scan terminado](docs/assets/screens/pt-BR/03-detalhe-resumo.webp)

## Por que existe

*Nas palavras do mantenedor.*

O RoqueOS, a plataforma que eu construo, sofreu um ataque. Entraram pelo navegador e usaram o servidor principal do RoqueOS para minerar Bitcoin, por brechas de segurança que eu não tinha visto. Foi aí que passei a olhar segurança com carinho de verdade: eu queria uma ferramenta que me mostrasse onde eu estava exposto antes que outra pessoa achasse.

Fui procurar uma solução pronta para contratar. Tudo era caro, e tudo era desconectado: um produto para código, outro para dependência, outro para rede, nenhum conversando com os outros nem com o meu jeito de trabalhar. Então resolvi fazer a minha. Lembrei do Kali Linux e das táticas de defesa que eu conhecia, e o plano virou este projeto: colocar as ferramentas no Kali, colocar uma IA no comando delas, e deixar a IA seguir o protocolo até tentar todas as brechas que conseguisse achar. Deu uma efetividade boa o bastante para eu começar a defender os meus próprios desenvolvimentos com ela.

Depois ela se espalhou pelo resto do meu trabalho:

- **Durante o desenvolvimento, não depois da esteira.** Eu não queria esperar a CI para descobrir que uma dependência estava vulnerável. O shield roda num container Docker na minha máquina, ligado ao Claude Code (ou a qualquer IDE que fale MCP), e confere o código enquanto eu escrevo. Muito do que a esteira pegava nem chega mais lá, e as entregas ficaram mais rápidas. Tudo local.
- **Modelos locais, por custo e por profundidade.** O meu volume de tokens num plano de nuvem custa muito mais do que eu posso pagar. Então a triagem e o agente rodam em modelos locais, inclusive abliterados: modelos que executam de ponta a ponta passos de ataque que um modelo de nuvem recusa, e é isso que acha as brechas que importam. Com GPU local a velocidade é boa, e o trabalho fica distribuído entre várias máquinas do meu laboratório.
- **Uma ferramenta, todas as etapas.** MCP no editor, a CLI na esteira, a API REST para qualquer outro serviço, a tela web e o app no RoqueOS para gente. O mesmo motor responde em cada etapa, do primeiro commit até a produção.

Hoje tudo no meu laboratório passa por ele: apps, sites, sistemas, e a rede, os servidores e a infraestrutura por baixo. E como a IA relata onde conseguiu entrar, ela continua me mostrando a próxima coisa a consertar.

Uma regra saiu da construção, do jeito difícil. Um scanner quebrado e um alvo limpo produzem **exatamente a mesma saída: zero achados.** Nove adapters já fecharam scan com zero achados e um visto verde porque o scanner não tinha rodado de verdade. Então:

> **Zero achados aqui: significa *limpo*, ou significa *não rodou*? Se não dá para distinguir, falta um sinal.**

Dois gates na CI seguram essa frase. O resto do repositório serve a ela.

## Como funciona

| Etapa | O que acontece |
| --- | --- |
| **Varrer** | As ferramentas certas para o alvo: o Semgrep lê o código; Gitleaks e Trufflehog caçam segredo; o Trivy cobre CVE em imagem e dependência; o Checkov cobre IaC; ZAP e Nuclei sondam a aplicação rodando; Nmap e Greenbone cobrem a rede. Scanner que não rodou aparece como pulado, nunca contado como limpo. |
| **Triar** | Um LLM, local por padrão, reclassifica a severidade, marca provável falso positivo, mapeia para OWASP e CWE e propõe a correção, sobre evidência que um scrubber de PII/PCI limpou antes. |
| **Atacar** | Sob demanda, um agente pega um achado e entra. O **Hermes** roda dentro do container operador do Kali com shell completo, explora a brecha, pivota a partir dela e divide o trabalho em até quatro subagentes, desenhados ao vivo num grafo. Ele volta com a **cadeia de ataque**: cada passo que funcionou, o acesso obtido e a evidência. Onde o container operador não existe (a imagem standalone, alvo de código), o laço do próprio projeto faz isso sob uma coleira que confere cada comando. |
| **Corrigir** | Um **AI Fix Bundle** (IDs estáveis, arquivo e linha, passos de verificação) que o Claude Code, o Cursor ou um passo da CI lê para escrever o patch. O scan seguinte é a prova: pronto é ele não achar mais o que o anterior achou, com a cobertura ainda completa. |

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/assets/diagramas/esteira.escuro.svg">
  <img alt="A esteira do scan, fase a fase." src="docs/assets/diagramas/esteira.claro.svg">
</picture>

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/assets/diagramas/hermes-subagentes.escuro.svg">
  <img alt="O Hermes e os subagentes: o orchestrator confere o escopo e lança, o runner no container operador devolve as linhas cruas, o Hermes delega aos subagentes." src="docs/assets/diagramas/hermes-subagentes.claro.svg">
</picture>

Antes de qualquer coisa rodar contra um alvo, ele passa por uma checagem de escopo em código (`TARGET_ALLOWLIST`, faixas internas e metadados de nuvem recusados, `authorization_ref` obrigatório em produção), e toda ação vai para uma trilha de auditoria só de acréscimo. Rodar o agente de verdade (`dry_run=false`) exige `AGENT_LIVE_EXECUTION=true` e um admin. Como cada peça é feita, a coleira regra a regra e as decisões de design: [ARQUITETURA.md](docs/pt-BR/ARQUITETURA.md). O Hermes e os subagentes a fundo: [HERMES.md](docs/pt-BR/HERMES.md).

## O que vem no projeto

| Peça | O que entrega | Leia |
| --- | --- | --- |
| **15 adapters de scanner** atrás de um contrato `ScannerAdapter` | SAST, segredos, dependências, containers, IaC, DAST, rede e exposição externa (OSINT); a imagem traz as regras do Semgrep e os templates do Nuclei, então funciona com egress fechado | [ARQUITETURA §4](docs/pt-BR/ARQUITETURA.md#4-componentes-dentro-da-imagem-do-orchestrator), [REFERENCIA](docs/pt-BR/REFERENCIA.md) |
| **O gate local do desenvolvimento** | `roqueshield scan code .` ou a ferramenta MCP `scan_code` manda a sua árvore de trabalho e reprova só em achado **novo**, então o Claude Code ou o Cursor confere o código enquanto escreve | [INTEGRACOES §3](docs/pt-BR/INTEGRACOES.md#código-que-nenhuma-url-git-alcança) |
| **Quatro superfícies** | CLI com código de saída para esteira, REST com OpenAPI e SSE ao vivo, MCP por stdio e HTTP, e o AI Fix Bundle | [INTEGRACOES](docs/pt-BR/INTEGRACOES.md), [AI-FIX-BUNDLE](docs/pt-BR/AI-FIX-BUNDLE.md) |
| **O agente** | o Hermes no container operador do Kali (com Metasploit) com subagentes e grafo ao vivo; o laço com coleira no resto | [HERMES](docs/pt-BR/HERMES.md) |
| **IA local primeiro** | qualquer endpoint compatível com OpenAI (LM Studio, Ollama, um LiteLLM na frente das suas GPUs); `ALLOW_CLOUD_FALLBACK=false` faz um modelo local que falha derrubar a triagem em vez de mandar achado para a nuvem | [OPERACAO](docs/pt-BR/OPERACAO.md) |
| **Relatórios** | HTML técnico e executivo (com a cadeia de exploração ofensiva), PDF, mapeamento de conformidade (OWASP, PCI, LGPD), exportação para o DefectDojo | [REFERENCIA](docs/pt-BR/REFERENCIA.md) |
| **Três jeitos de rodar** | o container standalone, o compose de produção (Postgres, workers escaláveis), e o app RoqueShield dentro do [RoqueOS](https://roqueos.com.br), onde o servidor injeta o token e o navegador nunca vê credencial | [ARQUITETURA §11](docs/pt-BR/ARQUITETURA.md#11-a-imagem-standalone-e-o-deploy) |
| **Os gates que mantêm ele honesto** | `silencio` (checagem por AST que reprova falha de scanner engolida), `efetividade` (um repositório com defeitos conhecidos precisa render achado em toda camada) e a régua noturna de efetividade contra gabaritos e o OWASP Benchmark | [CRITERIOS-DE-TESTE](docs/pt-BR/CRITERIOS-DE-TESTE.md#a-régua-de-efetividade) |

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/assets/diagramas/integracoes.escuro.svg">
  <img alt="As superfícies de integração e o laço do agente." src="docs/assets/diagramas/integracoes.claro.svg">
</picture>

## Estado do projeto

| Item | Estado | Como foi medido |
| --- | --- | --- |
| Suíte de testes (`pytest`) | **1098 passam, 0 falham**, 22 pulados | Linux, Python 3.13, 10/12/2026 |
| Integração contínua | verde na `main`: lint, tipos, testes, os gates de silêncio e efetividade, docs, diagramas, as duas imagens buildando, a tela standalone de ponta a ponta | GitHub Actions em todo pull request |
| Imagens publicadas | `v0.7.22` e `v0.7.22-standalone`, amd64 e arm64; imagem do operador `roqueos-shield-operador:v0.7.22`, amd64 | registro da release de 11/12/2026 ~02:20 UTC |
| Instalação em um comando e primeiro uso | instalador, código de primeiro uso, liberar um alvo de laboratório, scan Web no OWASP Juice Shop (49 achados, de 8m35s a 13m), as quatro abas do resultado, o PDF, `--update` mantendo dados e porta | macOS, imagem candidata, 07/11/2026 |
| Dentro do RoqueOS | o servidor do RoqueOS 1.65.3 implanta motor e operador `v0.7.22` com o motor Hermes ligado. No Juice Shop do lab, o `POST /investigate` respondeu 202 em 0,015 s, o Hermes dividiu a SQL injection em dois subagentes (2 por vez), os passos deles chegaram ao grafo ao vivo, e a execução fechou no teto de 60 minutos como relato parcial: cadeia de 8 etapas, do erro do SQLite ao bypass de login como admin, nos dois laudos. Sete 524 do Cloudflare no caminho do modelo da casa comeram uns 25 dos 60 minutos | `/health` e uma execução no lab em 11/12/2026, 03:01–04:02 UTC |
| Hermes contra o Juice Shop do lab | 3 desafios resolvidos em 1.800 s, contra 1 do laço com coleira em 319 s, mesmo modelo local | `scripts/placar_agentes.py`, uma rodada de cada, só dificuldade 1, 05/12/2026 |
| Cada conserto de segurança da revisão da 0.5.1 | cada um com um teste que reprova quando o conserto sai (teste de mutação) | [CHANGELOG.md](CHANGELOG.md) (em inglês) |
| Instalador em Linux com desktop e no Windows WSL | **não rodado numa máquina de verdade** | a abertura do navegador usa `xdg-open` e `wslview`/`explorer.exe`, lida só no código |
| Quanto ele acha | SAST 38/38 no nosso gabarito de 8 linguagens; OWASP Benchmark **+24%** (Python) e **+44%** (Java); ZAP 3/7 no Juice Shop | `scripts/regua.py`, 20/11/2026; tabela inteira no [CRITERIOS-DE-TESTE.md](docs/pt-BR/CRITERIOS-DE-TESTE.md#a-régua-de-efetividade) |

Ainda não há promessa de compatibilidade entre versões menores.

## Limites conhecidos

- **O motor Hermes ainda não tem perímetro de rede.** O escopo é conferido uma vez, antes do lançamento; depois disso nada impede que ele alcance outro host, e a chave do modelo entra no container operador. Ligue só onde toda investigação ao vivo pode agir sobre o alvo. Lista completa: [HERMES.md §8](docs/pt-BR/HERMES.md#8-limites-conhecidos).
- **A coleira é defesa em profundidade, não sandbox.** Ligue o `AGENT_LIVE_EXECUTION` só num ambiente isolado.
- **O instalador põe a tela na sua rede por padrão**, em HTTP puro atrás do login, para um celular ou um colega abrirem. Numa rede que não é sua, passe `--local` para ficar em `127.0.0.1`.
- **Dentro do container standalone todos os processos rodam com o mesmo usuário**: o isolamento entre motor, ZAP e Redis é por processo ([SECURITY.md](SECURITY.md)).
- **A ajuda da CLI e as mensagens de erro da API estão em português.** A tela e a documentação estão em inglês e em português do Brasil.
- **O Nuclei é o passo lento**: uns 8 minutos no Juice Shop. **O DAST é fraco atrás de login** e em endpoint JSON, como mostram os números do Juice Shop.
- **Dois adapters não estão ligados** (Censys, kube-bench), e ainda não há GitHub Action reutilizável: a CI usa os códigos de saída da CLI.

## Documentação

Tudo começa no [docs/pt-BR/INDEX.md](docs/pt-BR/INDEX.md). Todo documento existe em inglês e em português do Brasil.

| Quero... | Leia |
| --- | --- |
| Instalar e rodar o primeiro scan | [COMECAR.md](docs/pt-BR/COMECAR.md) |
| Operar no dia a dia ou em produção | [OPERACAO.md](docs/pt-BR/OPERACAO.md) |
| Entender uma falha | [QUANDO-QUEBRA.md](docs/pt-BR/QUANDO-QUEBRA.md) |
| Ver como ele é por dentro | [ARQUITETURA.md](docs/pt-BR/ARQUITETURA.md) |
| Entender o agente Hermes e os subagentes | [HERMES.md](docs/pt-BR/HERMES.md) |
| Consultar um comando, rota, variável ou opção | [REFERENCIA.md](docs/pt-BR/REFERENCIA.md) |
| Ligar num agente, na IDE ou numa esteira | [INTEGRACOES.md](docs/pt-BR/INTEGRACOES.md) e [AI-FIX-BUNDLE.md](docs/pt-BR/AI-FIX-BUNDLE.md) |
| Saber o que ele protege | [MODELO-DE-AMEACAS.md](docs/pt-BR/MODELO-DE-AMEACAS.md) |
| Mexer no código | [DESENVOLVIMENTO.md](docs/pt-BR/DESENVOLVIMENTO.md), [CRITERIOS-DE-TESTE.md](docs/pt-BR/CRITERIOS-DE-TESTE.md), [ESTENDER.md](docs/pt-BR/ESTENDER.md) |
| Achar um termo | [GLOSSARIO.md](docs/pt-BR/GLOSSARIO.md) |

**Sobre o nome.** O produto é **RoqueShield**, a imagem é `roqueribeiro1988/roqueos-shield` e o cliente é `roqueshield`. Algumas partes internas ainda levam o nome antigo `cai` (o pacote Python `cai-orchestrator`, o comando de desenvolvimento `cai`, os containers `cai-` do compose de desenvolvimento), da época em que o agente era feito sobre o [framework CAI](https://github.com/aliasrobotics/cai); a história está na [ARQUITETURA §14](docs/pt-BR/ARQUITETURA.md#14-decisões-de-design).

## Contribuir, segurança e licença

Issue e pull request são bem-vindos: leia antes o [CONTRIBUTING.md](docs/pt-BR/CONTRIBUTING.md) e o [Código de Conduta](CODE_OF_CONDUCT.md) (em inglês). Relato de segurança vai pelo canal privado do [SECURITY.md](SECURITY.md), nunca por issue pública.

Apache License 2.0: veja [LICENSE](LICENSE) e [NOTICE](NOTICE). O RoqueShield empacota ou chama software de terceiros sob as licenças deles, listadas no `NOTICE`.

## Idiomas

Este README e todo documento em [`docs/`](docs/pt-BR/INDEX.md) existem em inglês (a versão principal, [README.md](README.md)) e em português do Brasil.
