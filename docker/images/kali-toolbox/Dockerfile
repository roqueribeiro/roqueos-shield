FROM kalilinux/kali-rolling@sha256:cfd1eff8ffa42665ba7f0d3aa34669f9d9e76cecddc8b01ab0c1117c8f6c6a30

# Update + ferramentas Kali essenciais para nossos adapters.
# Mantemos enxuto: NÃO usamos kali-linux-large (vai a >12GB).
ENV DEBIAN_FRONTEND=noninteractive

RUN apt-get update && apt-get install -y --no-install-recommends \
        ca-certificates \
        curl wget jq git xz-utils \
        nmap masscan \
        ffuf gobuster dirsearch \
        sqlmap nikto \
        amass \
        whois dnsutils \
        openssh-client \
        python3 python3-pip python3-venv \
        ruby \
    && rm -rf /var/lib/apt/lists/*

# Binários pré-compilados, com versão pinada e arquitetura do build (amd64 ou arm64).
# Antes eram URLs `latest/download/<versão velha>` e amd64 fixo, com `|| true` e
# `|| echo fallback`: a imagem saía verde e sem nuclei, e o passo dos templates
# abaixo quebrava o `make build` com "nuclei: not found". Agora download que falha
# derruba o build (curl -f e set -e), e cada binário prova que executa.
# Sem default: o BuildKit preenche com a arquitetura do build. Com `=amd64` aqui,
# o default vencia e uma imagem arm64 recebia binário amd64.
ARG TARGETARCH
ARG SUBFINDER_VERSION=2.17.0
ARG HTTPX_VERSION=1.12.0
ARG NUCLEI_VERSION=3.11.1
ARG NAABU_VERSION=2.7.0
ARG GITLEAKS_VERSION=8.30.1
ARG TRUFFLEHOG_VERSION=3.99.2
ARG TRIVY_VERSION=0.76.2
ARG KUBEBENCH_VERSION=0.16.0
RUN set -eux; \
    apt-get update && apt-get install -y --no-install-recommends unzip libpcap0.8 \
        && rm -rf /var/lib/apt/lists/*; \
    ARCH="${TARGETARCH:-amd64}"; \
    case "$ARCH" in \
      amd64) GL_ARCH=x64;   TV_ARCH=Linux-64bit ;; \
      arm64) GL_ARCH=arm64; TV_ARCH=Linux-ARM64 ;; \
      *) echo "arquitetura sem binario publicado: $ARCH" >&2; exit 1 ;; \
    esac; \
    cd /tmp; \
    for pd in "subfinder:${SUBFINDER_VERSION}" "httpx:${HTTPX_VERSION}" "nuclei:${NUCLEI_VERSION}" "naabu:${NAABU_VERSION}"; do \
      n="${pd%%:*}"; v="${pd##*:}"; \
      curl -fsSL -o "$n.zip" "https://github.com/projectdiscovery/$n/releases/download/v$v/${n}_${v}_linux_${ARCH}.zip"; \
      unzip -o "$n.zip" "$n" -d /usr/local/bin; rm "$n.zip"; \
    done; \
    curl -fsSL "https://github.com/gitleaks/gitleaks/releases/download/v${GITLEAKS_VERSION}/gitleaks_${GITLEAKS_VERSION}_linux_${GL_ARCH}.tar.gz" | tar -xz -C /usr/local/bin gitleaks; \
    curl -fsSL "https://github.com/trufflesecurity/trufflehog/releases/download/v${TRUFFLEHOG_VERSION}/trufflehog_${TRUFFLEHOG_VERSION}_linux_${ARCH}.tar.gz" | tar -xz -C /usr/local/bin trufflehog; \
    curl -fsSL "https://github.com/aquasecurity/trivy/releases/download/v${TRIVY_VERSION}/trivy_${TRIVY_VERSION}_${TV_ARCH}.tar.gz" | tar -xz -C /usr/local/bin trivy; \
    curl -fsSL "https://github.com/aquasecurity/kube-bench/releases/download/v${KUBEBENCH_VERSION}/kube-bench_${KUBEBENCH_VERSION}_linux_${ARCH}.tar.gz" | tar -xz -C /usr/local/bin kube-bench; \
    chmod +x /usr/local/bin/subfinder /usr/local/bin/httpx /usr/local/bin/nuclei /usr/local/bin/naabu \
             /usr/local/bin/gitleaks /usr/local/bin/trufflehog /usr/local/bin/trivy /usr/local/bin/kube-bench; \
    for b in subfinder httpx nuclei naabu gitleaks trufflehog trivy kube-bench; do \
      "$b" -version >/dev/null 2>&1 || "$b" --version >/dev/null 2>&1 || "$b" version >/dev/null 2>&1 \
        || { echo "$b nao executa em $ARCH:" >&2; "$b" -version 2>&1 | tail -5 >&2; exit 1; }; \
    done

# Cloud / IaC
# --ignore-installed: o kali-rolling traz `packaging` instalado pelo apt, sem RECORD,
# e o pip não consegue desinstalar para atualizar (uninstall-no-record-file).
RUN pip install --break-system-packages --ignore-installed --no-cache-dir \
        checkov \
        dnstwist

# Templates do nuclei. O `|| true` que estava aqui gerava imagem verde e VAZIA:
# medido, o `-update-templates` falha com um WRN e devolve rc 0 quando nao alcanca
# o GitHub, e o nuclei so descobre no scan, com "no templates provided".
ARG NUCLEI_TEMPLATES_MIN=2000
# Tag pinada e clonada, sem a API do GitHub (o limite anônimo derrubava o download;
# ver o Dockerfile do orchestrator). Mesma versão nas duas imagens.
ARG NUCLEI_TEMPLATES_VERSION=10.5.4
# Em /opt e legível por todos: o agente roda como UID 1000, que não lê o /root.
RUN set -eux; \
    git clone --quiet --depth 1 --branch "v${NUCLEI_TEMPLATES_VERSION}" \
        https://github.com/projectdiscovery/nuclei-templates.git /opt/nuclei-templates; \
    rm -rf /opt/nuclei-templates/.git; \
    total="$(nuclei -duc -tl -t /opt/nuclei-templates -silent 2>/dev/null | wc -l)"; \
    echo "templates do nuclei: ${total}"; \
    [ "${total}" -ge "${NUCLEI_TEMPLATES_MIN}" ] || { echo "FALHA: so ${total} templates"; exit 1; }; \
    chmod -R a+rX /opt/nuclei-templates

# gvm-tools (cliente Greenbone GMP)
RUN pip install --break-system-packages --ignore-installed --no-cache-dir gvm-tools python-gvm

# Metasploit. Fora da imagem até 03/12/2026, pela regra do CLAUDE.md ("blast radius
# alto, só com aprovação dedicada"). A aprovação veio do Roque nessa data, junto com a
# decisão de pôr o Hermes como agente com poder de atacante dentro deste container: o
# que segura o Metasploit agora é o perímetro do operador (egress só para o escopo),
# não a ausência do binário. `msfconsole --version` prova que ele executa.
RUN apt-get update && apt-get install -y --no-install-recommends metasploit-framework \
    && rm -rf /var/lib/apt/lists/* \
    && msfconsole --version

WORKDIR /workspace

# O agente ofensivo executa comando aqui: nunca como root (Issue #12). Ferramenta que
# exige raw socket (masscan, nmap -sS) falha alto em vez de rodar privilegiada.
RUN useradd --uid 1000 --create-home --shell /bin/bash agente && chown 1000:1000 /workspace

# Hermes Agent (Nous Research, MIT), o agente do operador. Pinado por tag E por commit:
# a tag se move, o commit não. O instalador oficial (`setup-hermes.sh`) baixa o Python
# 3.14 e as dependências com hash conferido pelo `uv.lock` deles; o Python 3.13 do Kali
# não serve (o projeto só suporta 3.14). Instala como o UID 1000, que é quem roda o
# agente: `~/.hermes` e o lançador em `~/.local/bin` ficam com ele. Upgrade só por PR,
# com o placar de efetividade (`scripts/placar_agentes.py`) rodando antes.
ARG HERMES_VERSION=v0.23.6
ARG HERMES_COMMIT=a6d60eda2aa6d0bf59189a79647ca8e35600a141
# O Node que o instalador do Hermes baixa precisa da libatomic.so.1; sem ela o
# setup-hermes.sh tenta `sudo apt-get install libatomic1` como UID 1000, a senha é
# pedida e o build falha com "pm install failed". Instala como root, antes.
RUN apt-get update && apt-get install -y --no-install-recommends libatomic1 \
    && rm -rf /var/lib/apt/lists/*
RUN mkdir -p /opt/hermes && chown 1000:1000 /opt/hermes
USER 1000
ENV HOME=/home/agente
RUN set -eux; \
    git clone --branch "${HERMES_VERSION}" --depth 1 https://github.com/NousResearch/hermes-agent.git /opt/hermes; \
    test "$(git -C /opt/hermes rev-parse HEAD)" = "${HERMES_COMMIT}"; \
    cd /opt/hermes && ./setup-hermes.sh </dev/null; \
    "$HOME/.local/bin/hermes" --version
# Numa execução one-shot (`hermes -z`, o modo do runner) o Hermes limita a delegação a
# `delegation.oneshot_max_children` filhos, 2 por padrão, e RECUSA a delegação inteira
# quando o agente pede mais: em produção, um pedido de três frentes virou zero
# subagentes. Quatro cobre as investigações que o orchestrator pede; o teto de
# profundidade (`max_spawn_depth: 1`) continua o do Hermes.
RUN "$HOME/.local/bin/hermes" config set delegation.oneshot_max_children 4 \
    && test "$("$HOME/.local/bin/hermes" config get delegation.oneshot_max_children)" = 4
USER root
RUN ln -s /home/agente/.local/bin/hermes /usr/local/bin/hermes && hermes --version

# Pequena verificação de bins instalados (diagnóstico)
RUN echo "Installed:" \
    && (nmap --version | head -1) \
    && (nuclei -version 2>&1 | head -1) \
    && (gitleaks version 2>&1 | head -1) \
    && (trufflehog --version 2>&1 | head -1) \
    && (dnstwist --help >/dev/null && echo dnstwist ok) \
    && (trivy --version 2>&1 | head -1) \
    && (msfconsole --version 2>&1 | head -1) \
    && (hermes --version 2>&1 | head -1)

# O diagnóstico acima roda como root com HOME=/home/agente: o msfconsole cria o
# ~/.msf4 (bootsnap_cache e production.log) com dono root, e o agente (UID 1000) não
# consegue escrever lá depois (EACCES). Devolve o diretório ao dono que roda o agente.
RUN chown -R 1000:1000 /home/agente/.msf4

# Runner do Hermes ao vivo (stdlib puro): lança o Hermes, tailha os transcripts dos
# subagentes e serve as linhas cruas ao orchestrator na cai-net, sem porta no host. Só
# sobe quando HERMES_RUNNER_TOKEN está no ambiente (ver o command no compose); sem o
# token o container segue em `sleep infinity` para o `docker exec` do executor atual.
COPY docker/images/kali-toolbox/runner.py /opt/runner.py

USER 1000
