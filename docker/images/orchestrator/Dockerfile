# CAI orchestrator — comprehensive image.
#
# Bundles the heavy scanner CLIs (nuclei / gitleaks / trufflehog / trivy) + Python
# scanners (dnstwist / checkov / semgrep) + o ruleset OFFLINE do semgrep, na
# imagem do orchestrator+worker, para que os
# adapters run them as in-process subprocesses (no docker.sock, no kali-toolbox
# sidecar for the core scan set). This is the image RoqueOS (RoqueShield)
# publishes + runs as a single shared stack.
#
# amd64-first (the binaries below pull linux_amd64 releases — the RoqueOS demo is
# amd64). For arm64, swap the *_amd64 / _x64 release assets for their arm64
# equivalents.

# ---- nuclei, compilado do fonte da release oficial ---------------------------
# Em 07/12/2026 a última release do nuclei (3.11.1) saía com go-jose 4.1.4
# (CVE-2026-116587) e x/net 0.56 (CVE-2026-78661), os dois corrigidos upstream, e com
# a stdlib do Go anterior à 1.27.4 (CVE-2026-97054). Sem release corrigida, o binário
# é compilado aqui do MESMO tag oficial, só com essas duas dependências subidas e o
# Go atual. Cross-compile no BUILDPLATFORM (sem emulação). Quando sair um nuclei com
# as versões corrigidas, voltar ao download do binário oficial e apagar este estágio.
FROM --platform=$BUILDPLATFORM golang:1.27.4-bookworm AS nuclei-build
ARG TARGETARCH
ARG NUCLEI_VERSION=3.11.1
# Tag do git pode ser movida; o commit não. O build morre se a tag deixar de apontar
# para o commit conferido em 07/12/2026.
ARG NUCLEI_COMMIT=a8c88feb4a1c8e961b7902534ce3af97e9d524a4
RUN git clone --depth 1 --branch "v${NUCLEI_VERSION}" https://github.com/projectdiscovery/nuclei.git /src \
    && test "$(git -C /src rev-parse HEAD)" = "${NUCLEI_COMMIT}"
WORKDIR /src
RUN go get github.com/go-jose/go-jose/v4@v4.1.6 golang.org/x/net@v0.62.0 \
    && go mod tidy \
    && CGO_ENABLED=0 GOOS=linux GOARCH="${TARGETARCH:-amd64}" \
       go build -trimpath -ldflags "-s -w" -o /out/nuclei ./cmd/nuclei

# ---- scanner CLIs (download once, copy into the final image) ----------------
FROM debian:bookworm-slim AS tools
# TARGETARCH vem do buildx: `amd64` ou `arm64`. Ate 2026-08-29 as quatro URLs
# abaixo eram amd64 fixo, entao a imagem so existia para amd64 — e a stack do
# RoqueShield NAO subia num Mac Apple Silicon nem num servidor ARM, com um
# "no matching manifest for linux/arm64/v8" que nao diz nada sobre a causa.
# Cada projeto nomeia o asset de um jeito, e por isso os tres mapas: o gitleaks
# chama o amd64 de `x64`, e o trivy usa `Linux-64bit`/`Linux-ARM64`.
ARG TARGETARCH
ARG NUCLEI_VERSION=3.11.1
ARG GITLEAKS_VERSION=8.30.1
ARG TRUFFLEHOG_VERSION=3.99.2
# 0.58.1 nao baixa mais: o asset trivy_0.58.1_Linux-64bit.tar.gz devolve 404, e o
# mesmo vale para 0.58.2, 0.59.1 e 0.60.0 -- a aquasecurity podou os binarios das
# releases antigas. Medido em 2026-08-29: das cinco versoes testadas so a atual
# responde 200. Um pin de release do GitHub nao e imutavel como um digest de
# imagem; se este 404 voltar, e subir a versao de novo, nao vendorizar o binario.
ARG TRIVY_VERSION=0.76.2
RUN apt-get update && apt-get install -y --no-install-recommends curl ca-certificates unzip \
    && rm -rf /var/lib/apt/lists/*
WORKDIR /tools
COPY --from=nuclei-build /out/nuclei /usr/local/bin/nuclei
RUN set -eux; \
    ARCH="${TARGETARCH:-amd64}"; \
    case "$ARCH" in \
      amd64) GL_ARCH=x64;   TV_ARCH=Linux-64bit ;; \
      arm64) GL_ARCH=arm64; TV_ARCH=Linux-ARM64 ;; \
      *) echo "arquitetura sem binario publicado: $ARCH" >&2; exit 1 ;; \
    esac; \
    curl -fsSL "https://github.com/gitleaks/gitleaks/releases/download/v${GITLEAKS_VERSION}/gitleaks_${GITLEAKS_VERSION}_linux_${GL_ARCH}.tar.gz" | tar -xz -C /usr/local/bin gitleaks; \
    curl -fsSL "https://github.com/trufflesecurity/trufflehog/releases/download/v${TRUFFLEHOG_VERSION}/trufflehog_${TRUFFLEHOG_VERSION}_linux_${ARCH}.tar.gz" | tar -xz -C /usr/local/bin trufflehog; \
    curl -fsSL "https://github.com/aquasecurity/trivy/releases/download/v${TRIVY_VERSION}/trivy_${TRIVY_VERSION}_${TV_ARCH}.tar.gz" | tar -xz -C /usr/local/bin trivy; \
    chmod +x /usr/local/bin/nuclei /usr/local/bin/gitleaks /usr/local/bin/trufflehog /usr/local/bin/trivy; \
    # Binario da arquitetura errada so falha quando alguem roda um scan, e ai o
    # adapter vira scanners_skipped sem ninguem entender por que. Conferir aqui.
    for b in nuclei gitleaks trufflehog trivy; do "$b" --version >/dev/null 2>&1 || "$b" -version >/dev/null 2>&1 || { echo "$b nao executa em $ARCH" >&2; exit 1; }; done

# subfinder + httpx (ProjectDiscovery), para o subdomain_takeover do perfil Exposicao.
# Ate a 0.7.23 so existiam no kali-toolbox, e todo OSINT pulava o vetor com
# "subfinder/httpx/nuclei ausentes". Vao para /opt/projectdiscovery/bin, e nao para
# /usr/local/bin, porque o pacote Python `httpx` (dependencia do app) instala um script
# /usr/local/bin/httpx que sobrescreveria este; o PATH da imagem final poe este
# diretorio na frente. Checksum conferido contra o arquivo da propria release.
ARG SUBFINDER_VERSION=2.17.0
ARG HTTPX_VERSION=1.12.0
RUN set -eux; \
    ARCH="${TARGETARCH:-amd64}"; \
    mkdir -p /opt/projectdiscovery/bin; cd /tmp; \
    for pd in "subfinder:${SUBFINDER_VERSION}" "httpx:${HTTPX_VERSION}"; do \
      n="${pd%%:*}"; v="${pd##*:}"; z="${n}_${v}_linux_${ARCH}.zip"; \
      base="https://github.com/projectdiscovery/$n/releases/download/v$v"; \
      curl -fsSL -o "$z" "$base/$z"; \
      curl -fsSL -o sums.txt "$base/${n}_${v}_checksums.txt"; \
      grep " $z\$" sums.txt | sha256sum -c -; \
      unzip -o "$z" "$n" -d /opt/projectdiscovery/bin; rm -f "$z" sums.txt; \
      chmod +x "/opt/projectdiscovery/bin/$n"; \
      "/opt/projectdiscovery/bin/$n" -version >/dev/null 2>&1 || { echo "$n nao executa em $ARCH" >&2; exit 1; }; \
    done

# ---- ruleset do Semgrep, embarcado e validado no build ----------------------
# O mesmo script do job regua-deteccao do CI (scripts/semgrep_ruleset.sh): o pin, as
# linguagens, a poda do que não é segurança e o --validate de cada diretório moram lá,
# para a régua do CI medir exatamente o ruleset que esta imagem roda.
FROM python:3.13-slim AS rules
RUN apt-get update && apt-get install -y --no-install-recommends git ca-certificates \
    && rm -rf /var/lib/apt/lists/*
# Teto no semgrep: a 1.188.0 (02/12/2026) removeu o `--validate` do semgrep-core, que o
# semgrep_ruleset.sh usa como gate de cada diretório de regras, e o build morria com
# "semgrep-core: unknown option '--validate'". Sem teto, qualquer build sem cache (CI
# incluído) pegava a release nova e quebrava. Fica `<1.188` até o script trocar o gate.
RUN pip install --no-cache-dir "semgrep>=1.100.0,<1.188"
COPY scripts/semgrep_ruleset.sh /usr/local/bin/semgrep_ruleset.sh
RUN sh /usr/local/bin/semgrep_ruleset.sh /opt/semgrep-rules

# ---- templates do nuclei, embarcados e CONFERIDOS no build ------------------
# Mesma logica do ruleset do semgrep, e pela mesma razao: o binario do nuclei era
# instalado e os TEMPLATES nunca. Sem eles o nuclei sai com
# "[FTL] Could not run nuclei: no templates provided for scan" e rc 1 -- o adapter e
# honesto (vira scanners_skipped), mas o nuclei NAO FUNCIONA em 100% dos scans
# "web" e "full", que sao justamente os que a UI promete com nuclei.
#
# Medido, e e por isso que existe o `-tl` abaixo: `nuclei -update-templates` falha
# com um WRN e devolve **rc 0** quando nao alcanca o GitHub. Um `RUN` ingenuo
# geraria imagem verde e vazia -- o mesmo silencio, agora no build. O gate conta os
# templates e reprova se vierem menos que o piso.
FROM debian:bookworm-slim AS nuclei-templates
ARG TARGETARCH
ARG NUCLEI_VERSION=3.11.1
ARG NUCLEI_TEMPLATES_MIN=2000
# Versão dos templates pinada pela tag do repositório. O `-update-templates` pergunta ao
# `api.github.com` qual é a "latest", sem token: no runner compartilhado do CI o limite
# anônimo estoura e o download falha calado (2 templates em vez de ~14 mil, medido em
# 10/12/2026). Clonar a tag não passa pela API e deixa o build reproduzível.
ARG NUCLEI_TEMPLATES_VERSION=10.5.4
RUN apt-get update && apt-get install -y --no-install-recommends curl ca-certificates unzip git \
    && rm -rf /var/lib/apt/lists/*
RUN set -eux; \
    curl -fsSL -o /tmp/nuclei.zip "https://github.com/projectdiscovery/nuclei/releases/download/v${NUCLEI_VERSION}/nuclei_${NUCLEI_VERSION}_linux_${TARGETARCH:-amd64}.zip" \
    && unzip -o /tmp/nuclei.zip nuclei -d /usr/local/bin && rm /tmp/nuclei.zip \
    && chmod +x /usr/local/bin/nuclei
# `-templates-directory` NAO EXISTE no nuclei v3 e o build morria aqui com
# "flag provided but not defined". O flag certo e `-ud/-update-template-dir`
# para baixar, e `-t <dir>` para listar. Medido em 2026-08-29, na primeira vez
# que a imagem foi buildada inteira -- ate entao os estagios tinham sido
# rodados um a um, e este erro so aparece no `docker build` completo.
RUN set -eux; \
    git clone --quiet --depth 1 --branch "v${NUCLEI_TEMPLATES_VERSION}" \
        https://github.com/projectdiscovery/nuclei-templates.git /opt/nuclei-templates; \
    rm -rf /opt/nuclei-templates/.git; \
    total="$(nuclei -duc -tl -t /opt/nuclei-templates -silent 2>/dev/null | wc -l)"; \
    echo "templates do nuclei: ${total}"; \
    if [ "${total}" -lt "${NUCLEI_TEMPLATES_MIN}" ]; then \
        echo "FALHA: so ${total} templates (piso ${NUCLEI_TEMPLATES_MIN}). O download" \
             "falhou em silencio -- o nuclei sairia sem verificar nada."; \
        exit 1; \
    fi; \
    echo "${total}" > /opt/nuclei-templates/TEMPLATE_COUNT; \
    # O antigo `-update-templates` criava as pastas com 0700. O build contava os templates como
    # root e passava, mas o worker roda como UID 1000 e não lia nenhuma: o nuclei saía
    # com "no templates provided" em todo scan desde a 0.4 (medido em 06/11/2026).
    chmod -R a+rX /opt/nuclei-templates

# ---- orchestrator -----------------------------------------------------------
FROM python:3.13-slim AS base

# nmap (port scan) — runs in-process. The heavier CLIs are copied from `tools`.
# `apt-get upgrade` pulls the base image's security fixes (e.g. zlib1g deb13u1,
# CVE-2026-76844 / CVE-2026-85091): python:3.13-slim lags the Debian security feed,
# and Trivy fails the release on a HIGH with a fix available.
RUN apt-get update && apt-get upgrade -y && apt-get install -y --no-install-recommends \
        nmap \
        ca-certificates \
        curl \
        git \
    && rm -rf /var/lib/apt/lists/*

# Scanner CLIs bundled (nuclei / gitleaks / trufflehog / trivy).
# O trivy FALTAVA: o adapter chama o binário local (com --server apontando pro
# container), então sem ele o health() falhava e o scan era pulado EM SILÊNCIO — um
# scan de IMAGE não rodava nada e o relatório continuava listando "trivy".
COPY --from=tools /usr/local/bin/nuclei /usr/local/bin/gitleaks /usr/local/bin/trufflehog /usr/local/bin/trivy /usr/local/bin/
COPY --from=tools /opt/projectdiscovery/bin /opt/projectdiscovery/bin
ENV PATH="/opt/projectdiscovery/bin:${PATH}"

# Ruleset do Semgrep offline (~24MB). Sem ele o SAST -- o UNICO scanner que le o
# codigo -- depende do registry, e some justamente na rede restrita que e o
# ambiente-alvo deste projeto. O adapter escolhe por extensao do checkout quais
# diretorios carregar (repo Python nao paga o parsing das regras de Kotlin).
COPY --from=rules /opt/semgrep-rules /opt/semgrep-rules
ENV SEMGREP_RULES_DIR=/opt/semgrep-rules

# Templates do nuclei, offline. Sem eles o nuclei nao roda -- e ele e metade do que
# os profiles "web" e "full" prometem na tela do RoqueShield.
COPY --from=nuclei-templates /opt/nuclei-templates /opt/nuclei-templates
ENV NUCLEI_TEMPLATES_DIR=/opt/nuclei-templates

# uv para instalação rápida
COPY --from=ghcr.io/astral-sh/uv:0.12.7 /uv /usr/local/bin/uv

WORKDIR /app

# Cost map do litellm embarcado: sem DNS de saída o download do GitHub travava
# cada job no timeout. O gateway também define isto antes do import.
ENV LITELLM_LOCAL_MODEL_COST_MAP=True

# instala dependências primeiro (camada cacheável) — EXATAMENTE as do uv.lock.
#
# Até 23/10/2026 esta linha instalava pacotes por NOME, sem versão nem lock: a imagem
# levava o que o PyPI tivesse no dia do build (inclusive python-jose e python-libnmap,
# já fora do projeto), e a varredura do uv.lock não descrevia a imagem publicada.
# Agora o lock decide, com hash; só os scanners que rodam como subprocesso e não são
# dependência do app (dnstwist, semgrep) vêm à parte, com pin e com o lock como
# constraint, para não mexerem no que ele fixou.
COPY pyproject.toml uv.lock /app/
RUN uv export --frozen --no-dev --no-emit-project -o /tmp/requirements.txt \
    && uv pip install --system --no-cache-dir -r /tmp/requirements.txt \
    && uv pip install --system --no-cache-dir -c /tmp/requirements.txt \
        dnstwist==20250130 ppdeep==20260221 dnspython==2.9.2 semgrep==1.182.1 \
    # O semgrep fixa mcp==1.29.0 em todas as versões até a 1.186.0 (18/11/2026), e a
    # 1.29.0 tem a CVE-2026-115563 (o cliente OAuth do SDK podia mandar credencial para
    # outro servidor), corrigida na 1.30.0. O semgrep só usa o mcp no subcomando
    # `semgrep mcp`, que o RoqueShield nunca chama: medido com a 1.30.0 na imagem, o
    # scan roda igual (achado plantado achado, zero erro). Tirar quando o semgrep subir
    # o pin.
    && uv pip install --system --no-cache-dir "mcp==1.30.0" \
    # litellm < 1.106: a partir da 1.106 o litellm importa `mcp.types.CacheableResult`
    # (no handler de MCP), símbolo que só existe no mcp 2.x — e esta imagem está presa
    # no mcp 1.x pelo semgrep (acima). Com litellm 1.108 + mcp 1.30 a PRIMEIRA chamada
    # do loop agêntico com ferramenta estourava APIConnectionError, e a investigação
    # caía num parecer vazio devolvido como 200 (o buraco que o cai_expert.py e o
    # test_investigacao_nao_mente.py agora fecham). O `import litellm` sozinho não
    # dispara o import, então o build e o CI passavam: só o loop ao vivo quebrava.
    # Tirar junto com o pin do mcp quando o semgrep subir para mcp 2.x.
    # O override do filelock: o litellm < 1.106 declara filelock < 4, e sem isto o
    # downgrade puxava o filelock de volta para a 3.32.7 (CVE-2026-112940, corrigido na
    # 4.2.1), desfazendo o que o lock fixou. O filelock 4 não tem quebra de API que o
    # litellm use (a 4.0 só acrescenta no SoftReadWriteLock); medido em 07/12/2026: o
    # litellm 1.105.7 importa e o semgrep roda com o filelock 4.3.3.
    && grep -i '^filelock==' /tmp/requirements.txt | cut -d' ' -f1 > /tmp/override.txt \
    && test -s /tmp/override.txt \
    && uv pip install --system --no-cache-dir "litellm<1.106" --override /tmp/override.txt \
    && python -c "import filelock, litellm; assert int(filelock.__version__.split('.')[0]) >= 4, filelock.__version__" \
    && rm /tmp/requirements.txt /tmp/override.txt
# checkov (IaC) sai do ambiente do app e vai para um venv proprio.
#
# POR QUE, medido em 2026-08-29 na imagem publicada: `checkov` sem pin resolvia
# para 3.0.34, e 3.0.34 NAO IMPORTA MAIS —
#   ImportError: cannot import name 'sha1sum' from 'cyclonedx.model'
# O resolvedor escolhia essa versao velha de proposito: checkov 3.3.15 exige
# importlib-metadata<8 e o litellm exige >=8. Nao existe versao de checkov que
# satisfaca os dois; forcar 3.3.15 no mesmo ambiente quebra a triagem por LLM.
#
# O adapter chama checkov como SUBPROCESSO (shutil.which("checkov")), entao ele
# nao precisa dividir a arvore de dependencias com o app. Venv proprio resolve o
# conflito inteiro, e o binario continua no PATH.
#
# O health() do adapter pegou isso e reportou como cobertura incompleta em vez de
# zero achados — o contrato do silencio funcionando. Mas vetor de IaC nao
# verificado num repo cheio de Dockerfile e compose e um buraco de verdade.
RUN set -eux; \
    python -m venv /opt/checkov-venv; \
    /opt/checkov-venv/bin/pip install --no-cache-dir --quiet "checkov==3.3.15"; \
    ln -sf /opt/checkov-venv/bin/checkov /usr/local/bin/checkov; \
    # Instalado nao e o mesmo que executa: 3.0.34 tambem "instalava".
    checkov --version; \
    python -c "import litellm; print('litellm intacto')"

# Os vetores do perfil Exposicao (OSINT) conferidos no build. Ate a 0.7.23 a imagem
# passava aqui e todo scan de Exposicao falhava em 5 s: o dnstwist sem o ppdeep sai
# com codigo 2 na primeira flag de hash; sem o dnspython ele resolve so o registro A e
# perde o MX, que decide a severidade no adapter; e o httpx que o PATH achava seria o script
# do pacote Python, nao o da ProjectDiscovery.
RUN set -eux; \
    python -c "import ppdeep, dns.resolver"; \
    dnstwist --help >/dev/null; \
    test "$(command -v httpx)" = /opt/projectdiscovery/bin/httpx; \
    test "$(command -v subfinder)" = /opt/projectdiscovery/bin/subfinder; \
    for b in subfinder httpx nuclei; do "$b" -version >/dev/null 2>&1; done

COPY orchestrator /app/orchestrator
COPY alembic.ini /app/

ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1

# Não-root (Issue #12). API e worker rodam como `roqueos` (UID 1000); /app/reports e
# /app/data nascem dele, e volume nomeado novo herda esse dono no primeiro mount.
# Volume antigo, com arquivo de root, o roqueos-server corrige uma vez antes do
# redeploy. O nmap sem root faz connect scan (-sT), que dispensa raw socket.
# O pip sai da imagem final: o app instala com uv no build e não usa pip em execução, e
# o pip 26.2.2 vendoriza msgpack 1.1.2 e setuptools 70.3.0 (HIGH no Trivy).
RUN python -m pip uninstall -y pip && /opt/checkov-venv/bin/python -m pip uninstall -y pip
RUN useradd --uid 1000 --create-home --shell /usr/sbin/nologin roqueos \
    && mkdir -p /app/reports /app/data \
    && chown -R 1000:1000 /app
USER 1000
# A conta que vale é a do usuário que roda o scan, não a do build. Abaixo do piso, o
# build falha aqui, em vez de o nuclei sair "sem template" em produção.
ARG NUCLEI_TEMPLATES_MIN=2000
RUN set -eu; \
    total="$(nuclei -duc -tl -t /opt/nuclei-templates -silent 2>/dev/null | wc -l)"; \
    echo "templates do nuclei visíveis para o UID 1000: ${total}"; \
    if [ "${total}" -lt "${NUCLEI_TEMPLATES_MIN}" ]; then \
        echo "FALHA: o worker (UID 1000) enxerga só ${total} templates. Permissão de /opt/nuclei-templates?"; \
        exit 1; \
    fi

EXPOSE 8080

ENTRYPOINT ["python", "-m", "orchestrator.cli"]
CMD ["--help"]
