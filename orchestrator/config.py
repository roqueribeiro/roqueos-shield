"""Application config — pydantic-settings."""

from __future__ import annotations

import json
from pathlib import Path

from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        case_sensitive=False,
        extra="ignore",
    )

    # AI
    LLM_MODEL: str = "anthropic/claude-opus-4-7"
    LLM_FALLBACK_MODEL: str = "anthropic/claude-haiku-4-5-20251001"
    # api_base aplicado quando o LLM_MODEL é OpenAI-compat local (LM Studio, Ollama OpenAI mode).
    # Vazio = não passa api_base, usa o default do provider (Anthropic/OpenAI cloud).
    LLM_API_BASE: str = ""
    # api_key específico para o backend local. LM Studio ignora — qualquer string serve.
    # Se vazio + LLM_API_BASE setado, fallback "lm-studio".
    LLM_API_KEY: str = ""
    # SEC-03: quando o modelo primário é LOCAL (soberania de dados) e falha, o
    # gateway pode cair no LLM_FALLBACK_MODEL cloud, o que manda os findings pro
    # provider externo. Isso fura o isolamento que o modo local existe pra garantir.
    # Default False desde 08/11/2026: num produto para ambiente regulado, quem escolheu
    # modelo local escolheu não mandar dado para fora, e a travessia calada era o
    # padrão de quem não leu esta linha. False faz a triagem falhar em vez de vazar.
    # True volta a permitir, sempre com log de aviso. Só afeta primário local
    # (LLM_API_BASE definido); fallback de nuvem para nuvem não muda.
    ALLOW_CLOUD_FALLBACK: bool = False
    # Modelo do LOOP AGÊNTICO (investigação). Separado do LLM_MODEL de propósito:
    # a triagem em massa pode rodar local barato (soberania), mas o loop com
    # ferramenta exige raciocínio e contexto grande — Qwen 27B q4 com 8-16k satura
    # em poucos turnos. Vazio = usa o LLM_MODEL.
    LLM_INVESTIGATION_MODEL: str = ""
    # Lotes de triagem ao modelo ao mesmo tempo. 0 = automático: 1 para endpoint local
    # (LLM_API_BASE ou ollama/, lm_studio/), 4 para nuvem. Gateway local com vários
    # slots declara o número. Em série, 346 achados passaram do job_timeout do arq.
    AI_TRIAGE_CONCURRENCY: int = Field(default=0, ge=0, le=16)
    # Liga o loop agêntico da investigação (ReAct com ferramenta real no Kali).
    # A coleira (fase/escopo/anti-injeção/dry_run) vale sempre; ver
    # `orchestrator.ai.agentic.executor`. False volta ao parecer de um prompt só.
    AGENT_ENABLED: bool = True
    # Onde o comando do agente roda: "auto" (default: Kali se o container existir,
    # senão in-process), "kali" (isolado) ou "local". O stack que o RoqueShield
    # publica NÃO sobe o kali-toolbox — sem o modo local o agente não rodaria lá.
    # A coleira do executor é idêntica nos dois modos.
    AGENT_EXECUTOR: str = "auto"
    # Executar de verdade (dry_run=false) os comandos que o agente planeja. Desligado por
    # padrão: a coleira do executor é defesa em profundidade (cada rodada de revisão
    # achou mais uma forma de um scanner ler arquivo ou sair do alvo pelo argv), e no
    # container único o comando nasce ao lado dos segredos. Com False, a investigação
    # PLANEJA (dry_run=true) e mostra os comandos; ninguém os executa pela API.
    AGENT_LIVE_EXECUTION: bool = False
    # Runner do Hermes ao vivo: o serviço HTTP fino DENTRO do kali-toolbox, na cai-net,
    # que lança o Hermes, tailha os transcripts dos subagentes e devolve as linhas cruas
    # ao orchestrator (quem parseia, agrega e publica no Redis é o launcher aqui, para o
    # segredo e o Redis não entrarem no container do operador). Vazio = o motor Hermes
    # ao vivo fica desligado e a investigação segue pelo loop da coleira. O token
    # autentica o launcher no runner; sem ele, o runner recusa /lancar e /parar.
    HERMES_RUNNER_URL: str = ""
    HERMES_RUNNER_TOKEN: str = ""
    # Teto de parede de uma investigação do Hermes, em minutos. Com delegação e um
    # modelo local lento, 30 min não bastavam (0.7.21, Juice Shop do lab: 3 subagentes
    # ainda trabalhando quando o teto derrubou tudo sem veredito).
    HERMES_TETO_MINUTOS: int = 60
    # Quantos subagentes do Hermes rodam ao mesmo tempo. Casa com quantos pedidos o
    # modelo atende em paralelo: a DGX Spark atende 2; acima disso o pedido excedente
    # espera na fila do modelo e, atrás do Cloudflare, cai em 524 depois de 100 s.
    HERMES_SUBAGENTES_SIMULTANEOS: int = 2
    # Aliases legados (mantidos por compatibilidade, não usados pelo gateway)
    LLM_LOCAL_BASE_URL: str = "http://ollama:11434/v1"
    LLM_LOCAL_MODEL: str = "ollama/qwen2.5:32b-instruct-q4_K_M"

    ANTHROPIC_API_KEY: str = ""
    OPENAI_API_KEY: str = ""
    OPENROUTER_API_KEY: str = ""

    # DB
    DATABASE_URL: str = "sqlite+aiosqlite:///./data/cai.db"

    # Redis (Fase 2+)
    REDIS_URL: str = "redis://redis:6379/0"
    # Teto por principal e por rota nas que disparam trabalho caro (POST /scans,
    # /exposure/scan, /investigate). 0 desliga.
    RATE_LIMIT_PER_MINUTE: int = 20

    # Scanners
    # Ruleset do Semgrep embarcado na imagem (semgrep-rules, Semgrep Rules License v1.0,
    # ver NOTICE; pinado no Dockerfile). Preferido sobre os packs `p/...` do registry
    # porque funciona SEM egress: num banco a rede é restrita, e sem alcançar o
    # registry o semgrep sai com código 0 e ZERO regras. Aponte para outro caminho se você mantém um
    # ruleset próprio; vazio ou inexistente cai nos packs do registry.
    SEMGREP_RULES_DIR: str = "/opt/semgrep-rules"
    # Quantos semgreps rodam ao mesmo tempo neste processo, somando TODOS os scans. Ele abre
    # um processo por núcleo e é quem mais usa memória: dois juntos num worker de 2 GB
    # faziam o kernel matar um, e a cobertura saía incompleta. Quem espera, espera a vez.
    SEMGREP_MAX_CONCURRENT: int = Field(default=1, ge=1, le=8)
    # Quantos scanners de UM scan rodam ao mesmo tempo. Em série, um scan de REPO
    # somava os cinco (semgrep, gitleaks, trufflehog, trivy, checkov), cada um com teto
    # de 1800 s, contra o job_timeout de 3600 s do arq. 1 volta ao comportamento em
    # série (útil quando a janela acordada com o dono do alvo pede uma ferramenta por
    # vez: ZAP e nuclei em paralelo dobram a carga sobre o alvo).
    SCAN_ADAPTER_CONCURRENCY: int = Field(default=3, ge=1, le=8)
    ZAP_BASE_URL: str = "http://zap:8090"
    ZAP_API_KEY: str = ""
    TRIVY_SERVER_URL: str = "http://trivy:4954"

    # Greenbone (Fase 3, opt-in)
    GREENBONE_HOST: str = ""
    GREENBONE_PORT: int = 9390
    GREENBONE_USERNAME: str = "admin"
    GREENBONE_PASSWORD: str = ""

    # OSINT (Fase 2.5)
    GITHUB_TOKEN: str = ""
    SHODAN_API_KEY: str = ""
    CENSYS_API_ID: str = ""
    CENSYS_API_SECRET: str = ""

    # DefectDojo (Fase 5, opt-in)
    DEFECTDOJO_URL: str = ""
    DEFECTDOJO_API_KEY: str = ""

    # Phoenix tracing (Fase 4, opt-in)
    # Tracing Phoenix é opt-in de verdade: o endpoint tem default, então era ele que
    # "ligava" o tracing em todo boot e logava phoenix.imports_missing sem o extra.
    PHOENIX_ENABLED: bool = False
    PHOENIX_COLLECTOR_ENDPOINT: str = "http://phoenix:6006/v1/traces"

    # API auth (token simples; pentester comercial num engagement)
    # Chave Fernet (base64 urlsafe, 32 bytes) que cifra os segredos guardados pela
    # tela (chave de API de IA). No standalone o primeiro boot gera; vazio = a tela
    # não aceita gravar segredo (o RoqueOS injeta os dele por ambiente).
    SECRETS_KEY: str = ""
    # MCP por HTTP (`/mcp`): liga as ferramentas que AGEM (disparar scan). Desligado,
    # o agente só lê. Disparar scan contra terceiro tem peso legal.
    MCP_ALLOW_ACTIONS: bool = False
    # Pasta de dados do standalone (segredos gerados, SQLite, cache do trivy).
    DATA_DIR: Path = Path("./data")
    # Evidência (Frente C). Default: o corpo guardado é REDIGIDO pelo scrubber + o
    # sha256 do original fica no registro. True guarda o original CIFRADO (Fernet/
    # SECRETS_KEY) em vez do redigido — opção de engajamento, exige SECRETS_KEY.
    EVIDENCE_ENCRYPT_ORIGINAL: bool = False
    # Retenção de evidência em dias; 0 = guarda para sempre. O expurgo apaga o CORPO
    # (o blob em disco), mantém o hash e o registro, e é auditado (`evidence.purge`).
    EVIDENCE_RETENTION_DAYS: int = 0
    # Código enviado para scan (`POST /code/{projeto}/uploads`, `roqueshield scan code`).
    # Tetos do tarball: comprimido (lido do corpo da requisição), descomprimido e número
    # de arquivos (bomba de compressão). O envio que não foi escaneado é apagado depois
    # de CODE_UPLOAD_TTL_HOURS; o que foi escaneado é apagado quando o scan termina.
    CODE_UPLOAD_MAX_MB: int = 100
    CODE_UPLOAD_MAX_EXTRACTED_MB: int = 1024
    CODE_UPLOAD_MAX_FILES: int = 50000
    CODE_UPLOAD_TTL_HOURS: int = 24
    # Aprovação humana por comando (Frente E, modo `ask`). Tempo até uma pendência
    # expirar — e expirar NEGA (fecha fechado), nunca libera.
    APPROVAL_TIMEOUT_SECONDS: int = 3600
    # Quatro olhos: quem propôs o comando não aprova o próprio. Ligado por padrão.
    APPROVAL_FOUR_EYES: bool = True
    # Placeholder de exemplo, não credencial: o boot recusa subir com ele (SEC-01 abaixo).
    APP_TOKEN: str = "dev-changeme"  # noqa: S105
    # SEC-01: o APP_TOKEN mapeia para um principal de serviço ADMIN e é a chave de
    # sessão no fallback. Subir com o token de exemplo entrega admin a quem lê o
    # repo. O boot recusa isso (ver `insecure_boot_errors`); em dev local, para usar
    # o token de exemplo de propósito, setar ALLOW_INSECURE_APP_TOKEN=true.
    ALLOW_INSECURE_APP_TOKEN: bool = False
    # SEC-07: a trilha de auditoria só é imutável no Postgres COM as migrations
    # aplicadas (o trigger append-only da 0004 é PG-only). No default SQLite, o
    # audit_log é editável. True recusa subir sem trilha imutável (prod regulado).
    REQUIRE_IMMUTABLE_AUDIT: bool = False

    # Compliance gates — defaults seguros (lab-only).
    # Em prod regulado: LAB_ONLY=true + TARGET_ALLOWLIST=[escopo escrito do engagement]
    # + REQUIRE_AUTH_REF=true (forca operador a referenciar ticket/aprovacao no scan).
    LAB_ONLY: bool = True
    # Armazenado como string (CSV ou JSON-array); acessar via `.target_allowlist`.
    # Aceita: "juice-shop,dvwa,10.0.0.0/8" OU ["juice-shop","dvwa","10.0.0.0/8"]
    TARGET_ALLOWLIST: str = ""
    REQUIRE_AUTH_REF: bool = False

    # OIDC / SSO (Fase 6). Quando OIDC_ISSUER + CLIENT_ID + CLIENT_SECRET estão
    # setados, o login via IdP (Entra ID / Keycloak / Okta) é habilitado.
    OIDC_ISSUER: str = ""
    OIDC_CLIENT_ID: str = ""
    OIDC_CLIENT_SECRET: str = ""
    OIDC_REDIRECT_URI: str = ""
    # Papel atribuído a um usuário recém-provisionado pelo SSO (fail-closed: viewer).
    OIDC_DEFAULT_ROLE: str = "viewer"
    # Chave HMAC pra assinar a sessão (JWT HS256). Vazio → cai no APP_TOKEN.
    SESSION_SECRET: str = ""
    SESSION_TTL_HOURS: int = 12
    # Código de primeiro uso da tela standalone: o POST /setup só cria o primeiro admin
    # com ele (ou com o APP_TOKEN). O container gera em $DATA_DIR/secrets/SETUP_CODE.
    SETUP_CODE: str = ""
    # Força o atributo Secure no cookie de sessão. Use atrás de proxy TLS quando o
    # uvicorn não confia no X-Forwarded-Proto (ver FORWARDED_ALLOW_IPS).
    COOKIE_SECURE: bool = False

    # Logging
    LOG_LEVEL: str = "INFO"
    LOG_FORMAT: str = "json"

    # Reports
    REPORTS_DIR: Path = Path("./reports")

    @property
    def target_allowlist(self) -> list[str]:
        """Parseia TARGET_ALLOWLIST de string pra list. Aceita CSV ou JSON array.

        Ambos validos:
            TARGET_ALLOWLIST=juice-shop,dvwa,10.0.0.0/8
            TARGET_ALLOWLIST=["juice-shop","dvwa","10.0.0.0/8"]
        """
        raw = self.TARGET_ALLOWLIST.strip()
        if not raw:
            return []
        if raw.startswith("[") and raw.endswith("]"):
            parsed = json.loads(raw)
            if not isinstance(parsed, list):
                raise ValueError("TARGET_ALLOWLIST JSON deve ser array")
            return [str(x) for x in parsed]
        return [x.strip() for x in raw.split(",") if x.strip()]


# Tokens de exemplo que NÃO podem valer num deploy real (SEC-01).
_INSECURE_APP_TOKENS: frozenset[str] = frozenset(
    {"", "dev-changeme", "dev-changeme-with-strong-random", "changeme", "change-me"}
)


def insecure_boot_errors(s: Settings) -> list[str]:
    """Retorna a lista de problemas de segurança que impedem um boot seguro.

    Hoje cobre o APP_TOKEN de exemplo (SEC-01). Vazio no fim para um boot seguro.
    O guard é aplicado no lifespan (`orchestrator.main`); `ALLOW_INSECURE_APP_TOKEN`
    é o escape explícito para dev local.
    """
    errors: list[str] = []
    # O escape vale só para o que ele nomeia: o token de exemplo. Antes ele saía da função
    # inteira, e com ele ligado o REQUIRE_IMMUTABLE_AUDIT=true sobre SQLite também
    # passava calado (a trilha editável num boot que pediu trilha imutável).
    if not s.ALLOW_INSECURE_APP_TOKEN and s.APP_TOKEN.strip().lower() in _INSECURE_APP_TOKENS:
        errors.append(
            "APP_TOKEN está com um valor de exemplo/vazio — ele concede ADMIN de serviço. "
            "Defina um APP_TOKEN forte (ex.: `openssl rand -hex 32`) ou, só em dev local, "
            "ALLOW_INSECURE_APP_TOKEN=true."
        )
    if s.EVIDENCE_ENCRYPT_ORIGINAL and not s.SECRETS_KEY.strip():
        errors.append(
            "EVIDENCE_ENCRYPT_ORIGINAL=true sem SECRETS_KEY: toda captura de evidência "
            "falharia e os achados ficariam sem prova. Defina SECRETS_KEY (Fernet) ou "
            "desligue o modo cifrado."
        )
    if s.REQUIRE_IMMUTABLE_AUDIT and audit_is_mutable(s):
        errors.append(
            "REQUIRE_IMMUTABLE_AUDIT=true mas o banco é SQLite — o trigger append-only "
            "do audit_log é Postgres-only, então a trilha seria editável. Use Postgres "
            "com `alembic upgrade head`."
        )
    return errors


def audit_is_mutable(s: Settings) -> bool:
    """True quando a trilha de auditoria NÃO tem garantia de imutabilidade.

    O trigger `audit_log_no_update` (migration 0004) existe só no Postgres. Em
    SQLite — o default — o audit_log é uma tabela comum e pode ser editada.
    """
    return s.DATABASE_URL.startswith("sqlite")


settings = Settings()
