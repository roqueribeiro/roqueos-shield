#!/usr/bin/env bash
# Gate do RoqueShield na esteira Jenkins: os jobs do .github/workflows/ci.yml que rodam num
# agente Linux sem Docker e sem servico, com uv no lugar do pip:
#   lint (ruff), lockfile, docs, diagramas, silencio, typecheck (mypy), testes (pytest com o
#   piso de cobertura) e a tela standalone (idade do lock, build e e2e no Chromium).
# Ficam no Actions o que pede Docker, Postgres, Redis ou scanners baixados (regua, DAST,
# Postgres real, imagens, gitleaks e o semgrep sobre o repo). Mudou o ci.yml, mude aqui.
set -euo pipefail
cd "$(dirname "$0")/.."

echo "== python (uv)"
uv lock --check
uv sync --frozen --extra dev
RUN="uv run --frozen --extra dev"
$RUN ruff check orchestrator tests scripts
$RUN ruff format --check orchestrator tests scripts
$RUN python scripts/check_docs_fresh.py
$RUN python scripts/check_no_artex_copy.py
$RUN python scripts/gen_diagrams.py --check
$RUN python scripts/check_no_silence.py
$RUN mypy orchestrator
# Mesmo piso do job "Tests (pytest)": catraca que so sobe.
$RUN pytest --cov=orchestrator --cov-report=term-missing --cov-fail-under=64 -p no:cacheprovider

echo "== tela standalone"
(
  cd web
  node scripts/idade-do-lock.mjs
  yarn install --frozen-lockfile
  yarn test
  yarn build
  # O agente traz o Chromium do Playwright 1.63.0 (so leitura); o web/ fixa outra versao e
  # baixa a sua numa pasta do usuario do agente.
  if ! node -e "process.exit(require('fs').existsSync(require('playwright-core').chromium.executablePath()) ? 0 : 1)"; then
    export PLAYWRIGHT_BROWSERS_PATH="${HOME}/.cache/ms-playwright"
    yarn playwright install chromium
  fi
)
if [ -d "${HOME}/.cache/ms-playwright" ]; then export PLAYWRIGHT_BROWSERS_PATH="${HOME}/.cache/ms-playwright"; fi
PYTHON="$PWD/.venv/bin/python" scripts/web_e2e.sh
