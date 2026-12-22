#!/bin/sh
# Compila um scanner em Go do tag oficial, com o commit conferido e as dependências
# vulneráveis subidas. Uso (estágio go-scanners do Dockerfile):
#   compila-go <dono/repo> <versao> <commit> <pacote> [ldflags] [modulo@versao ...]
set -eu
REPO=$1 VERSAO=$2 COMMIT=$3 PACOTE=$4
LD=${5:-}
if [ "$#" -ge 5 ]; then shift 5; else shift 4; fi
NOME=${REPO#*/}
git -c advice.detachedHead=false clone -q --depth 1 --branch "v${VERSAO}" "https://github.com/${REPO}.git" "/src/${NOME}"
cd "/src/${NOME}"
if [ "$(git rev-parse HEAD)" != "${COMMIT}" ]; then
  echo "a tag v${VERSAO} de ${REPO} não aponta mais para ${COMMIT}" >&2
  exit 1
fi
# shellcheck disable=SC2086  # DEPS é uma lista de módulos separada por espaço
go get ${DEPS} "$@"
go mod tidy
# Sem -p, o Go abre um compilador por CPU: com 18 CPUs e 8 GB, falta memória no Trivy.
CGO_ENABLED=0 GOOS=linux GOARCH="${TARGETARCH:-amd64}" \
  go build -p "${GO_PARALELO:-4}" -trimpath -ldflags "-s -w ${LD}" -o "/out/${NOME}" "${PACOTE}"
rm -rf "/src/${NOME}"
