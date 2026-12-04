#!/usr/bin/env bash
#
# Registra o Rosetta do Colima no binfmt com a flag P (preserve argv0). Idempotente:
# se a flag já está lá, não mexe em nada.
#
# Por quê: o Colima (vmType vz, rosetta: true) registra o Rosetta com as flags OCF. Sem
# o P, o kernel troca o argv[0] do processo amd64 pelo caminho do binário, e o
# semgrep-core, que escolhe o modo pelo argv[0], cai no parser errado e morre com
# "semgrep-core: unknown option '--validate'". O build da imagem amd64 quebra no
# `semgrep_ruleset.sh`. O registro vive no kernel da VM, então some a cada restart do
# Colima: o `release-docker.sh` chama este script antes do build quando BUILDER=colima.
#
# Uso: scripts/colima-rosetta-argv0.sh
set -euo pipefail

if ! command -v colima >/dev/null 2>&1; then
  echo "ERRO: colima não encontrado; este script é para o Mac com Colima." >&2
  exit 1
fi

ARQ=/proc/sys/fs/binfmt_misc/rosetta
flags() { colima ssh -- sh -c "sed -n 's/^flags: //p' ${ARQ} 2>/dev/null" || true; }

ANTES=$(flags)
if [ -z "${ANTES}" ]; then
  echo "ERRO: o Rosetta não está registrado no binfmt da VM (rosetta: true no colima.yaml?)." >&2
  exit 1
fi
case "${ANTES}" in
  *P*) echo "rosetta já com a flag P (flags: ${ANTES})"; exit 0 ;;
esac

# Mesmo magic e mask que o Colima registra (ELF x86-64), agora com POCF.
colima ssh -- sudo sh -c "echo -1 > ${ARQ}; printf '%s' ':rosetta:M::\\x7f\\x45\\x4c\\x46\\x02\\x01\\x01\\x00\\x00\\x00\\x00\\x00\\x00\\x00\\x00\\x00\\x02\\x00\\x3e\\x00:\\xff\\xff\\xff\\xff\\xff\\xfe\\xfe\\x00\\xff\\xff\\xff\\xff\\xff\\xff\\xff\\xff\\xfe\\xff\\xff\\xff:/mnt/lima-rosetta/rosetta:POCF' > /proc/sys/fs/binfmt_misc/register"

DEPOIS=$(flags)
case "${DEPOIS}" in
  *P*) echo "rosetta registrado de novo: flags ${ANTES} -> ${DEPOIS}" ;;
  *) echo "ERRO: o registro não pegou (flags: '${DEPOIS:-ausente}')." >&2; exit 1 ;;
esac
