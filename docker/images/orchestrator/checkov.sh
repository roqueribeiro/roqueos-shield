#!/bin/sh
# Checkov 3.3.15 depende de cloudsplaining 0.7 e policy-sentry 0.13.
# Enquanto essa série exigir orjson vulnerável, usar json.loads nas duas leituras.
# Remover o patch quando o Checkov aceitar uma cadeia corrigida.
set -eu
python_bin="${1:?informe o Python do ambiente isolado}"
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
"$python_bin" - "$work" <<'PY'
import hashlib
import pathlib
import sys
import tarfile
import urllib.request

root = pathlib.Path(sys.argv[1])
archive = root / "policy_sentry-0.13.2.tar.gz"
url = "https://files.pythonhosted.org/packages/a4/05/75e8953eb5fa564e45fc5afc61696d38ce779169309ca270224561926fa8/policy_sentry-0.13.2.tar.gz"
with urllib.request.urlopen(url, timeout=60) as response:
    archive.write_bytes(response.read())
if hashlib.sha256(archive.read_bytes()).hexdigest() != "db2b39f92989077f83fc4dd1d064e3ff20b69cfed82168ebdc060e7dce292e77":
    sys.exit("SHA256 inesperado de policy-sentry")
with tarfile.open(archive) as tar:
    tar.extractall(root, filter="data")
src = root / "policy_sentry-0.13.2"
for filename in ("setup.py", "policy_sentry/shared/iam_data.py", "policy_sentry/util/policy_files.py"):
    file = src / filename
    data = file.read_text()
    if filename == "setup.py":
        patched = data.replace('    "orjson",\n', "")
    else:
        patched = data.replace("import orjson", "import json").replace("orjson.loads(", "json.loads(")
    if data == patched or "orjson" in patched:
        sys.exit(f"patch incompatível em {filename}")
    file.write_text(patched)
PY
"$python_bin" -m pip install --no-cache-dir --quiet "$work/policy_sentry-0.13.2" "checkov==3.3.15"
"$python_bin" -m pip check
"$python_bin" - <<'PY'
from importlib.util import find_spec
from policy_sentry.shared.iam_data import get_iam_definition_schema_version
from policy_sentry.util.policy_files import get_actions_from_json_policy_file
import tempfile
import pathlib
import sys

if find_spec("orjson") is not None or not get_iam_definition_schema_version():
    sys.exit("ambiente do Checkov inválido")
with tempfile.TemporaryDirectory() as tmp:
    p = pathlib.Path(tmp) / "policy.json"
    p.write_text('{"Statement":[{"Effect":"Allow","Action":["s3:GetObject"],"Resource":"*"}]}')
    if "s3:GetObject" not in get_actions_from_json_policy_file(p):
        sys.exit("falha ao ler política de teste")
PY
