"""O caminho fornecido ao Ruff é sempre um operando, inclusive em caminhos relativos."""

from __future__ import annotations

import io
import json
import runpy
import sys
from pathlib import Path
from unittest.mock import patch

import pytest


def test_caminho_do_formatador_nao_e_opcao(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    hook = Path(__file__).resolve().parents[2] / ".claude/hooks/format-python.py"
    monkeypatch.chdir(tmp_path)
    nome = "-arquivo com espaco.py"
    Path(nome).touch()
    dados = json.dumps({"tool_input": {"file_path": nome}})
    monkeypatch.setattr(sys, "stdin", io.StringIO(dados))
    with (
        patch("shutil.which", return_value="/bin/ruff"),
        patch("subprocess.run") as run,
        pytest.raises(SystemExit) as fim,
    ):
        runpy.run_path(str(hook), run_name="__main__")
    assert fim.value.code == 0
    assert [chamada.args[0] for chamada in run.call_args_list] == [
        ["ruff", "format", "--", nome],
        ["ruff", "check", "--fix", "--quiet", "--", nome],
    ]
