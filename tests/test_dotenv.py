from __future__ import annotations

import os
import subprocess
import sys

import pytest


@pytest.mark.parametrize("module", ["solsoc.cli", "solsoc.api"])
def test_env_file_in_the_current_folder_is_loaded(tmp_path, module):
    """A pip install lives in site-packages, so .env must be looked up from the working folder."""
    (tmp_path / ".env").write_text("SOLSOC_API_KEY=from-dotenv\n", encoding="utf-8")
    # A script file on purpose: under `python -c`, dotenv always searches the working folder
    script = tmp_path / "check.py"
    script.write_text(f"import os, {module}\nprint(os.getenv('SOLSOC_API_KEY'))\n", encoding="utf-8")
    env = {k: v for k, v in os.environ.items() if k != "SOLSOC_API_KEY"}
    out = subprocess.run([sys.executable, str(script)], cwd=tmp_path, env=env, capture_output=True, text=True)
    assert out.stdout.strip() == "from-dotenv", out.stderr
