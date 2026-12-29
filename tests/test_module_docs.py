"""Справочник модулей (docs/MODULE_REFERENCE.md) генерируется из AST.

Свежесть проверяется в обе стороны: генератор работает и покрывает ключевые
модули/символы, а закоммиченный файл совпадает с выводом генератора
(детерминированно, без зависимости от PYTHONHASHSEED).
"""
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
GEN = ROOT / "tools" / "gen_module_docs.py"
REFERENCE = ROOT / "docs" / "MODULE_REFERENCE.md"


def _run_gen(*args: str) -> subprocess.CompletedProcess:
    return subprocess.run(
        [sys.executable, str(GEN), *args],
        capture_output=True, text=True, timeout=300, cwd=str(ROOT))


def test_generator_covers_key_modules(tmp_path):
    out = tmp_path / "ref.md"
    proc = _run_gen("--out", str(out))
    assert proc.returncode == 0, proc.stderr
    text = out.read_text(encoding="utf-8")
    for needle in ("## `core.pipeline`", "## `core.verification.dread`",
                   "## `core.address_map`", "## `core.verification.io_observables`",
                   "## `gui.main_window`", "## `main`",
                   "dread2_function_differential", "build_address_map",
                   "_scan_register_detectors"):
        assert needle in text, needle
    assert "\n## `" in text and len(text.splitlines()) > 3000


def test_committed_module_reference_is_fresh():
    assert REFERENCE.is_file()
    proc = _run_gen("--check")
    assert proc.returncode == 0, (
        "docs/MODULE_REFERENCE.md устарел — выполните "
        "`python tools/gen_module_docs.py` и закоммитьте результат.\n" + proc.stderr)
