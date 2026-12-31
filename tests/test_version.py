"""Версия приложения: единственный источник правды — core/version.py.

Регрессия на расхождение копий (pyproject 0.1.0 против splash v1.0.0):
pyproject обязан брать версию динамически из core.version, а строка
версии — быть валидной PEP 440 формой X.Y.Z[.devN].
"""
import re
from pathlib import Path

import pytest

from core.version import __version__, is_dev_build, version_info

ROOT = Path(__file__).resolve().parent.parent


def test_version_string_shape() -> None:
    assert re.fullmatch(r"\d+\.\d+\.\d+(?:\.dev\d+)?", __version__)


def test_version_info_and_dev_flag() -> None:
    core = __version__.split(".dev")[0]
    assert version_info() == tuple(int(p) for p in core.split("."))
    assert is_dev_build() == (".dev" in __version__)


def test_pyproject_has_no_second_version_copy() -> None:
    tomllib = pytest.importorskip("tomllib")
    data = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    project = data["project"]
    assert "version" not in project  # второй копии правды быть не должно
    assert "version" in project["dynamic"]
    dyn = data["tool"]["setuptools"]["dynamic"]["version"]
    assert dyn["attr"] == "core.version.__version__"
