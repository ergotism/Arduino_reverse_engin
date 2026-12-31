# core/version.py
"""Версия приложения — единственный источник правды.

pyproject.toml берёт её динамически (tool.setuptools.dynamic), заголовок
окна, splash-экран, диалог «О программе» и первая строка лога — отсюда же.
Никаких вторых копий: splash раньше показывал захардкоженный v1.0.0 при
pyproject 0.1.0.

Релиз: убрать суффикс .devN (версия станет ровно X.Y.Z), переписать
секцию «Не выпущено» в docs/CHANGELOG.md в релизную с датой, поставить
тег vX.Y.Z и создать GitHub Release. Между релизами разработка идёт
к следующему минору с суффиксом .dev0 (PEP 440): после v1.0.0 — 1.1.0.dev0.
"""
import re

__version__ = "1.1.0.dev0"

_VERSION_RE = re.compile(r"^(\d+)\.(\d+)\.(\d+)(?:\.dev(\d+))?$")


def version_info() -> tuple[int, int, int]:
    """(major, minor, patch) из __version__; (0, 0, 0) при непарсибельном значении."""
    m = _VERSION_RE.match(__version__)
    if not m:
        return (0, 0, 0)
    return (int(m.group(1)), int(m.group(2)), int(m.group(3)))


def is_dev_build() -> bool:
    """True для промежуточных сборок между релизами (суффикс .devN)."""
    return ".dev" in __version__
