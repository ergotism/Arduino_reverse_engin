# core/log_setup.py
"""Файловый журнал приложения (logging + ротация).

До P1 ошибки были видны только в диалогах и статус-баре: воспроизвести
падение пользователя постфактум было нечем. Настройка идемпотентна:
первый вызов создаёт RotatingFileHandler в `logs/mcu_ide.log` (рядом с
корнем проекта — каталог в .gitignore), повторные только обновляют
уровень корневого логгера.
"""
from __future__ import annotations

import logging
import platform
from logging.handlers import RotatingFileHandler
from pathlib import Path
from typing import Optional, Union

from core.version import __version__

ROOT_DIR = Path(__file__).resolve().parent.parent
DEFAULT_LOG_PATH = ROOT_DIR / "logs" / "mcu_ide.log"

_CONFIGURED_PATH: Optional[Path] = None


def _resolve_level(level: object) -> int:
    if isinstance(level, int):
        return level
    resolved = logging.getLevelName(str(level or "INFO").upper())
    return resolved if isinstance(resolved, int) else logging.INFO


def setup_logging(log_path: Union[str, Path, None] = None, *,
                    level: object = "INFO",
                    max_bytes: int = 1_000_000,
                    backups: int = 3) -> Path:
    """Настроить корневой логгер на файл с ротацией; вернуть путь лога.

    Повторный вызов путь не меняет (первый выигрывает) и лишь обновляет
    уровень — так main может сначала поднять лог до загрузки конфига, а
    потом применить `log_level` из настроек.
    """
    global _CONFIGURED_PATH
    root = logging.getLogger()
    if _CONFIGURED_PATH is not None:
        root.setLevel(_resolve_level(level))
        return _CONFIGURED_PATH

    path = Path(log_path) if log_path else DEFAULT_LOG_PATH
    path.parent.mkdir(parents=True, exist_ok=True)
    handler = RotatingFileHandler(
        path, maxBytes=max_bytes, backupCount=backups, encoding="utf-8")
    handler.setFormatter(logging.Formatter(
        "%(asctime)s %(levelname)s %(name)s: %(message)s"))
    root.addHandler(handler)
    root.setLevel(_resolve_level(level))
    _CONFIGURED_PATH = path
    logging.getLogger(__name__).info("Лог поднят: %s", path)
    logging.getLogger(__name__).info(
        "MCU Reconstruction IDE v%s (Python %s)", __version__,
        platform.python_version())
    return path


def get_log_path() -> Path:
    """Путь активного (или будущего по умолчанию) файла лога."""
    return _CONFIGURED_PATH or DEFAULT_LOG_PATH
