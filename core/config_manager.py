# core/config_manager.py
import json
import logging
import os
import shutil
import sys
import tempfile
from pathlib import Path
from typing import Any

ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

logger = logging.getLogger(__name__)

APP_CONFIG_DIR_NAME = "MCUReconstructionIDE"
LEGACY_CONFIG_PATH = ROOT_DIR / "settings.json"

DEFAULT_SETTINGS: dict[str, Any] = {
    "language": "ru",             # "ru" или "en"
    "theme": "dark",              # "dark", "midnight_blue", "matrix", "light"
    "ai_provider": "offline",     # "offline", "openai", "anthropic", "deepseek", "ollama"
    "ai_model": "gpt-4o-mini",
    "ai_timeout": 60,             # таймаут запроса к LLM в секундах
    "local_only": False,          # строгий запрет отправки данных на внешние URL
    "analysis_verbosity": "compact",        # "compact" или "verbose"
    "analysis_substitute_operands": False,  # подменять SFR/имена в overlay ASM
    "analysis_hide_auto": False,            # скрывать слой [AUTO] в overlay ASM
    "openai_api_key": "",
    "anthropic_api_key": "",
    "deepseek_api_key": "",
    "custom_api_base": "",
    "custom_toolchain_dir": "",
    "custom_avrdude_path": "",
    "custom_simavr_path": "",
    "custom_simulide_path": "",
    "simulide_automation_runner": "",  # отдельная управляемая сборка; НЕ обычный simulide.exe
    "simulide_circuit_path": "",
    "custom_arm_toolchain_dir": "",
    "custom_rizin_path": "",
    "custom_ghidra_dir": "",
    "custom_arduino_cli_path": "",  # путь к arduino-cli (или каталогу, где он лежит)
    "arduino_data_dir": "",         # ARDUINO_DIRECTORIES_DATA (пусто — по умолчанию)
    "arduino_user_dir": "",         # ARDUINO_DIRECTORIES_USER (пусто — по умолчанию)
    "arduino_libraries": [],        # локальные каталоги библиотек для --libraries
    "preferred_backend": "auto",  # "auto", "avr", "objdump", "capstone", "rizin", "ghidra"
    "agent_max_steps": 12,
    "agent_mode": "auto",         # "auto", "native_tools", "json_loop"
    "agent_review_before_apply": True,
    "git_auto_commit": True,      # авто-коммиты, только если Git включён в проекте
    "default_mcu": "atmega328p",
    "device_desc_path": "",       # последнее загруженное описание МК (ATDF/SVD); пусто — не восстанавливать
    "default_baudrate": 115200,
    "log_level": "INFO",          # DEBUG/INFO/WARNING/ERROR — файл logs/mcu_ide.log
    # Сессия пользователя: недавние проекты (пути, самый свежий первым;
    # не больше RECENT_PROJECTS_LIMIT) и последний открытый проект,
    # который IDE автоматически открывает при запуске (если включён флаг).
    "recent_projects": [],
    "last_project": "",
    "restore_last_project": True,
}

RECENT_PROJECTS_LIMIT = 10

# Устаревшее имя темы -> каноническое имя в ThemeManager
_THEME_ALIASES = {
    "one_dark": "dark",
}


def _os_config_dir() -> Path:
    """Исторический каталог настроек в профиле пользователя ОС."""
    if sys.platform == "win32":
        appdata = os.environ.get("APPDATA")
        if appdata:
            return Path(appdata) / APP_CONFIG_DIR_NAME
        return Path.home() / "AppData" / "Roaming" / APP_CONFIG_DIR_NAME
    if sys.platform == "darwin":
        return Path.home() / "Library" / "Application Support" / APP_CONFIG_DIR_NAME
    xdg = os.environ.get("XDG_CONFIG_HOME")
    if xdg:
        return Path(xdg) / "mcu-reconstruction-ide"
    return Path.home() / ".config" / "mcu-reconstruction-ide"


def _os_tools_dir() -> Path:
    """Исторический каталог локальных утилит в профиле пользователя ОС."""
    if sys.platform == "win32":
        local_app = os.environ.get("LOCALAPPDATA") or os.environ.get("APPDATA")
        if local_app:
            return Path(local_app) / APP_CONFIG_DIR_NAME / "tools"
        return Path.home() / "AppData" / "Local" / APP_CONFIG_DIR_NAME / "tools"
    if sys.platform == "darwin":
        return Path.home() / "Library" / "Application Support" / APP_CONFIG_DIR_NAME / "tools"
    xdg_data = os.environ.get("XDG_DATA_HOME")
    if xdg_data:
        return Path(xdg_data) / "mcu-reconstruction-ide" / "tools"
    return Path.home() / ".local" / "share" / "mcu-reconstruction-ide" / "tools"


def _writable_app_dir(path: Path) -> bool:
    """Можно ли писать в каталог внутри папки приложения (портативный режим)."""
    try:
        path.mkdir(parents=True, exist_ok=True)
        return os.access(path, os.W_OK)
    except OSError:
        return False


def get_default_config_dir() -> Path:
    """Каталог настроек: <папка приложения>/config (портативно).

    Переопределение: MCU_IDE_CONFIG_DIR. Если папка приложения недоступна
    для записи (установка в Program Files), откат к каталогу ОС.
    """
    override = os.environ.get("MCU_IDE_CONFIG_DIR")
    if override:
        return Path(override)
    local = ROOT_DIR / "config"
    if _writable_app_dir(local):
        return local
    return _os_config_dir()


def get_default_tools_dir() -> Path:
    """Каталог локально установленных утилит: <папка приложения>/tools.

    Переопределение: MCU_IDE_TOOLS_DIR. Ранее установленный в ОС-профиль
    rizin при первом обращении переносится в папку приложения автоматически.
    """
    override = os.environ.get("MCU_IDE_TOOLS_DIR")
    if override:
        local = Path(override)
    else:
        candidate = ROOT_DIR / "tools"
        local = candidate if _writable_app_dir(candidate) else _os_tools_dir()
    _migrate_legacy_rizin(local)
    return local


def _migrate_legacy_rizin(local_tools: Path) -> None:
    """Однократно переносит ранее установленный rizin из ОС-каталога в папку приложения."""
    try:
        old = _os_tools_dir() / "rizin"
        new = local_tools / "rizin"
        if old == new or not old.is_dir() or new.exists():
            return
        local_tools.mkdir(parents=True, exist_ok=True)
        shutil.move(str(old), str(new))
        logger.warning("Rizin перенесён из %s в %s", old, new)
    except (OSError, shutil.Error):
        logger.warning("Не удалось перенести rizin из ОС-каталога.", exc_info=True)


class ConfigManager:
    def __init__(self, config_path: Path | None = None):
        self._explicit_path = config_path is not None
        self.config_path = (
            Path(config_path)
            if config_path is not None
            else (get_default_config_dir() / "settings.json")
        )
        self.settings = DEFAULT_SETTINGS.copy()
        self.load()

    def _migrate_os_settings(self) -> None:
        """Первый запуск после переноса настроек в папку приложения: файл из
        пользовательского каталога ОС перемещается (не копируется — API-ключи
        не должны жить в двух местах одновременно)."""
        old = _os_config_dir() / "settings.json"
        if old == self.config_path or not old.is_file() or self.config_path.is_file():
            return
        try:
            self.config_path.parent.mkdir(parents=True, exist_ok=True)
            shutil.move(str(old), str(self.config_path))
            logger.warning("Настройки перенесены из %s в %s", old, self.config_path)
        except OSError as exc:
            logger.warning("Не удалось перенести настройки из %s: %s", old, exc)

    def _rewrite_migrated_paths(self) -> None:
        """Пути инструментов в настройках со старыми ОС-префиксами переписываются
        на новые каталоги в папке приложения."""
        pairs = ((str(_os_tools_dir()), str(get_default_tools_dir())),
                 (str(_os_config_dir()), str(get_default_config_dir())))
        for key, value in self.settings.items():
            if not isinstance(value, str):
                continue
            for old_root, new_root in pairs:
                if old_root != new_root and value.startswith(old_root):
                    self.settings[key] = new_root + value[len(old_root):]
                    break

    def load(self) -> None:
        source_path = self.config_path
        if not self._explicit_path and not source_path.exists():
            self._migrate_os_settings()
        if not source_path.exists() and not self._explicit_path and LEGACY_CONFIG_PATH.exists():
            source_path = LEGACY_CONFIG_PATH
            logger.warning(
                "Обнаружен устаревший файл настроек в корне проекта (%s). "
                "При следующем сохранении настройки будут записаны в %s; "
                "удалите старый файл вручную, чтобы не хранить API-ключи рядом с кодом.",
                LEGACY_CONFIG_PATH,
                self.config_path,
            )

        if not source_path.exists():
            return

        try:
            with open(source_path, "r", encoding="utf-8") as f:
                data = json.load(f)
        except Exception as exc:
            logger.warning("Не удалось загрузить настройки из %s: %s", source_path, exc)
            return

        if not isinstance(data, dict):
            logger.warning(
                "Файл настроек %s имеет некорректный формат (ожидался JSON-объект).",
                source_path,
            )
            return

        self.settings.update(data)
        theme = self.settings.get("theme")
        if isinstance(theme, str) and theme in _THEME_ALIASES:
            self.settings["theme"] = _THEME_ALIASES[theme]
        if not self._explicit_path:
            self._rewrite_migrated_paths()

    def save(self) -> bool:
        """Атомарно сохраняет настройки с ограниченными правами (0o600 на POSIX)."""
        parent = self.config_path.parent
        tmp_path: Path | None = None
        try:
            if os.name == "posix":
                parent.mkdir(parents=True, exist_ok=True, mode=0o700)
            else:
                parent.mkdir(parents=True, exist_ok=True)

            fd, raw_tmp = tempfile.mkstemp(
                prefix=f".{self.config_path.name}.",
                suffix=".tmp",
                dir=str(parent),
            )
            tmp_path = Path(raw_tmp)
            if os.name == "posix":
                os.chmod(tmp_path, 0o600)

            with os.fdopen(fd, "w", encoding="utf-8") as f:
                json.dump(self.settings, f, indent=4, ensure_ascii=False)
                f.flush()

            os.replace(tmp_path, self.config_path)
            tmp_path = None
            return True
        except Exception as exc:
            logger.error("Не удалось сохранить настройки в %s: %s", self.config_path, exc)
            if tmp_path is not None:
                try:
                    tmp_path.unlink(missing_ok=True)
                except OSError:
                    pass
            return False

    def get(self, key: str, default: Any = None) -> Any:
        return self.settings.get(key, default)

    def set(self, key: str, value: Any) -> bool:
        if key == "theme" and isinstance(value, str) and value in _THEME_ALIASES:
            value = _THEME_ALIASES[value]
        self.settings[key] = value
        return self.save()

    def update(self, values: dict[str, Any]) -> bool:
        """Пакетно обновляет несколько параметров за одну запись на диск."""
        for key, value in values.items():
            if key == "theme" and isinstance(value, str) and value in _THEME_ALIASES:
                value = _THEME_ALIASES[value]
            self.settings[key] = value
        return self.save()

    # --- сессия пользователя: недавние/последний проект -------------------
    def recent_project_list(self) -> list[str]:
        """Сырой список недавних проектов из настроек (строки, без повторов,
        в сохранённом порядке). Значения из файла не доверяются: всё, что
        не строка или пусто, отбрасывается."""
        raw = self.settings.get("recent_projects") or []
        out: list[str] = []
        if isinstance(raw, (list, tuple)):
            for item in raw:
                if isinstance(item, str) and item and item not in out:
                    out.append(item)
        return out

    def remember_project(self, path: str | Path,
                         limit: int = RECENT_PROJECTS_LIMIT) -> list[str]:
        """Запомнить проект как последний открытый и самый свежий в списке
        недавних (дедупликация, обрезка по limit). Возвращает актуальный
        список недавних."""
        p = str(path)
        if not p:
            return self.recent_project_list()
        recent = [p] + [x for x in self.recent_project_list() if x != p]
        recent = recent[:max(1, int(limit))]
        self.settings["recent_projects"] = recent
        self.settings["last_project"] = p
        self.save()
        return recent

    def forget_project(self, path: str | Path) -> list[str]:
        """Убрать проект из недавних (и из last_project, если совпал).
        Возвращает актуальный список недавних."""
        p = str(path)
        recent = [x for x in self.recent_project_list() if x != p]
        self.settings["recent_projects"] = recent
        if str(self.settings.get("last_project") or "") == p:
            self.settings["last_project"] = recent[0] if recent else ""
        self.save()
        return recent

    def clear_recent_projects(self) -> list[str]:
        """Очистить список недавних проектов и последний проект."""
        self.settings["recent_projects"] = []
        self.settings["last_project"] = ""
        self.save()
        return []

    def prune_recent_projects(self) -> list[str]:
        """Отбросить из недавних каталоги, которых больше не существует;
        last_project при этом переводится на первый оставшийся (или пусто).
        Возвращает актуальный список недавних."""
        recent = [x for x in self.recent_project_list() if Path(x).is_dir()]
        last = str(self.settings.get("last_project") or "")
        if last and last not in recent:
            last = recent[0] if recent else ""
        if recent != self.settings.get("recent_projects") or last != (self.settings.get("last_project") or ""):
            self.settings["recent_projects"] = recent
            self.settings["last_project"] = last
            self.save()
        return recent

    def last_opened_project(self) -> str:
        """Путь последнего открытого проекта ("" — не задан)."""
        return str(self.settings.get("last_project") or "")


# Глобальный синглтон конфигурации
config = ConfigManager()
