"""
Модуль автообнаружения кросс-компиляторов и утилит AVR Toolchain (avr-gcc, avr-as, avr-objdump, avrdude, simavr).
Ищет утилиты в системном PATH, каталогах Arduino15 (Windows/Linux/macOS), PlatformIO, WinAVR
и пользовательских путях. Дополнительно находит установку Arduino IDE 2.x (реестр Windows,
стандартные каталоги ОС, ARDUINO_IDE_DIR): встроенный arduino-cli из её ресурсов и каталог
данных Arduino15, куда Boards Manager ставит avr-gcc/avrdude. Результаты кэшируются в памяти.
"""

from __future__ import annotations

import os
import re
import shutil
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Dict, List, Mapping, Optional, Sequence, Tuple, Union

_root = Path(__file__).resolve()
while _root.parent != _root:
    if (_root / "core").exists():
        if str(_root) not in sys.path:
            sys.path.insert(0, str(_root))
        break
    _root = _root.parent

_TOOLS_CACHE: Dict[Tuple[str, str, str], "ToolchainPaths"] = {}


@dataclass
class ToolchainPaths:
    """Пути к обнаруженным бинарникам AVR Toolchain."""
    avr_gcc: Optional[Path] = None
    avr_gpp: Optional[Path] = None
    avr_as: Optional[Path] = None
    avr_objdump: Optional[Path] = None
    avr_objcopy: Optional[Path] = None
    avr_ld: Optional[Path] = None
    avrdude: Optional[Path] = None
    avrdude_conf: Optional[Path] = None
    simavr: Optional[Path] = None
    arduino_cli: Optional[Path] = None
    # Диагностика установки Arduino IDE 2.x: корень установки, откуда взят
    # встроенный arduino-cli (или первый найденный), и каталог данных Arduino15,
    # откуда берутся avr-gcc/avrdude из Boards Manager.
    arduino_ide_dir: Optional[Path] = None
    arduino15_dir: Optional[Path] = None

    def is_avr_complete(self) -> bool:
        """Проверка наличия минимального набора для дизассемблирования и сборки."""
        return all([
            self.avr_gcc is not None or self.avr_ld is not None,
            self.avr_as is not None,
            self.avr_objdump is not None,
            self.avr_objcopy is not None,
        ])


def _normalize_opt_path(value: Optional[Union[str, Path]]) -> str:
    if not value:
        return ""
    raw = str(value).strip()
    if not raw:
        return ""
    try:
        return str(Path(raw).expanduser().resolve())
    except OSError:
        return raw


def _is_executable_file(path: Path) -> bool:
    if not path.is_file():
        return False
    if os.name == "nt":
        return True
    return os.access(path, os.X_OK)


def _dedupe_dirs(dirs: List[Path]) -> List[Path]:
    seen: set[str] = set()
    unique: List[Path] = []
    for d in dirs:
        try:
            resolved = d.resolve()
        except OSError:
            continue
        if not resolved.is_dir():
            continue
        key = str(resolved).lower() if os.name == "nt" else str(resolved)
        if key not in seen:
            seen.add(key)
            unique.append(resolved)
    return unique


def _platform_key(platform: Optional[str] = None) -> str:
    if platform:
        return platform
    if os.name == "nt":
        return "windows"
    if sys.platform == "darwin":
        return "darwin"
    return "linux"


def _natural_key(path: Union[str, Path]) -> Tuple[object, ...]:
    """Ключ сортировки версий: arduino10 > arduino9, а не наоборот (лексикографически)."""
    parts = re.split(r"(\d+)", str(path).lower())
    return tuple(int(p) if p.isdigit() else p for p in parts)


def _ide_root_candidates(
    platform: Optional[str] = None,
    env: Optional[Mapping[str, str]] = None,
    home: Optional[Path] = None,
) -> List[Path]:
    """Кандидаты корней установки Arduino IDE 2.x (без проверки существования).

    Порядок: явный ARDUINO_IDE_DIR в окружении, затем стандартные места ОС.
    На Windows реестр (InstallLocation) добавляется вызывающим кодом первым.
    """
    plat = _platform_key(platform)
    environ = os.environ if env is None else env
    home_dir = Path.home() if home is None else Path(home)
    roots: List[Path] = []
    override = (environ.get("ARDUINO_IDE_DIR") or "").strip()
    if override:
        roots.append(Path(override).expanduser())
    if plat == "windows":
        for var in ("ProgramFiles", "ProgramFiles(x86)"):
            base = (environ.get(var) or "").strip()
            if base:
                roots.append(Path(base) / "Arduino IDE")
        local_appdata = (environ.get("LOCALAPPDATA") or "").strip()
        if local_appdata:
            roots.append(Path(local_appdata) / "Programs" / "Arduino IDE")
            roots.append(Path(local_appdata) / "Arduino IDE")
    elif plat == "darwin":
        roots.append(Path("/Applications/Arduino IDE.app"))
        roots.append(home_dir / "Applications" / "Arduino IDE.app")
    else:
        roots.append(Path("/opt/Arduino IDE"))
        roots.append(Path("/opt/arduino-ide"))
        roots.append(Path("/usr/share/arduino-ide"))
        roots.append(home_dir / ".local" / "share" / "Arduino IDE")
    return roots


def _arduino15_candidates(
    platform: Optional[str] = None,
    env: Optional[Mapping[str, str]] = None,
    home: Optional[Path] = None,
) -> List[Path]:
    """Кандидаты каталога данных Arduino15 (куда Boards Manager ставит тулчейны)."""
    plat = _platform_key(platform)
    environ = os.environ if env is None else env
    home_dir = Path.home() if home is None else Path(home)
    roots: List[Path] = []
    data_dir = (environ.get("ARDUINO_DIRECTORIES_DATA") or "").strip()
    if data_dir:
        roots.append(Path(data_dir).expanduser())
    if plat == "windows":
        local_appdata = (environ.get("LOCALAPPDATA") or "").strip()
        if local_appdata:
            roots.append(Path(local_appdata) / "Arduino15")
        user_profile = (environ.get("USERPROFILE") or "").strip()
        if user_profile:
            roots.append(Path(user_profile) / "AppData" / "Local" / "Arduino15")
            roots.append(Path(user_profile) / ".arduino15")
    elif plat == "darwin":
        roots.append(home_dir / "Library" / "Arduino15")
        roots.append(home_dir / ".arduino15")
    else:
        roots.append(home_dir / ".arduino15")
        xdg_data = (environ.get("XDG_DATA_HOME") or "").strip()
        if xdg_data:
            roots.append(Path(xdg_data) / "Arduino15")
    return roots


def _bundled_cli_relpaths(platform: Optional[str] = None) -> List[Path]:
    """Относительные пути встроенного arduino-cli внутри установки IDE 2.x."""
    plat = _platform_key(platform)
    exe = "arduino-cli.exe" if plat == "windows" else "arduino-cli"
    rel = Path("resources") / "app" / "lib" / "backend" / "resources" / exe
    if plat == "darwin":
        return [
            Path("Contents") / "Resources" / "app" / "lib" / "backend" / "resources" / exe,
            rel,
            Path(exe),
        ]
    return [rel, Path("resources") / exe, Path(exe)]


def _find_bundled_arduino_cli(
    roots: Sequence[Path], platform: Optional[str] = None
) -> Optional[Path]:
    """arduino-cli из ресурсов установки Arduino IDE (если IDE установлена)."""
    for root in roots:
        for rel in _bundled_cli_relpaths(platform):
            candidate = Path(root) / rel
            if _is_executable_file(candidate):
                return candidate.resolve()
    return None


def _ide_root_from_bundled_cli(
    cli_path: Union[str, Path], platform: Optional[str] = None
) -> Optional[Path]:
    """Корень установки Arduino IDE 2.x по пути встроенного arduino-cli.

    Только структурированные раскладки (`resources/app/lib/backend/resources/…`
    или macOS `Contents/Resources/…` внутри `.app`): голый arduino-cli в
    случайном каталоге корнем IDE не считается. Нужно, когда корень не попал
    в автопоиск (портативная/нестандартная установка), а путь к CLI указан
    пользователем вручную в настройках.
    """
    try:
        resolved = Path(cli_path).resolve()
    except OSError:
        return None
    for rel in _bundled_cli_relpaths(platform):
        rel_parts = rel.parts
        if len(rel_parts) < 2 or rel_parts[0] not in ("resources", "Contents"):
            continue
        if len(resolved.parts) > len(rel_parts) \
                and resolved.parts[-len(rel_parts):] == rel_parts:
            return Path(*resolved.parts[:-len(rel_parts)])
    return None


def _windows_registry_ide_roots() -> List[Path]:
    """InstallLocation/DisplayIcon установки «Arduino IDE» из реестра Windows."""
    if os.name != "nt":
        return []
    try:
        import winreg
    except ImportError:
        return []
    roots: List[Path] = []
    subpaths = (
        r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall",
        r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall",
    )
    for hive in (winreg.HKEY_LOCAL_MACHINE, winreg.HKEY_CURRENT_USER):
        for subpath in subpaths:
            try:
                key = winreg.OpenKey(hive, subpath)
            except OSError:
                continue
            try:
                index = 0
                while True:
                    try:
                        sub_name = winreg.EnumKey(key, index)
                    except OSError:
                        break
                    index += 1
                    try:
                        sub_key = winreg.OpenKey(key, sub_name)
                    except OSError:
                        continue
                    try:
                        try:
                            display_name, _ = winreg.QueryValueEx(sub_key, "DisplayName")
                        except OSError:
                            continue
                        if str(display_name).strip().lower() != "arduino ide":
                            continue
                        for value_name in ("InstallLocation", "DisplayIcon"):
                            try:
                                raw_value, _ = winreg.QueryValueEx(sub_key, value_name)
                            except OSError:
                                continue
                            candidate = Path(str(raw_value).strip().strip('"'))
                            if candidate.is_file() and candidate.suffix.lower() == ".exe":
                                candidate = candidate.parent
                            if str(candidate):
                                roots.append(candidate)
                    finally:
                        winreg.CloseKey(sub_key)
            finally:
                winreg.CloseKey(key)
    return roots


_IDE_DISCOVERY_CACHE: Dict[str, List[Path]] = {}


def _discover_ide_roots() -> List[Path]:
    """Существующие корни установки Arduino IDE: реестр (Windows) + стандарты ОС."""
    if "roots" in _IDE_DISCOVERY_CACHE:
        return list(_IDE_DISCOVERY_CACHE["roots"])
    candidates: List[Path] = []
    if _platform_key() == "windows":
        candidates.extend(_windows_registry_ide_roots())
    candidates.extend(_ide_root_candidates())
    existing = [p for p in _dedupe_dirs(candidates)]
    _IDE_DISCOVERY_CACHE["roots"] = existing
    return list(existing)


def _discover_arduino15_roots(ide_roots: Optional[List[Path]] = None) -> List[Path]:
    """Существующие каталоги Arduino15 + portable-каталог установки IDE."""
    candidates = list(_arduino15_candidates())
    for root in ide_roots if ide_roots is not None else _discover_ide_roots():
        candidates.append(Path(root) / "portable")
    return _dedupe_dirs(candidates)


def discover_arduino15_roots() -> List[Path]:
    """Обнаруженные корни Arduino15 — публичный доступ для поиска библиотек
    (каталоги `<root>/libraries`) вне toolchain_finder."""
    return _discover_arduino15_roots()


def _get_extra_search_dirs(custom_bin_dir: Optional[Union[str, Path]] = None) -> List[Path]:
    """Формирует дедуплицированный список каталогов поиска (Arduino15, PlatformIO, WinAVR).

    Arduino15-тулчейны (avr-gcc/avrdude из Boards Manager) ищутся во всех
    обнаруженных корнях данных, включая portable-режим установки IDE;
    версии сортируются по-натуральному (arduino10 новее arduino9).
    """
    extra_dirs: List[Path] = []

    if custom_bin_dir:
        extra_dirs.append(Path(custom_bin_dir).expanduser())

    for arduino15_root in _discover_arduino15_roots():
        arduino_pkg = arduino15_root / "packages"
        if arduino_pkg.is_dir():
            for pattern in (
                # Каноническая раскладка Boards Manager:
                # packages/arduino/tools/avr-gcc/<версия>/avr/bin
                "*/tools/avr-gcc/*/avr/bin",
                "*/tools/avr-gcc/*/bin",
                "*/tools/avrdude/*/bin",
                "*/avr/bin",
            ):
                extra_dirs.extend(
                    sorted(arduino_pkg.glob(pattern), key=_natural_key, reverse=True))

    home = Path.home()
    if sys.platform == "darwin":
        extra_dirs.extend([Path("/opt/homebrew/bin"), Path("/usr/local/bin")])

    pio_candidates = [home / ".platformio" / "packages"]
    if os.name == "nt":
        user_profile = os.environ.get("USERPROFILE", "")
        if user_profile:
            pio_candidates.append(Path(user_profile) / ".platformio" / "packages")
        prog_files_x86 = os.environ.get("ProgramFiles(x86)", "C:\\Program Files (x86)")
        prog_files = os.environ.get("ProgramFiles", "C:\\Program Files")
        extra_dirs.extend([
            Path("C:/WinAVR/bin"),
            Path(prog_files_x86) / "Arduino" / "hardware" / "tools" / "avr" / "bin",
            Path(prog_files) / "Arduino" / "hardware" / "tools" / "avr" / "bin",
        ])
    for pio_pkg in pio_candidates:
        if pio_pkg.is_dir():
            for pattern in ("toolchain-atmelavr*/bin", "tool-avrdude*/bin"):
                extra_dirs.extend(
                    sorted(pio_pkg.glob(pattern), key=_natural_key, reverse=True))

    return _dedupe_dirs(extra_dirs)


def _binary_filename(tool_name: str) -> str:
    if os.name == "nt" and not tool_name.lower().endswith(".exe"):
        return f"{tool_name}.exe"
    return tool_name


def _resolve_custom_executable(
    tool_name: str,
    custom_path: Optional[Union[str, Path]],
) -> Optional[Path]:
    """Разрешает явный путь к бинарнику или каталогу, содержащему бинарник."""
    if not custom_path:
        return None
    raw = str(custom_path).strip()
    if not raw:
        return None
    p = Path(raw).expanduser()
    if _is_executable_file(p):
        return p.resolve()
    if p.is_dir():
        candidate = p / _binary_filename(tool_name)
        if _is_executable_file(candidate):
            return candidate.resolve()
    return None


def _find_tool_in_dirs(
    tool_name: str,
    custom_bin_dir: Optional[Union[str, Path]],
    extra_dirs: List[Path],
) -> Optional[Path]:
    binary_name = _binary_filename(tool_name)

    if custom_bin_dir:
        c_path = Path(custom_bin_dir).expanduser() / binary_name
        if _is_executable_file(c_path):
            return c_path.resolve()

    found = shutil.which(tool_name)
    if found:
        fp = Path(found)
        if _is_executable_file(fp):
            return fp.resolve()

    for d in extra_dirs:
        candidate = d / binary_name
        if _is_executable_file(candidate):
            return candidate.resolve()

    return None


def find_tool(tool_name: str, custom_bin_dir: Optional[Union[str, Path]] = None) -> Optional[Path]:
    """Ищет конкретную утилиту по имени (например, 'avr-gcc', 'avrdude').

    Для arduino-cli последним fallback идёт встроенный бинарник установки
    Arduino IDE 2.x (он не обязан быть в PATH).
    """
    binary_name = _binary_filename(tool_name)

    if custom_bin_dir:
        c_path = Path(custom_bin_dir).expanduser() / binary_name
        if _is_executable_file(c_path):
            return c_path.resolve()

    found = shutil.which(tool_name)
    if found:
        fp = Path(found)
        if _is_executable_file(fp):
            return fp.resolve()

    for d in _get_extra_search_dirs(custom_bin_dir):
        candidate = d / binary_name
        if _is_executable_file(candidate):
            return candidate.resolve()

    if tool_name.lower().startswith("arduino-cli"):
        return _find_bundled_arduino_cli(_discover_ide_roots())

    return None


class ToolchainFinder:
    """Инструмент поиска и кэширования исполняемых файлов компиляторов и прошивальщиков."""

    @classmethod
    def clear_cache(cls) -> None:
        """Сбрасывает кэш обнаруженных утилит."""
        _TOOLS_CACHE.clear()
        _IDE_DISCOVERY_CACHE.clear()

    @classmethod
    def find_tool(cls, tool_name: str, custom_bin_dir: Optional[Union[str, Path]] = None) -> Optional[Path]:
        return find_tool(tool_name, custom_bin_dir)

    @classmethod
    def find_all_tools(
        cls,
        custom_bin_dir: Optional[Union[str, Path]] = None,
        custom_avrdude_path: Optional[Union[str, Path]] = None,
        custom_simavr_path: Optional[Union[str, Path]] = None,
        custom_arduino_cli_path: Optional[Union[str, Path]] = None,
        force_refresh: bool = False,
    ) -> ToolchainPaths:
        """Ищет все доступные утилиты AVR в системе (с кэшированием и единым обходом каталогов)."""
        cache_key = (
            _normalize_opt_path(custom_bin_dir),
            _normalize_opt_path(custom_avrdude_path),
            _normalize_opt_path(custom_simavr_path),
            _normalize_opt_path(custom_arduino_cli_path),
        )
        if not force_refresh and cache_key in _TOOLS_CACHE:
            cached = _TOOLS_CACHE[cache_key]
            return ToolchainPaths(**vars(cached))

        extra_dirs = _get_extra_search_dirs(custom_bin_dir)
        paths = ToolchainPaths()
        paths.avr_gcc = _find_tool_in_dirs("avr-gcc", custom_bin_dir, extra_dirs)
        paths.avr_gpp = _find_tool_in_dirs("avr-g++", custom_bin_dir, extra_dirs)
        paths.avr_as = _find_tool_in_dirs("avr-as", custom_bin_dir, extra_dirs)
        paths.avr_objdump = _find_tool_in_dirs("avr-objdump", custom_bin_dir, extra_dirs)
        paths.avr_objcopy = _find_tool_in_dirs("avr-objcopy", custom_bin_dir, extra_dirs)
        paths.avr_ld = _find_tool_in_dirs("avr-ld", custom_bin_dir, extra_dirs)

        paths.avrdude = (
            _resolve_custom_executable("avrdude", custom_avrdude_path)
            or _find_tool_in_dirs("avrdude", custom_bin_dir, extra_dirs)
        )
        paths.simavr = (
            _resolve_custom_executable("simavr", custom_simavr_path)
            or _find_tool_in_dirs("simavr", custom_bin_dir, extra_dirs)
        )
        paths.arduino_cli = (
            _resolve_custom_executable("arduino-cli", custom_arduino_cli_path)
            or _find_tool_in_dirs("arduino-cli", custom_bin_dir, extra_dirs)
        )

        # Arduino IDE 2.x: встроенный arduino-cli в ресурсах установки +
        # диагностика корней (IDE и Arduino15) для диалогов зависимостей.
        ide_roots = _discover_ide_roots()
        if paths.arduino_cli is None:
            paths.arduino_cli = _find_bundled_arduino_cli(ide_roots)
        if paths.arduino_cli is not None:
            for ide_root in ide_roots:
                try:
                    paths.arduino_cli.resolve().relative_to(ide_root.resolve())
                except (OSError, ValueError):
                    continue
                paths.arduino_ide_dir = ide_root
                break
            if paths.arduino_ide_dir is None:
                # CLI задан вручную из bundled-раскладки, но корень IDE
                # автопоиском не найден (портативная установка) — выводим
                # корень из пути и подмешиваем его к кандидатам Arduino15.
                derived = _ide_root_from_bundled_cli(paths.arduino_cli)
                if derived is not None:
                    paths.arduino_ide_dir = derived
                    if derived not in ide_roots:
                        ide_roots = [derived, *ide_roots]
        if paths.arduino_ide_dir is None and ide_roots:
            paths.arduino_ide_dir = ide_roots[0]
        arduino15_roots = _discover_arduino15_roots(ide_roots)
        if arduino15_roots:
            paths.arduino15_dir = arduino15_roots[0]

        if paths.avrdude:
            parent_dir = paths.avrdude.parent
            for candidate_conf in (
                parent_dir / "avrdude.conf",
                parent_dir / ".." / "etc" / "avrdude.conf",
                parent_dir / ".." / "avrdude.conf",
                Path("/etc/avrdude.conf"),
                Path("/usr/local/etc/avrdude.conf"),
                Path("/opt/homebrew/etc/avrdude.conf"),
            ):
                if candidate_conf.is_file():
                    paths.avrdude_conf = candidate_conf.resolve()
                    break

        _TOOLS_CACHE[cache_key] = ToolchainPaths(**vars(paths))
        return paths


def check_avr_toolchain(
    custom_bin_dir: Optional[Union[str, Path]] = None,
    custom_avrdude_path: Optional[Union[str, Path]] = None,
    custom_simavr_path: Optional[Union[str, Path]] = None,
    custom_arduino_cli_path: Optional[Union[str, Path]] = None,
    force_refresh: bool = False,
) -> ToolchainPaths:
    return ToolchainFinder.find_all_tools(
        custom_bin_dir=custom_bin_dir,
        custom_avrdude_path=custom_avrdude_path,
        custom_simavr_path=custom_simavr_path,
        custom_arduino_cli_path=custom_arduino_cli_path,
        force_refresh=force_refresh,
    )


def find_avr_toolchain(
    custom_bin_dir: Optional[Union[str, Path]] = None,
    custom_avrdude_path: Optional[Union[str, Path]] = None,
    custom_simavr_path: Optional[Union[str, Path]] = None,
    custom_arduino_cli_path: Optional[Union[str, Path]] = None,
    force_refresh: bool = False,
) -> ToolchainPaths:
    return ToolchainFinder.find_all_tools(
        custom_bin_dir=custom_bin_dir,
        custom_avrdude_path=custom_avrdude_path,
        custom_simavr_path=custom_simavr_path,
        custom_arduino_cli_path=custom_arduino_cli_path,
        force_refresh=force_refresh,
    )
