# core/dependencies.py
"""Зависимости проекта: заголовки вариантов × тулчейны × Arduino-ядро.

Отчёт для IDE («Зависимости»): какие `#include` встречаются в сгенерированных
вариантах, чем каждый заголовок обеспечивается (avr-libc тулчейна, ядро
Arduino, известная библиотека, неизвестно), какие бинарники тулчейна найдены,
установлено ли нужное ядро arduino-cli и фактически ли установлена библиотека
(поиск заголовка в каталогах библиотек Arduino15/sketchbook). Отчёт сам сеть
не использует и ничего не устанавливает: для отсутствующих известных
библиотек он лишь называет команду `arduino-cli lib install <имя>`; установка
в GUI — отдельное явное действие пользователя кнопкой в диалоге зависимостей.
"""
from __future__ import annotations

import re
from pathlib import Path
from typing import Any

_INCLUDE_RE = re.compile(r'^\s*#\s*include\s*([<"])([^>"]+)[>"]', re.IGNORECASE)

_STD_HEADERS = {
    "stdint.h", "stddef.h", "stdbool.h", "string.h", "stdlib.h", "stdio.h",
    "math.h", "limits.h", "inttypes.h", "ctype.h", "assert.h", "errno.h",
    "time.h", "unistd.h",
    "cstdint", "cstddef", "cstring", "cstdlib", "cstdio", "cmath", "vector",
    "string", "iostream", "algorithm",
}
_ARDUINO_CORE_HEADERS = {
    "arduino.h", "pins_arduino.h", "hardwareserial.h", "print.h", "printable.h",
    "stream.h", "wiring.h", "client.h", "server.h", "ipaddress.h", "uipethernet.h",
}
# Известные библиотеки Arduino (бандлируемые с ядром помечены bundled).
_KNOWN_LIBRARIES = {
    "wire.h": ("Wire", True),
    "spi.h": ("SPI", True),
    "eeprom.h": ("EEPROM", True),
    "servo.h": ("Servo", False),
    "liquidcrystal.h": ("LiquidCrystal", False),
    "softwareserial.h": ("SoftwareSerial", True),
    "sd.h": ("SD", False),
    "ethernet.h": ("Ethernet", False),
    "aafont.h": ("AdafruitGFX", False),
}


def scan_includes(source_text: str) -> list[str]:
    """Уникальные `#include` исходника в порядке первого появления."""
    seen: dict[str, None] = {}
    for line in str(source_text or "").splitlines():
        m = _INCLUDE_RE.match(line)
        if m:
            seen.setdefault(m.group(2).strip(), None)
    return list(seen)


def classify_header(header: str) -> dict[str, Any]:
    """Категория заголовка и ответственный за него компонент."""
    h = str(header or "").strip()
    low = h.lower()
    base = low.rsplit("/", 1)[-1]
    if low.startswith("avr/") or low.startswith("util/"):
        return {"header": h, "category": "avr-libc", "library": None,
                "provided_by": "AVR toolchain (avr-libc)"}
    if low in _STD_HEADERS or base in _STD_HEADERS:
        return {"header": h, "category": "std", "library": None,
                "provided_by": "стандартный заголовок компилятора"}
    if base in _ARDUINO_CORE_HEADERS:
        return {"header": h, "category": "arduino-core", "library": "ArduinoCore",
                "provided_by": "ядро Arduino (arduino-cli core)"}
    if base in _KNOWN_LIBRARIES:
        lib, bundled = _KNOWN_LIBRARIES[base]
        note = "бандлируется с ядром arduino:avr" if bundled else "внешняя библиотека Arduino Library Manager"
        return {"header": h, "category": "arduino-library", "library": lib,
                "bundled": bundled, "provided_by": note}
    return {"header": h, "category": "unknown", "library": None,
            "provided_by": "неизвестный компонент: потребуется библиотека в include-пути"}


_MISSING_INCLUDE_RE = re.compile(
    r"(?:fatal error|error):\s*([^\s:]+):\s*No such file or directory", re.IGNORECASE)
_LIBRARY_NAME_RE = re.compile(r"^[A-Za-z0-9_.\-]+$")


def sanitize_library_names(names) -> list[str]:
    """Имена библиотек для `arduino-cli lib install`: только безопасные токены
    (без пробелов, разделителей путей и метасимволов оболочки), без дублей."""
    out: list[str] = []
    for name in names or ():
        token = str(name or "").strip()
        if token and _LIBRARY_NAME_RE.match(token) and token not in out:
            out.append(token)
    return out


def missing_include_hint(text: str) -> dict[str, Any] | None:
    """Подсказка по первой ошибке «X.h: No such file or directory» в выводе
    компилятора: какой компонент отвечает за заголовок и как его установить."""
    match = _MISSING_INCLUDE_RE.search(str(text or ""))
    if not match:
        return None
    header = match.group(1)
    entry = classify_header(header)
    hint = None
    if entry["category"] == "arduino-library" and not entry.get("bundled"):
        hint = f"arduino-cli lib install {entry.get('library')}"
    elif entry["category"] in ("arduino-library", "arduino-core"):
        hint = "установите ядро arduino:avr: arduino-cli core install arduino:avr"
    elif entry["category"] == "unknown":
        hint = ("библиотека не найдена: установите через Library Manager Arduino IDE "
                "или положите её заголовки рядом со скетчем (прямая avr-g++ сборка "
                "подхватит каталог скетча как include-путь)")
    return {"header": header, "library": entry.get("library"),
            "category": entry["category"], "install_hint": hint}


def library_search_roots(arduino15_roots=None) -> list[Path]:
    """Каталоги установленных библиотек Arduino: `<Arduino15>/libraries`
    каждого обнаруженного корня данных + sketchbook (`Documents/Arduino/
    libraries`, `~/Arduino/libraries`). Существующие каталоги, без дублей."""
    if arduino15_roots is None:
        from core.toolchain_finder import discover_arduino15_roots

        arduino15_roots = discover_arduino15_roots()
    roots: list[Path] = []
    for root in arduino15_roots or ():
        cand = Path(root) / "libraries"
        if cand.is_dir() and cand not in roots:
            roots.append(cand)
    home = Path.home()
    for cand in (home / "Documents" / "Arduino" / "libraries",
                 home / "Arduino" / "libraries"):
        if cand.is_dir() and cand not in roots:
            roots.append(cand)
    return roots


def find_header_include_dir(header: str, roots=None) -> Path | None:
    """Каталог для `-I`, под которым компилятор найдёт заголовок установленной
    библиотеки (`src/` или корень библиотеки Library Manager); None, если
    заголовок в установленных библиотеках не найден. Пути с `..`/абсолютные
    не обслуживаются (их запрещает и проверка безопасности компилятора)."""
    h = str(header or "").strip().replace("\\", "/")
    if not h or h.startswith("/") or ".." in h.split("/"):
        return None
    if roots is None:
        roots = library_search_roots()
    base_name = Path(h).name
    for root in roots:
        try:
            lib_dirs = sorted((p for p in Path(root).iterdir() if p.is_dir()),
                              key=lambda p: p.name.lower())
        except OSError:
            continue
        for lib in lib_dirs:
            src = lib / "src"
            for cand_base in (src, lib):
                if (cand_base / h).is_file():
                    return cand_base.resolve()
            if src.is_dir():
                try:
                    hits = sorted(src.rglob(base_name))
                except OSError:
                    continue
                for hit in hits:
                    try:
                        rel = hit.relative_to(src).as_posix()
                    except ValueError:
                        continue
                    if rel == h or rel.endswith("/" + h):
                        return hit.parent.resolve()
    return None


def find_include_dirs(headers, roots=None) -> dict[str, Path]:
    """{заголовок: include-каталог} для найденных в библиотеках заголовков."""
    if roots is None:
        roots = library_search_roots()
    found: dict[str, Path] = {}
    for header in headers or ():
        directory = find_header_include_dir(str(header), roots)
        if directory is not None:
            found[str(header)] = directory
    return found


def dependency_report(sources: dict[str, str], *,
                        toolchain: Any = None,
                        arduino_compiler: Any = None,
                        board_id: str = "",
                        fqbn: str = "",
                        library_roots: Any = None) -> dict[str, Any]:
    """Отчёт зависимостей по вариантам источников.

    `sources`: имя варианта → текст. Тулчейн по умолчанию резолвится из
    PATH/стандартных мест; ядро Arduino проверяется через переданный
    `ArduinoCliCompiler` или `from_config()` при известном FQBN.
    """
    used_by: dict[str, list[str]] = {}
    for variant, text in (sources or {}).items():
        for header in scan_includes(text):
            used_by.setdefault(header, []).append(variant)

    includes = []
    for header in sorted(used_by):
        entry = classify_header(header)
        entry["used_by"] = sorted(set(used_by[header]))
        includes.append(entry)

    tools: dict[str, Any] = {}
    if toolchain is not None:
        tools = {
            "avr_gcc": str(toolchain.avr_gcc) if getattr(toolchain, "avr_gcc", None) else None,
            "avr_gpp": str(toolchain.avr_gpp) if getattr(toolchain, "avr_gpp", None) else None,
            "avr_objcopy": str(toolchain.avr_objcopy) if getattr(toolchain, "avr_objcopy", None) else None,
            "avr_objdump": str(toolchain.avr_objdump) if getattr(toolchain, "avr_objdump", None) else None,
            "arduino_cli": str(toolchain.arduino_cli) if getattr(toolchain, "arduino_cli", None) else None,
            "arduino_ide_dir": str(toolchain.arduino_ide_dir)
            if getattr(toolchain, "arduino_ide_dir", None) else None,
            "arduino15_dir": str(toolchain.arduino15_dir)
            if getattr(toolchain, "arduino15_dir", None) else None,
        }
    else:
        from core.toolchain_finder import ToolchainFinder

        found = ToolchainFinder.find_all_tools()
        tools = {
            "avr_gcc": str(found.avr_gcc) if found.avr_gcc else None,
            "avr_gpp": str(found.avr_gpp) if found.avr_gpp else None,
            "avr_objcopy": str(found.avr_objcopy) if found.avr_objcopy else None,
            "avr_objdump": str(found.avr_objdump) if found.avr_objdump else None,
            "arduino_cli": str(found.arduino_cli) if found.arduino_cli else None,
            "arduino_ide_dir": str(found.arduino_ide_dir) if found.arduino_ide_dir else None,
            "arduino15_dir": str(found.arduino15_dir) if found.arduino15_dir else None,
        }

    if not fqbn and board_id:
        from core.arduino_compiler import fqbn_for_board

        fqbn = fqbn_for_board(board_id) or ""

    arduino_info: dict[str, Any] = {"fqbn": fqbn or None, "core_installed": None, "cores": None}
    if arduino_compiler is None and fqbn:
        try:
            from core.arduino_compiler import ArduinoCliCompiler

            arduino_compiler = ArduinoCliCompiler.from_config()
        except Exception:
            arduino_compiler = None
    if arduino_compiler is not None:
        try:
            cores = arduino_compiler.installed_cores()
            arduino_info["cores"] = cores
            if fqbn:
                core_id = ":".join(fqbn.split(":")[:2])
                arduino_info["core_installed"] = core_id in cores
        except Exception as exc:
            arduino_info["error"] = str(exc)

    # Фактическая установленность: заголовок ищем в установленных библиотеках;
    # ядро/бандли проверяются по ядру arduino-cli (core_installed может быть None).
    found_dirs = find_include_dirs([e["header"] for e in includes], library_roots)
    core_installed = arduino_info.get("core_installed")
    missing_libraries: list[str] = []
    for entry in includes:
        category = entry["category"]
        found_dir = found_dirs.get(entry["header"]) \
            if category in ("arduino-library", "unknown") else None
        entry["include_dir"] = str(found_dir) if found_dir is not None else None
        entry["install_hint"] = None
        if category in ("std", "avr-libc"):
            entry["installed"] = True
        elif category == "arduino-core":
            entry["installed"] = core_installed
            if core_installed is False:
                entry["install_hint"] = "arduino-cli core install arduino:avr"
        elif category == "arduino-library" and entry.get("bundled"):
            entry["installed"] = True if found_dir is not None else core_installed
            if entry["installed"] is False:
                entry["install_hint"] = "arduino-cli core install arduino:avr"
        elif category == "arduino-library":
            entry["installed"] = found_dir is not None
            if not entry["installed"] and entry.get("library"):
                entry["install_hint"] = f"arduino-cli lib install {entry['library']}"
                if entry["library"] not in missing_libraries:
                    missing_libraries.append(entry["library"])
        else:  # unknown
            entry["installed"] = found_dir is not None

    missing = [e["header"] for e in includes
               if e["category"] == "unknown" and not e["installed"]]
    notes: list[str] = []
    if not tools.get("avr_gpp") and not tools.get("avr_gcc"):
        notes.append("AVR-компилятор не найден: cpp-варианты в HEX не собрать "
                     "(нужен avr-g++/avr-gcc или arduino-cli с ядром arduino:avr).")
    if not tools.get("arduino_cli"):
        notes.append("arduino-cli не найден: встроенный CLI ищется автоматически в установке "
                     "Arduino IDE 2.x; если IDE нет — укажите путь в Настройках → Тулчейн.")
    if fqbn and arduino_info.get("core_installed") is False:
        notes.append(f"Ядро для {fqbn} не установлено в arduino-cli; "
                     "скетч-вариант получить нельзя до установки ядра (офлайн: из локального бандла).")
    if missing:
        notes.append("Неизвестные заголовки: " + ", ".join(missing) +
                     " — проверьте библиотеки проекта или переименуйте include.")
    if missing_libraries:
        notes.append("Не установлены библиотеки: " + ", ".join(missing_libraries) +
                     " — установите кнопкой в диалоге зависимостей, командой "
                     "arduino-cli lib install <имя> или через Library Manager Arduino IDE.")

    return {
        "includes": includes,
        "toolchains": tools,
        "arduino": arduino_info,
        "missing_headers": missing,
        "missing_libraries": missing_libraries,
        "notes": notes,
    }
