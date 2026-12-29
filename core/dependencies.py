# core/dependencies.py
"""Зависимости проекта: заголовки вариантов × тулчейны × Arduino-ядро.

Отчёт для IDE («Зависимости»): какие `#include` встречаются в сгенерированных
вариантах, чем каждый заголовок обеспечивается (avr-libc тулчейна, ядро
Arduino, известная библиотека, неизвестно), какие бинарники тулчейна найдены
и установлено ли нужное ядро arduino-cli. Сеть не используется: установка
ядер/библиотек — только через doctor-подсказки `ArduinoCliCompiler`
(офлайн-дисциплина проекта), здесь — диагностика и маршрутизация причин.
"""
from __future__ import annotations

import re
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
                "provided_by": note}
    return {"header": h, "category": "unknown", "library": None,
            "provided_by": "неизвестный компонент: потребуется библиотека в include-пути"}


def dependency_report(sources: dict[str, str], *,
                        toolchain: Any = None,
                        arduino_compiler: Any = None,
                        board_id: str = "",
                        fqbn: str = "") -> dict[str, Any]:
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

    missing = [e["header"] for e in includes if e["category"] == "unknown"]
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

    return {
        "includes": includes,
        "toolchains": tools,
        "arduino": arduino_info,
        "missing_headers": missing,
        "notes": notes,
    }
