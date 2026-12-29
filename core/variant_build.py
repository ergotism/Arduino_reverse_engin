# core/variant_build.py
"""Сборка представлений проекта в HEX (IDE: «Собрать все варианты»).

Представления каталога скетча проекта (core/representations.py):
- `native.cpp` (нативный код Arduino) — собирается напрямую avr-g++
  через `CppCompiler` в `build/native.hex`
  (манифест `<hex>.build.json` пишется рядом автоматически);
- готовый скетч (`<project>.ino` в том же каталоге) — собирается
  arduino-cli через `ArduinoCliCompiler` в `build/sketch/`.

`pseudo.c` в сборку осознанно не входит: это представление для чтения
(«НЕ собирать и НЕ прошивать» в его собственной шапке); в отчёт попадает
явной пометкой, а не молча. Legacy-файлы старых треков
(strict.cpp/heuristic.cpp/merged.cpp/c_skeleton.c) здесь не собираются:
они не являются представлениями новой архитектуры.

Отсутствие тулчейна — честный результат стадии `tools` по каждому
представлению (fail-closed, без выдуманных HEX и PASS). Qt-независимый
модуль: его гоняют GUI-воркер и конвейер реконструкции.
"""
from __future__ import annotations

import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Optional

from core.representations import REP_NATIVE, REP_SKETCH, representation_filename

CPP_VARIANT_FILES = (
    (REP_NATIVE, representation_filename(REP_NATIVE)),
)
SKETCH_VARIANT = REP_SKETCH
PSEUDO_NOTE = ("pseudo.c не собирается: псевдо-C — вид для чтения "
               "(«НЕ собирать и НЕ прошивать» в его шапке).")


@dataclass
class VariantSource:
    name: str
    kind: str                      # "cpp" | "sketch"
    path: Path                     # файл (.cpp/.c) или каталог скетча


def discover_variants(sketch_dir: str | Path) -> list[VariantSource]:
    """Варианты, фактически присутствующие в каталоге скетча проекта."""
    root = Path(sketch_dir)
    out: list[VariantSource] = []
    if not root.is_dir():
        return out
    for name, filename in CPP_VARIANT_FILES:
        candidate = root / filename
        if candidate.is_file():
            out.append(VariantSource(name=name, kind="cpp", path=candidate))
    # Скетч: любой .ino в каталоге (валидацию имени покажет сборщик).
    if any(p.is_file() for p in root.glob("*.ino")):
        out.append(VariantSource(name=SKETCH_VARIANT, kind="sketch", path=root))
    return out


def _base_result(source: VariantSource, started: float) -> dict[str, Any]:
    return {
        "name": source.name,
        "kind": source.kind,
        "source_path": str(source.path),
        "hex_path": None,
        "success": False,
        "stage": "config",
        "error": "",
        "diagnostics": [],
        "flash_used": None,
        "flash_size": None,
        "flash_populated": None,
        "ram_static_used": None,
        "ram_size": None,
        "elapsed_s": 0.0,
        "_started": started,
    }


def _finish(result: dict[str, Any]) -> dict[str, Any]:
    result["elapsed_s"] = round(max(0.0, time.monotonic() - result.pop("_started")), 3)
    return result


def build_variant_cpp(source: VariantSource, out_hex: str | Path, *,
                        cpp_compiler: Any, mcu_type: str = "atmega328p",
                        f_cpu: Optional[int] = None, temp_root: Any = None) -> dict[str, Any]:
    """Один cpp/c-вариант → HEX через CppCompiler (avr-g++ + avr-objcopy)."""
    result = _base_result(source, time.monotonic())
    try:
        code = source.path.read_text(encoding="utf-8", errors="replace")
    except OSError as exc:
        result["error"] = f"Не удалось прочитать {source.path.name}: {exc}"
        return _finish(result)
    if not str(code).strip():
        result["error"] = f"{source.path.name} пуст."
        return _finish(result)
    try:
        compile_kwargs: dict[str, Any] = {"mcu_type": mcu_type, "f_cpu": f_cpu}
        if temp_root is not None:
            compile_kwargs["temp_root"] = temp_root
        res = cpp_compiler.compile_cpp(code, Path(out_hex), **compile_kwargs)
    except Exception as exc:  # сборщик варианта не должен ломать остальные
        result["stage"] = "internal"
        result["error"] = f"Исключение сборщика: {exc}"
        return _finish(result)
    result["success"] = bool(res.get("success"))
    result["stage"] = str(res.get("stage") or ("ok" if res.get("success") else "compilation"))
    result["error"] = str(res.get("error") or "")
    result["diagnostics"] = list(res.get("diagnostics") or [])
    result["flash_used"] = res.get("flash_used")
    result["flash_size"] = res.get("flash_size")
    result["flash_populated"] = res.get("flash_populated")
    result["ram_static_used"] = res.get("ram_static_used")
    result["ram_size"] = res.get("ram_size")
    if res.get("hex_path"):
        result["hex_path"] = str(res["hex_path"])
    elif result["success"]:
        result["hex_path"] = str(Path(out_hex))
    if res.get("command"):
        result["command"] = [str(c) for c in res["command"]]
    return _finish(result)


def build_variant_sketch(source_dir: Path, out_dir: str | Path, *,
                           arduino_compiler: Any, fqbn: str = "",
                           board_id: str = "",
                           original_sha256: Optional[str] = None,
                           timeout: int = 180) -> dict[str, Any]:
    """Готовый .ino-скетч → HEX через arduino-cli."""
    source = VariantSource(name=SKETCH_VARIANT, kind="sketch", path=Path(source_dir))
    result = _base_result(source, time.monotonic())
    try:
        res = arduino_compiler.compile_sketch(
            Path(source_dir), fqbn, Path(out_dir),
            libraries=(),
            original_sha256=original_sha256,
            board_id=board_id,
            staging_parent=Path(source_dir).parent / ".tmp" / "sketch-build",
            timeout=timeout,
        )
    except Exception as exc:
        result["stage"] = "internal"
        result["error"] = f"Исключение сборщика: {exc}"
        return _finish(result)
    result["success"] = bool(res.get("success"))
    result["stage"] = str(res.get("stage") or ("ok" if res.get("success") else "compilation"))
    result["error"] = str(res.get("error") or "")
    from core.cpp_compiler import parse_gcc_diagnostics

    result["diagnostics"] = res.get("diagnostics") or parse_gcc_diagnostics(result["error"])
    result["flash_used"] = res.get("flash_used")
    if res.get("hex_path"):
        result["hex_path"] = str(res["hex_path"])
    if res.get("command"):
        result["command"] = [str(c) for c in res["command"]]
    return _finish(result)


def build_all_variants(sketch_dir: str | Path, build_dir: str | Path, *,
                         cpp_compiler: Any = None,
                         arduino_compiler: Any = None,
                         mcu_type: str = "atmega328p",
                         f_cpu: Optional[int] = None,
                         board_id: str = "",
                         fqbn: str = "",
                         original_sha256: Optional[str] = None,
                         temp_root: Any = None,
                         variants: Optional[list[VariantSource]] = None) -> dict[str, Any]:
    """Собрать все обнаруженные варианты каталога скетча в HEX.

    Возвращает ``{variants: [...], summary: {...}, notes: [...], build_dir}``.
    Нехватка варианта на диске — не ошибка сборки, а заметка в отчёте;
    нехватка тулчейна — стадия `tools` у каждого соответствующего варианта.
    """
    root = Path(sketch_dir)
    out_root = Path(build_dir)
    out_root.mkdir(parents=True, exist_ok=True)
    notes: list[str] = [PSEUDO_NOTE]
    sources = list(variants) if variants is not None else discover_variants(root)
    if not sources:
        notes.append(f"В каталоге {root} нет представлений для сборки "
                     "(native.cpp/.ino).")

    if cpp_compiler is None and any(s.kind == "cpp" for s in sources):
        from core.cpp_compiler import CppCompiler

        cpp_compiler = CppCompiler()
    if arduino_compiler is None and any(s.kind == "sketch" for s in sources):
        from core.arduino_compiler import ArduinoCliCompiler

        arduino_compiler = ArduinoCliCompiler.from_config()
    if not fqbn and board_id:
        from core.arduino_compiler import fqbn_for_board

        fqbn = fqbn_for_board(board_id) or ""

    results: list[dict[str, Any]] = []
    for source in sources:
        if source.kind == "cpp":
            results.append(build_variant_cpp(
                source, out_root / f"{source.name}.hex",
                cpp_compiler=cpp_compiler, mcu_type=mcu_type, f_cpu=f_cpu,
                temp_root=temp_root))
        elif source.kind == "sketch":
            results.append(build_variant_sketch(
                source.path, out_root / SKETCH_VARIANT,
                arduino_compiler=arduino_compiler, fqbn=fqbn,
                board_id=board_id, original_sha256=original_sha256))
        else:
            res = _base_result(source, time.monotonic())
            res["error"] = f"Неизвестный вид варианта: {source.kind}"
            results.append(_finish(res))

    ok = sum(1 for r in results if r["success"])
    failed = [r["name"] for r in results if not r["success"]]
    summary = {
        "total": len(results),
        "ok": ok,
        "failed": len(failed),
        "failed_names": failed,
        "all_ok": bool(results) and ok == len(results),
    }
    return {
        "variants": results,
        "summary": summary,
        "notes": notes,
        "build_dir": str(out_root),
        "sketch_dir": str(root),
    }
