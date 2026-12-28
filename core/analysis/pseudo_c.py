# core/analysis/pseudo_c.py
"""План v2: псевдо-C представление строгого трека для чтения.

Не продукт сборки: те же тела строгого лифтера, но TODO(native)-места
заменены аннотированными инструкциями ASM, а fallback-функции показаны
листингом своих инструкций комментариями. Статусы блоков: ✓ native_ok,
⚠ native_partial, ? fallback_ir.
"""
from __future__ import annotations

import re
from typing import Any, Mapping

from core.analysis.arduino_semantic import _sequence, _split_liftoff
from core.analysis.ir_native_cpp import STATUS_FALLBACK, STATUS_OK

PSEUDO_MARKER = "// PSEUDO-C: для чтения, НЕ собирать и НЕ прошивать"

_TODO_RE = re.compile(r"TODO\(native\):\s*(.*?)\s*@\s*(0x[0-9A-Fa-f]+)(?:\s*—\s*(.*))?$")
_MARK = {STATUS_OK: "✓", "native_partial": "⚠", STATUS_FALLBACK: "?"}


def _status_map(lift_result: Any) -> dict[int, str]:
    out: dict[int, str] = {}
    for st in getattr(lift_result, "statuses", []) or []:
        try:
            out[int(str(st.get("entry")), 0)] = str(st.get("status") or STATUS_FALLBACK)
        except (TypeError, ValueError, AttributeError):
            continue
    return out


def _annotate_todos(lines: list[str]) -> list[str]:
    out: list[str] = []
    for line in lines:
        m = _TODO_RE.search(line)
        if m:
            ops_text, addr, why = m.group(1), m.group(2), m.group(3)
            suffix = f" — {why}" if why else ""
            out.append(f"    /* {addr}: {ops_text} — строго не лифтится{suffix} */")
        else:
            out.append(line)
    return out


def build_pseudo_c(program: Any, lift_result: Any) -> str:
    """Псевдо-C по паре (IRProgram, результат строгого lift_program)."""
    statuses = _status_map(lift_result)
    _prologue, blocks = _split_liftoff(getattr(lift_result, "code", "") or "")
    lines = [
        "// Псевдо-C (план v2): представление строгого трека для понимания.",
        PSEUDO_MARKER,
        "// Продукты сборки — cpp_strict / cpp_heuristic; здесь только чтение.",
        "// Статусы: ✓ native_ok · ⚠ native_partial · ? fallback_ir (тело — ASM-комментарии).",
        "",
    ]
    functions = getattr(program, "functions", None) or {}
    for entry in sorted(functions):
        fn = functions[entry]
        orig_name = str(getattr(fn, "name", "") or f"fn_0x{entry:04X}")
        status = statuses.get(entry, STATUS_FALLBACK)
        mark = _MARK.get(status, "?")
        lines.append(f"/* fn_0x{entry:04X} ({orig_name}) @ 0x{entry:04X} — {status} {mark} */")
        kind_lines = blocks.get(entry)
        if kind_lines is not None and kind_lines[0] == "def":
            _kind, block = kind_lines
            # block = [комментарий лифтера, сигнатура, "{", тело..., "}"]
            body = _annotate_todos(list(block[2:]))
            lines += body
        else:
            lines.append("{")
            for address, mnemonic, ops, _record in _sequence(program, entry):
                ops_text = (" " + ", ".join(ops)) if ops else ""
                lines.append(f"    /* 0x{address:04X}: {mnemonic}{ops_text} */")
            lines.append("}")
        lines.append("")
    if not functions:
        lines.append("/* функций нет */")
    return "\n".join(lines) + "\n"
