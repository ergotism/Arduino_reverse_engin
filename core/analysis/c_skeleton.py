# core/analysis/c_skeleton.py
"""Готовый читаемый C-скелет всей программы (план v2, стадия c_skeleton).

C-скелет — третий скелет в тройке asm_skeleton / ir_skeleton / c_skeleton:
вся прошивка одним C-файлом на уровне функций (прототипы, глобалки,
PROGMEM-таблицы, тела), без Arduino-обёртки setup()/loop() — это работа
готового скетча (sketch_ready). Тела берутся из эвристического трека
(доказанные строгим сервером — как есть, остальные — транслитерация с
пометками GUESS/UNVERIFIED) и проходят презентационный readable-слой
(`readable_cpp`): SSA-имена свёрнуты в обычные переменные, флаги —
словами (`carry`), goto-диспетчеризация, которую не удалось доказать,
остаётся явными метками, а не выдумывается.

Статус честный: C-скелет — читаемая реконструкция с догадками там, где
доказательства нет; собираемость проверяется хост-g++ вызывающим кодом
(трек heuristic — UNVERIFIED по построению).
"""
from __future__ import annotations

import re
from typing import Any, Optional

from core.analysis.heuristic_cpp import build_heuristic_cpp
from core.analysis.readable_cpp import readable_cpp_code

C_SKELETON_MARKER = "// C-SKELETON: вся программа прошивки читаемым C-файлом (уровень функций)"

_LEADING_COMMENT_RE = re.compile(r"^\s*//")


def _strip_leading_comments(text: str) -> str:
    lines = text.splitlines()
    i = 0
    while i < len(lines) and (not lines[i].strip()
                              or _LEADING_COMMENT_RE.match(lines[i])):
        i += 1
    return "\n".join(lines[i:])


def build_c_skeleton(program: Any = None, heuristic: Any = None, *,
                       f_cpu: int = 16_000_000) -> str:
    """Собрать готовый читаемый C-скелет программы.

    `heuristic` — готовый результат `build_heuristic_cpp` (предпочтительно:
    вызывающий уже построил трек); без него трек строится из `program`.
    """
    if heuristic is None:
        if program is None:
            raise ValueError("build_c_skeleton: нужен program или heuristic")
        heuristic = build_heuristic_cpp(program, f_cpu=f_cpu)

    body = _strip_leading_comments(str(getattr(heuristic, "code", "") or ""))
    try:
        body = readable_cpp_code(body)
    except Exception:
        pass  # презентация не имеет права ломать скелет

    n_fn = len(getattr(heuristic, "sections", None) or ())
    n_guesses = len(getattr(heuristic, "guesses", None) or ())
    has_todo = False
    try:
        has_todo = bool(heuristic.has_todo())
    except Exception:
        has_todo = "TODO(native)" in body

    header_lines = [
        C_SKELETON_MARKER,
        "// Уровень функций: глобалки, таблицы PROGMEM, прототипы и тела — как в прошивке.",
        "// Тела — эвристический трек: доказанные помечены native_ok, остальные —",
        "// транслитерация с пометками GUESS/UNVERIFIED (семантика не доказана).",
        "// Это не Arduino-скетч: setup()/loop() собирает готовый скетч (S5).",
    ]
    if n_fn:
        header_lines.append(
            f"// Функций в скелете: {n_fn}; догадок GUESS: {n_guesses}"
            + ("; есть TODO(native) — тела помечены в коде." if has_todo else "."))
    header = "\n".join(header_lines) + "\n\n"
    return header + body.lstrip("\n")
