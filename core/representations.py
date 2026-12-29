# core/representations.py
"""Архитектура представлений объекта (политика, docs/POLICY.md, ревизия 3).

Пользователь видит ровно три представления прошивки:

- ``pseudo_c`` — pseudo-C для читаемости и понимания логики; собираться
  не обязан и в сборку не входит;
- ``sketch`` — готовый C++-скетч (``<проект>.ino``); обязан собираться в HEX;
- ``native`` — нативный код Arduino (``native.cpp``); обязан собираться в HEX.

Прежняя таксономия «строгий / эвристический / merged / C-скелет» как
представления пользователя отменена: строгий лифтер, эвристический
строитель и DREAD-слияние — внутренние стратегии генерации (движки),
питающие эти три представления, а не отдельные объекты.

Каждое представление может существовать в двух вариантах генерации:

- **A** — детерминированный: воспроизводимая генерация движками
  приложения, доказательства — по построению/верификацией;
- **B** — недетерминированный: догадки, LLM или сторонний инструмент
  декомпиляции/генерации (их собственные pseudo-C/C++). Вариант B
  признаётся эквивалентным только после доказательства функциональной
  эквивалентности детерминированной верификацией; до доказательства он
  — кандидат (UNVERIFIED), а наблюдаемая схожесть без доказательства
  эквивалентности PASS не даёт.

Legacy-имена вариантов старых проектов (strict/heuristic/merged/
c_skeleton/cpp) здесь только читаются: они нормализуются в ближайшее
представление для маршрутизации диагностик и не порождаются заново.

Qt-независимый модуль: работает и в GUI, и в headless-конвейере.
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Optional

REP_PSEUDO_C = "pseudo_c"
REP_SKETCH = "sketch"
REP_NATIVE = "native"

REPRESENTATIONS = (REP_PSEUDO_C, REP_SKETCH, REP_NATIVE)

MODE_A = "A"   # детерминированный (движки приложения)
MODE_B = "B"   # недетерминированный (догадки / LLM / сторонний инструмент)

# Как прежние имена вариантов (файлы треков в старых проектах) ложатся на
# новые представления — только для чтения/маршрутизации, не для генерации.
LEGACY_VARIANT_TO_REPRESENTATION = {
    "pseudo": REP_PSEUDO_C,
    "strict": REP_NATIVE,
    "cpp_strict": REP_NATIVE,
    "heuristic": REP_NATIVE,
    "cpp_heuristic": REP_NATIVE,
    "merged": REP_SKETCH,
    "merged_cpp": REP_SKETCH,
    "c_skeleton": REP_NATIVE,
    "cpp": REP_NATIVE,
    "native_cpp": REP_NATIVE,
    "sketch_ready": REP_SKETCH,
    "ready_sketch": REP_SKETCH,
}

_SOURCE_RE = re.compile(r"[^a-z0-9_]+")
_CANDIDATE_RE = re.compile(
    r"^(pseudo_c|sketch|native)_(a|b)(?:_([a-z0-9_]+))?$")


@dataclass(frozen=True)
class RepresentationSpec:
    """Одно представление объекта: файл и собираемость."""

    rep_id: str
    filename: Optional[str]        # None у sketch — имя проекта + ".ino"
    compilable: bool
    build_kind: Optional[str]      # "cpp" | "sketch" | None (не собирается)


_SPECS = {
    REP_PSEUDO_C: RepresentationSpec(REP_PSEUDO_C, "pseudo.c", False, None),
    REP_SKETCH: RepresentationSpec(REP_SKETCH, None, True, "sketch"),
    REP_NATIVE: RepresentationSpec(REP_NATIVE, "native.cpp", True, "cpp"),
}


def is_representation(value: str) -> bool:
    return str(value or "") in _SPECS


def representation_spec(rep: str) -> Optional[RepresentationSpec]:
    return _SPECS.get(str(rep or ""))


def representation_filename(rep: str, project_name: str = "sketch") -> Optional[str]:
    """Канонический файл представления в каталоге ``reconstructed_src``."""
    spec = representation_spec(rep)
    if spec is None:
        return None
    if spec.filename is not None:
        return spec.filename
    return f"{project_name or 'sketch'}.ino"


def is_compilable_representation(rep: str) -> bool:
    spec = representation_spec(rep)
    return bool(spec and spec.compilable)


def compilable_representations() -> tuple[str, ...]:
    return tuple(r for r in REPRESENTATIONS if _SPECS[r].compilable)


def candidate_variant_name(rep: str, mode: str, source: str = "") -> str:
    """Имя B/A-кандидата, напр. ``native_b_rizin`` / ``sketch_b_llm``.

    Сторонний инструмент или LLM строят собственный вариант представления;
    имя несёт представление, режим и источник — маршрутизация диагностик
    и сборок по такому имени идёт через :func:`normalize_representation`.
    """
    rep_id = normalize_representation(rep) or str(rep or REP_NATIVE)
    mode_id = MODE_B if str(mode or "").upper() == MODE_B else MODE_A
    src = _SOURCE_RE.sub("_", str(source or "").lower()).strip("_")
    return f"{rep_id}_{mode_id.lower()}" + (f"_{src}" if src else "")


def parse_candidate_variant(value: str):
    """(representation, mode, source) из имени кандидата или (None,None,'')."""
    m = _CANDIDATE_RE.match(str(value or "").strip().lower())
    if not m:
        return None, None, ""
    return m.group(1), m.group(2).upper(), (m.group(3) or "")


def normalize_representation(value: str) -> Optional[str]:
    """Имя варианта/кандидата -> id представления (или None, если неизвестно)."""
    text = str(value or "").strip().lower()
    if not text:
        return None
    if text in _SPECS:
        return text
    rep, _mode, _src = parse_candidate_variant(text)
    if rep is not None:
        return rep
    return LEGACY_VARIANT_TO_REPRESENTATION.get(text)


__all__ = [
    "REP_PSEUDO_C", "REP_SKETCH", "REP_NATIVE", "REPRESENTATIONS",
    "MODE_A", "MODE_B", "LEGACY_VARIANT_TO_REPRESENTATION",
    "RepresentationSpec", "is_representation", "representation_spec",
    "representation_filename", "is_compilable_representation",
    "compilable_representations", "candidate_variant_name",
    "parse_candidate_variant", "normalize_representation",
]
