# core/analysis/heuristic_cpp.py
"""S2 (план v2): эвристический трек — полная программа любой ценой, честно.

Строгий лифтер (`ir_native_cpp`) отказывается лифтить недоказуемое
(fallback_ir / native_partial с TODO). Эвристический движок собирает из
того же IR *полную* C++-программу: доказанные тела берутся как есть,
недоказанное досочивается регистровой транслитерацией (`arduino_semantic`
как библиотека приёмов). Каждое отклонение от доказанного пути фиксируется
в `guesses` (адрес, приём, уверенность) и помечается в коде `GUESS <приём>`.
Файл целиком — UNVERIFIED: полнота здесь не доказательство.

Приёмы (techniques):
- ``strict_lift`` — тело из строгого лифтера без TODO (уверенность high);
- ``sem_transliteration`` — регистровая транслитерация fallback/partial
  функции целиком (medium): семантика регистров и флагов — модель,
  а не доказательство; сигнатура — по live-in ABI-регистрам;
- ``sem_isr_plain`` — тело ISR обычной функцией (medium): в скетче это
  станет ``ISR(...)``, здесь вектор не доказан;
- ``stub_body`` — пустая функция без инструкций (low), тело не выдумывается.
"""
from __future__ import annotations

import copy as _copy
import re
from dataclasses import dataclass, field, replace
from typing import Any, Optional

from core.analysis.arduino_semantic import _sequence, _split_liftoff, _transliterate_function
from core.analysis.ir_native_cpp import STATUS_FALLBACK, STATUS_OK, lift_program

HEURISTIC_GENERATOR = "heuristic_cpp"
HEURISTIC_GENERATOR_VERSION = "1"
HEURISTIC_MARKER = "// RECONSTRUCTION_STATUS: HEURISTIC_UNVERIFIED"

_CONFIDENCE = {"high": 0.9, "medium": 0.55, "low": 0.25}


@dataclass
class Guess:
    entry: int
    address: int
    technique: str
    confidence: str = "medium"
    note: str = ""

    def as_dict(self) -> dict[str, Any]:
        return {
            "entry": f"0x{self.entry:04X}", "address": f"0x{self.address:04X}",
            "technique": self.technique, "confidence": self.confidence,
            "score": _CONFIDENCE.get(self.confidence, 0.0), "note": self.note,
        }


@dataclass
class HeuristicResult:
    code: str = ""
    guesses: list[Guess] = field(default_factory=list)
    problems: list[str] = field(default_factory=list)
    provenance: dict[int, str] = field(default_factory=dict)  # entry -> technique

    def has_todo(self) -> bool:
        return "TODO(native)" in self.code

    def as_dict(self) -> dict[str, Any]:
        return {
            "guesses": [g.as_dict() for g in self.guesses],
            "problems": list(self.problems),
            "provenance": {f"0x{e:04X}": t for e, t in sorted(self.provenance.items())},
            "todo_free": not self.has_todo(),
        }


def _isr_unflagged(program: Any) -> Any:
    """Копия программы со снятым is_isr (иначе лифтер отказывает ISR-функциям)."""
    fns = getattr(program, "functions", None) or {}
    copied = {
        entry: (replace(fn, is_isr=False) if getattr(fn, "is_isr", False) else fn)
        for entry, fn in fns.items()
    }
    try:
        return replace(program, functions=copied)
    except TypeError:
        lifted = _copy.copy(program)
        lifted.functions = copied
        return lifted


def _fn_name(entry: int) -> str:
    return f"fn_0x{entry:04X}"


def build_heuristic_cpp(program: Any, *, f_cpu: int = 0) -> HeuristicResult:
    """Полная (эвристическая) C++-программа по IRProgram. Никогда не падает
    молча: каждая функция получает тело, каждое отклонение — запись в guesses."""
    result = HeuristicResult()
    if program is None or not getattr(program, "functions", None):
        result.problems.append("IRProgram пуст: эвристическая программа не собрана")
        result.code = ("// Эвристический трек: функций нет — собирать нечего.\n"
                       + HEURISTIC_MARKER + "\n")
        return result

    f_cpu = int(f_cpu or getattr(program, "f_cpu", 0) or 16_000_000)
    lifted_program = _isr_unflagged(program)
    lifted = lift_program(lifted_program, semantic=True)
    prologue, blocks = _split_liftoff(lifted.code)
    statuses: dict[int, dict[str, Any]] = {}
    for st in lifted.statuses or []:
        try:
            statuses[int(str(st.get("entry")), 0)] = st
        except (TypeError, ValueError, AttributeError):
            continue

    # Параметры/ширины из прототипов лифтера — общий контекст транслитерации.
    lifted_widths: dict[int, int] = {}
    lifted_params: dict[int, list[int]] = {}
    for m in re.finditer(r"static (\w+) fn_0x([0-9A-Fa-f]+)\(([^)]*)\)\s*;", lifted.code):
        typ, addr_text, params_text = m.groups()
        entry = int(addr_text, 16)
        lifted_widths[entry] = {"void": 0, "uint8_t": 1, "uint16_t": 2, "uint32_t": 4}.get(typ, 1)
        lifted_params[entry] = [int(x) for x in re.findall(r"in_r(\d+)", params_text)]

    names = {entry: _fn_name(entry) for entry in sorted(program.functions)}
    idioms: list[dict[str, Any]] = []
    translit_ctx: dict[str, Any] = {
        "fn_names": names, "param_regs": dict(lifted_params),
        "widths": dict(lifted_widths), "defines": set(),
        "uses_stack": False, "idioms": idioms, "f_cpu": f_cpu,
    }

    sections: list[str] = []
    extra_prototypes: list[str] = []
    for entry in sorted(program.functions):
        fn = program.functions[entry]
        orig_name = str(getattr(fn, "name", "") or _fn_name(entry))
        is_isr = bool(getattr(fn, "is_isr", False))
        st = statuses.get(entry, {})
        status = str(st.get("status") or STATUS_FALLBACK)
        reason = str(st.get("reason") or "")
        kind_lines = blocks.get(entry)

        def _translit(reason_text: str) -> Optional[list[str]]:
            block = _transliterate_function(
                program, entry, names[entry], translit_ctx, reason=reason_text)
            return block

        if kind_lines is not None and kind_lines[0] == "def" and status == STATUS_OK:
            _kind, block = kind_lines
            if is_isr:
                result.guesses.append(Guess(entry, entry, "sem_isr_plain", "medium",
                                            "тело ISR обычной функцией; вектор в C++-программе не доказан"))
                block = [block[0] + "  // GUESS sem_isr_plain"] + list(block[1:])
            result.provenance[entry] = "strict_lift"
            sections.append("\n".join(block))
            continue

        # fallback / partial: тело целиком транслитерацией (без TODO).
        block = _translit(reason or status)
        if block is None:
            stub = (
                f"// {_fn_name(entry)} ({orig_name}) @ 0x{entry:04X} — GUESS stub_body: "
                f"инструкций не перенесено ({reason or status})\n"
                f"static void {_fn_name(entry)}(void)\n{{\n}}"
            )
            result.guesses.append(Guess(entry, entry, "stub_body", "low",
                                        f"пустой AFTER stub: {reason or status}"))
            result.provenance[entry] = "stub_body"
            result.problems.append(
                f"0x{entry:04X} {orig_name}: тело не восстановлено даже эвристически (stub)")
            sections.append(stub)
            continue
        extra_prototypes.append(block[1] + ";")
        result.guesses.append(Guess(
            entry, entry, "sem_transliteration", "medium",
            f"лифтер: {status}" + (f" ({reason})" if reason else "")))
        if is_isr:
            result.guesses.append(Guess(entry, entry, "sem_isr_plain", "medium",
                                        "ISR перенесена транслитерацией обычной функцией"))
        result.provenance[entry] = "sem_transliteration"
        sections.append("\n".join(block))

    lines = [
        "// Эвристический C++-трек (план v2 §S2): полная программа из того же IR.",
        HEURISTIC_MARKER,
        "// UNVERIFIED: полнота не есть доказательство. Доказанные тела — strict_lift;",
        "// fallback/partial досочены транслитерацией (GUESS sem_transliteration).",
        f"// native_ok тел: {sum(1 for t in result.provenance.values() if t == 'strict_lift')}"
        f"/{len(result.provenance)}; догадок: {len(result.guesses)}.",
        "#include <stdint.h>",
        "#include <avr/io.h>",
        "#include <avr/interrupt.h>",
        "",
    ]
    # Пролог лифтера без его шапки: включает avr/pgmspace при lpm, __sram_*,
    # стак-хелпер и прототипы strict_lift-функций (дубли с транслитерацией
    # отфильтрованы ниже по имени).
    clean_prologue = [ln for ln in prologue if ln.strip() != "#include <stdint.h>"]
    lines += clean_prologue
    if translit_ctx["defines"]:
        lines += sorted(translit_ctx["defines"])
    # ctx["uses_stack"] транслитерации живёт в локальной копии ctx и сюда не
    # долетает — смотрим наличие __sem_stack в самих телах.
    if translit_ctx.get("uses_stack") or "__sem_stack" in "\n".join(sections):
        lines += ["static uint8_t __sem_stack[256];", "static uint8_t __sem_sp = 0;", ""]
    if extra_prototypes:
        lines += extra_prototypes + [""]
    for section in sections:
        lines.append("")
        lines.append(section)
    result.code = "\n".join(lines) + "\n"
    return result
