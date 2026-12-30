# core/analysis/heuristic_cpp.py
"""Эвристический трек: полная программа любой ценой, честно.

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
- ``progmem_table`` — Z-арифметика lpm свёрнута в именованную таблицу
  `static const uint8_t table[] PROGMEM` (medium);
- ``sram_counter`` — ISR-инкрементируемый 16-битный счётчик назван
  `ticks`/`countdown` (medium), байтовые доступы переписаны на него;
- ``sram_coalesce`` / ``sram_name`` — смежные SRAM-байты слиты в массив
  `g_sram_0x…[]`, одиночные переименованы (medium/low);
- ``isr_frame_fold`` — push/pop и SREG-сохранение ISR свёрнуты (medium).
"""
from __future__ import annotations

import copy as _copy
import re
from dataclasses import dataclass, field, replace
from typing import Any, Mapping, Optional

from core.analysis.arduino_semantic import (
    _sequence, _split_liftoff, _translit_params, _transliterate_function,
    cleanup_translit_lines)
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
    sections: dict[int, str] = field(default_factory=dict)  # entry -> финальный текст тела
    translit_prototypes: dict[int, str] = field(default_factory=dict)  # entry -> строка прототипа
    sram_refs: dict[int, dict[str, Any]] = field(default_factory=dict)  # addr -> план переименования
    # Фильтр пользовательского кода (core/analysis/user_code): классификация
    # функций и тела исключённых (для отчёта code_map; в code не попадают).
    classification: Any = None
    excluded_sections: dict[int, str] = field(default_factory=dict)

    def has_todo(self) -> bool:
        return "TODO(native)" in self.code

    def as_dict(self) -> dict[str, Any]:
        return {
            "guesses": [g.as_dict() for g in self.guesses],
            "problems": list(self.problems),
            "provenance": {f"0x{e:04X}": t for e, t in sorted(self.provenance.items())},
            "todo_free": not self.has_todo(),
            "sram_refs": {f"0x{a:04X}": dict(info) for a, info in sorted(self.sram_refs.items())},
            "user_code": (self.classification.to_dict()
                          if self.classification is not None else None),
            "excluded_functions": [f"0x{e:04X}" for e in sorted(self.excluded_sections)],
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


def _stub_definition(proto: str, addr: int, reason: str) -> str:
    """Пустое определение-заглушка по прототипу исключённой функции.

    Голый прототип вызываемой из пользовательских тел fn_0x… в скетче не
    линкуется (такого символа в Arduino IDE нет): нужна хоть какая-то
    дефиниция с той же сигнатурой. Тело честно помечено GUESS stub_body.
    """
    m = re.match(
        r"^static\s+([\w:\*]+)\s+fn_0x[0-9A-Fa-f]+\(([^)]*)\)\s*;?\s*$",
        proto.strip())
    if not m:
        return proto.strip()
    ret, params = m.group(1), m.group(2).strip()
    if params in ("", "void"):
        params_out = "void"
    elif params == "...":
        params_out = "uint8_t arg0, ..."
    else:
        params_out = params
    body = "" if ret == "void" else "return 0;"
    safe_reason = str(reason or "").replace("*/", "* /")
    return (f"static {ret} fn_0x{addr:04X}({params_out}) "
            f"{{ /* GUESS stub_body @0x{addr:04X}: {safe_reason}; "
            f"тело вне пользовательского скетча не перенесено */ {body} }}")


def build_heuristic_cpp(program: Any, *, f_cpu: int = 0, user_only: bool = True,
                        classification: Any = None) -> HeuristicResult:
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

    # Параметры/ширины транслитерации предвычисляем для ВСЕХ функций до
    # эмиссии тел: иначе вызывающая функция с меньшим адресом получала
    # пустые аргументы callee с большим адресом (его параметры попадали в
    # ctx только после собственной транслитерации) — «too few arguments».
    translit_params: dict[int, list[int]] = dict(lifted_params)
    translit_widths: dict[int, int] = dict(lifted_widths)
    for entry in sorted(program.functions):
        _st = statuses.get(entry, {})
        _kind = blocks.get(entry)
        _strict_ok = (_kind is not None and _kind[0] == "def"
                      and str(_st.get("status") or "") == STATUS_OK)
        if _strict_ok:
            continue
        _seq = _sequence(program, entry)
        if not _seq:
            translit_params[entry] = []
            translit_widths[entry] = 0
        else:
            translit_params[entry] = _translit_params(_seq)
            translit_widths[entry] = 1

    names = {entry: _fn_name(entry) for entry in sorted(program.functions)}
    idioms: list[dict[str, Any]] = []
    translit_ctx: dict[str, Any] = {
        "fn_names": names, "param_regs": translit_params,
        "widths": translit_widths, "defines": set(),
        "uses_stack": False, "idioms": idioms, "f_cpu": f_cpu,
    }

    sections: list[str] = []
    section_by_entry: dict[int, str] = {}
    translit_prototype_by_entry: dict[int, str] = {}
    replaced_translit: set[int] = set()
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
            if block is not None:
                # Снять флаговую бухгалтерию транслитерации в источнике:
                # heuristic.cpp читается человеком и идёт в merged/скетч.
                # У ISR push/pop не трогаем — их сворачивает _fold_isr_frame.
                block = cleanup_translit_lines(
                    block, drop_temp_decls=False, drop_sem_stack=not is_isr)
            return block

        if kind_lines is not None and kind_lines[0] == "def" and status == STATUS_OK:
            _kind, block = kind_lines
            if is_isr:
                result.guesses.append(Guess(entry, entry, "sem_isr_plain", "medium",
                                            "тело ISR обычной функцией; вектор в C++-программе не доказан"))
                block = [block[0] + "  // GUESS sem_isr_plain"] + list(block[1:])
            result.provenance[entry] = "strict_lift"
            section_text = "\n".join(block)
            sections.append(section_text)
            section_by_entry[entry] = section_text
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
            section_by_entry[entry] = stub
            continue
        extra_prototypes.append(_rename_proto_params(block[1] + ";"))
        translit_prototype_by_entry[entry] = _rename_proto_params(block[1] + ";")
        replaced_translit.add(entry)
        result.guesses.append(Guess(
            entry, entry, "sem_transliteration", "medium",
            f"лифтер: {status}" + (f" ({reason})" if reason else "")))
        if is_isr:
            result.guesses.append(Guess(entry, entry, "sem_isr_plain", "medium",
                                        "ISR перенесена транслитерацией обычной функцией"))
        result.provenance[entry] = "sem_transliteration"
        section_text = "\n".join(block)
        sections.append(section_text)
        section_by_entry[entry] = section_text

    # --- Фильтр пользовательского кода --------------------------------------
    # Тела ядра Arduino/библиотек/загрузчика в трек не попадают (иначе ради
    # 151-строчного скетча лифтится 19 тысяч строк ядра). Классификация —
    # core/analysis/user_code; исключённые тела сохраняются в
    # result.excluded_sections только для отчёта code_map.
    _classification = classification
    excluded_addrs: set[int] = set()
    all_translit_protos: dict[int, str] = dict(translit_prototype_by_entry)
    if user_only and (_classification is None or not _classification.user):
        # Классификация без тел (конвейер) могла не определить setup/loop по
        # IR — повторяем с телами: текстовый фолбэк надёжнее пустого фильтра.
        try:
            from core.analysis.user_code import classify_program
            _with_bodies = classify_program(program, bodies=dict(section_by_entry))
        except Exception as exc:  # фильтр не должен ронять трек
            result.problems.append(
                f"классификация пользовательского кода не удалась ({exc}) — вывод полный")
            _with_bodies = None
        if _with_bodies is not None and (_classification is None
                                         or _with_bodies.user):
            _classification = _with_bodies
    if user_only and _classification is not None and _classification.user:
        excluded_addrs = set(_classification.excluded_addrs)
        result.classification = _classification
        result.excluded_sections = {
            e: t for e, t in section_by_entry.items() if e in excluded_addrs}
        for e in excluded_addrs:
            section_by_entry.pop(e, None)
            result.provenance.pop(e, None)
        result.guesses = [g for g in result.guesses
                          if g.entry == 0 or g.entry not in excluded_addrs]
        translit_prototype_by_entry = {
            e: p for e, p in translit_prototype_by_entry.items()
            if e not in excluded_addrs}
        replaced_translit -= excluded_addrs
        extra_prototypes = [translit_prototype_by_entry[e]
                            for e in sorted(translit_prototype_by_entry)]
    elif user_only and _classification is not None:
        _diag = "; ".join(_classification.diagnostics)
        result.problems.append(
            "классификация не определила пользовательский код (setup/loop)"
            + (f": {_diag}" if _diag else "") + " — вывод полный")
        # Классификацию сохраняем: диагностика нужна вызывающим (GUI/конвейер)
        # витриной — молчаливый откат на полный вывод недопустим.
        result.classification = _classification
        _classification = None

    # --- S2 v2: ISR-кадр, PROGMEM-таблицы, SRAM-имена ---------------------------
    extra_globals: list[str] = []
    for entry in sorted(section_by_entry):
        fn = program.functions[entry]
        if result.provenance.get(entry) == "sem_transliteration" and getattr(fn, "is_isr", False):
            folded, did_fold = _fold_isr_frame(section_by_entry[entry])
            if did_fold:
                section_by_entry[entry] = folded
                result.guesses.append(Guess(
                    entry, entry, "isr_frame_fold", "medium",
                    "push/pop и SREG-сохранение ISR свёрнуты (контекст даёт железо)"))
    table_infos: dict[int, dict[str, Any]] = {}
    for entry in sorted(section_by_entry):
        if result.provenance.get(entry) != "strict_lift":
            continue
        if "pgm_read_byte" not in section_by_entry[entry]:
            continue
        info = _detect_progmem_table(program, entry)
        if info is not None:
            table_infos[entry] = info
    if table_infos:
        bases = sorted({info["base"] for info in table_infos.values()})
        names_by_base = {
            base: ("table" if len(bases) == 1 else f"table_0x{base:04X}") for base in bases
        }
        emitted_bases: set[int] = set()
        for entry, info in sorted(table_infos.items()):
            base = info["base"]
            table_name = names_by_base[base]
            if base not in emitted_bases:
                emitted_bases.add(base)
                values = ", ".join(f"0x{b:02X}" for b in info["bytes"])
                extra_globals.append(
                    f"static const uint8_t {table_name}[] PROGMEM = {{{values}}};"
                    f"  /* GUESS progmem_table @0x{base:04X} */")
            rewritten = _rewrite_progmem_section(
                section_by_entry[entry], entry, table_name, info)
            if rewritten is not None:
                section_by_entry[entry] = rewritten
                result.guesses.append(Guess(
                    entry, entry, "progmem_table", "medium",
                    f"lpm-таблица @{base:04X} ({len(info['bytes'])} байт) named {table_name}"))
    sections = [section_by_entry[e] for e in sorted(section_by_entry)]
    sram_texts: list[str] = list(prologue)
    if excluded_addrs:
        # Прототипы исключённых функций из пролога не должны тянуть за собой
        # SRAM-объекты ядра (timer0_millis и т.п.) в пользовательские имена.
        _proto_re = re.compile(r"^static\s+[\w:\*]+\s+fn_0x([0-9A-Fa-f]+)\s*\(")
        sram_texts = [
            ln for ln in sram_texts
            if not (m := _proto_re.match(ln.strip()))
            or int(m.group(1), 16) not in excluded_addrs]
    sram_refs, sram_guesses = _detect_sram_claims(
        program, sram_texts + sections)
    result.guesses.extend(sram_guesses)
    result.sram_refs = sram_refs
    if sram_refs:
        sections = [_transform_sram_text(s, sram_refs) for s in sections]
        section_by_entry = {e: _transform_sram_text(t, sram_refs)
                            for e, t in section_by_entry.items()}
    if user_only and _classification is not None and _classification.names:
        # Вызовы распознаного ядра — настоящими именами API: pinMode(...),
        # Serial.write(...); Arduino.h подключит их при сборке в IDE.
        from core.analysis.user_code import apply_api_names
        section_by_entry = {e: apply_api_names(t, _classification.names)
                            for e, t in section_by_entry.items()}
        sections = [section_by_entry[e] for e in sorted(section_by_entry)]
    # Финальная декомпиляторная чистка тел: структурированные циклы вместо
    # goto-меток, локальные имена вместо SSA-темпов, load/modify/store ->
    # инкременты. Применяется к обоим источникам тел (native и транслит).
    section_by_entry = {e: _polish_section(t)
                        for e, t in section_by_entry.items()}
    sections = [section_by_entry[e] for e in sorted(section_by_entry)]
    result.sections = dict(section_by_entry)
    result.translit_prototypes = dict(translit_prototype_by_entry)

    lines = [
        "// Эвристический C++-трек: полная программа из того же IR.",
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
    if user_only and _classification is not None:
        def _hx(a: Optional[int]) -> str:
            return f"0x{a:04X}" if a is not None else "?"
        lines.append(
            f"// Код пользователя (скетч): функций {len(_classification.user)} "
            f"(setup @ {_hx(_classification.setup_addr)}, loop @ {_hx(_classification.loop_addr)}); "
            f"тел исключено — ядро {len(_classification.core)}, "
            f"библиотеки {len(_classification.library)}, "
            f"недостижимых {len(_classification.unreachable)} (детали — code_map).")
    # Пролог лифтера без его шапки: включает avr/pgmspace при lpm, __sram_*,
    # стак-хелпер и прототипы strict_lift-функций (дубли с транслитерацией
    # отфильтрованы ниже по имени).
    clean_prologue = [ln for ln in prologue if ln.strip() != "#include <stdint.h>"]
    # Прототипы лифтера для тел, заменённых транслитерацией, дублируют
    # translit-прототипы с другой сигнатурой — убираем лифтерные.
    if replaced_translit:
        drop_re = re.compile(
            r"^static\s+\w+\s+fn_0x([0-9A-Fa-f]+)\s*\(")
        clean_prologue = [
            ln for ln in clean_prologue
            if not (m := drop_re.match(ln.strip()))
            or int(m.group(1), 16) not in replaced_translit
        ]
    if excluded_addrs:
        _drop_re = re.compile(r"^static\s+[\w:\*]+\s+fn_0x([0-9A-Fa-f]+)\s*\(")
        clean_prologue = [
            ln for ln in clean_prologue
            if not (m := _drop_re.match(ln.strip()))
            or int(m.group(1), 16) not in excluded_addrs]
    if sram_refs:
        clean_prologue = _transform_sram_decls(clean_prologue, sram_refs)
    # параметры прототипов — теми же именами, что в отполированных телах
    clean_prologue = [_rename_proto_params(ln) for ln in clean_prologue]
    lines += clean_prologue
    if extra_globals:
        lines += extra_globals + [""]
        if not any("#include <avr/pgmspace.h>" in ln for ln in lines):
            at = next((i for i, ln in enumerate(lines)
                       if ln.strip() == "#include <avr/interrupt.h>"), 4)
            lines.insert(at + 1, "#include <avr/pgmspace.h>")
    if translit_ctx["defines"]:
        lines += sorted(translit_ctx["defines"])
    # ctx["uses_stack"] транслитерации живёт в локальной копии ctx и сюда не
    # долетает — смотрим наличие __sem_stack в самих телах.
    if translit_ctx.get("uses_stack") or "__sem_stack" in "\n".join(sections):
        lines += ["static uint8_t __sem_stack[256];", "static uint8_t __sem_sp = 0;", ""]
    if extra_prototypes:
        lines += extra_prototypes + [""]
    if user_only and _classification is not None and excluded_addrs:
        joined_user = "\n".join(sections)
        named_used = any(f"{n}(" in joined_user
                         for n in _classification.names.values())
        if named_used and not any("#include <Arduino.h>" in ln for ln in lines):
            at = next((i for i, ln in enumerate(lines)
                       if ln.strip() == "#include <avr/interrupt.h>"), 4)
            lines.insert(at + 1, "#include <Arduino.h>")
        proto_by_entry: dict[int, str] = dict(all_translit_protos)
        _proto_line_re = re.compile(
            r"^static\s+[\w:\*]+\s+fn_0x([0-9A-Fa-f]+)\([^)]*\)\s*;\s*$")
        for ln in prologue:
            m = _proto_line_re.match(ln.strip())
            if m:
                proto_by_entry.setdefault(int(m.group(1), 16), ln.strip())
        lines.append("// --- Тела вне пользовательского скетча не реконструируются ---")
        lines.append("// Ядро Arduino/библиотеки подключит Arduino IDE; что именно исключено:")
        excluded_map = _classification.excluded
        for addr in sorted(excluded_addrs):
            reason = excluded_map.get(addr, "")
            name = _classification.names.get(addr)
            if name:
                lines.append(f"//   {name}  (@0x{addr:04X}) — {reason}")
            elif addr in proto_by_entry and re.search(
                    rf"\bfn_0x{addr:04X}\s*\(", joined_user):
                proto = proto_by_entry[addr]
                # Прототип без параметров, а вызовы в пользовательских телах
                # передают аргументы (общий хвост либgcc/проводки): честный
                # void() не скомпилируется — объявляем вариадиком.
                if re.search(rf"\bfn_0x{addr:04X}\s*\(\s*[^)\s]", joined_user):
                    proto = re.sub(r"\(\s*void\s*\)", "(...)", proto)
                # Голый прототип не линкуется: даём пустое определение с
                # той же сигнатурой (GUESS stub_body, см. _stub_definition).
                lines.append(_stub_definition(
                    _rename_proto_params(proto), addr, reason))
            else:
                lines.append(f"//   fn_0x{addr:04X} — {reason}")
        lines.append("")
    for section in sections:
        lines.append("")
        lines.append(section)
    result.code = "\n".join(lines) + "\n"
    return result


# --- S2 v2: сворачивание ISR, PROGMEM-таблицы, SRAM-имена ------------------------

def _try_int(token: Any) -> Optional[int]:
    try:
        return int(str(token).strip(), 0)
    except (TypeError, ValueError):
        return None


def _flash_byte(program: Any, address: int) -> Optional[int]:
    flash = getattr(program, "flash", None)
    if flash is None:
        return None
    value = None
    try:
        value = flash.get(address) if hasattr(flash, "get") else (
            flash[address] if 0 <= address < len(flash) else None)
    except Exception:
        return None
    return (int(value) & 0xFF) if value is not None else None


def _rename_proto_params(ln: str) -> str:
    """Имена параметров in_rN в прототипах -> arg/arg_hi/arg_rN (как в телах)."""
    if "(" not in ln or "fn_0x" not in ln:
        return ln
    ln = re.sub(r"\bin_r25\b", "arg_hi", ln)
    ln = re.sub(r"\bin_r24\b", "arg", ln)
    return re.sub(r"\bin_r(\d+)\b", r"arg_r\1", ln)


def _polish_section(text: str) -> str:
    """Читаемая чистка тела секции (сигнатура + тело в скобках).

    Презентационный слой `readable_cpp` (SSA-коалесценция строгих тел,
    транслитерационная env-чистка с восстановлением объявлений темпов,
    переименование флагов словами, переиндент) поверх прежней
    декомпиляторной чистки. При ошибке — исходный текст: чистка не
    имеет права ломать трек.
    """
    try:
        from core.analysis.readable_cpp import readable_section

        return readable_section(text)
    except Exception:
        return text


def _fold_isr_frame(section: str) -> tuple[str, bool]:
    """Убрать push/pop стековой рамки транслитерации и SREG-сейв ISR."""
    lines = section.splitlines()
    if not any("__sem_stack[" in ln for ln in lines):
        return section, False
    out: list[str] = []
    for ln in lines:
        if "__sem_stack[" in ln:
            continue
        if re.match(r"\s*r\d+\s*=\s*REG_IO_0x3F\s*;", ln):  # сохранение SREG
            continue
        if re.match(r"\s*SREG\s*=\s*r\d+\s*;", ln):  # восстановление SREG
            continue
        out.append(ln)
    for i, ln in enumerate(out):
        if ln.strip() == "{":
            out.insert(i + 1,
                       "    /* GUESS isr_frame_fold: push/pop и SREG-сохранение свёрнуты */")
            break
    return "\n".join(out), True


def _detect_progmem_table(program: Any, entry: int) -> Optional[dict[str, Any]]:
    """Паттерн: andi idx,mask; …; lpm rD,Z при Z = base+idx (шаг 1)."""
    seq = _sequence(program, entry)
    lpm_at = [i for i, (_a, mn, _o, _r) in enumerate(seq) if mn == "lpm"]
    if len(lpm_at) != 1:
        return None
    lpm_idx = lpm_at[0]
    for ai, (_a, mn, ops, _r) in enumerate(seq[:lpm_idx]):
        if mn != "andi" or len(ops) != 2:
            continue
        m = re.fullmatch(r"r(\d+)", ops[0].strip())
        mask = _try_int(ops[1])
        if not m or mask is None or mask <= 0 or mask & (mask + 1):
            continue
        idx_reg = int(m.group(1))
        addresses: list[int] = []
        ok = True
        for idx in range(mask + 1):
            regs: dict[int, int] = {idx_reg: idx}
            carry = 0
            for (_a2, mn2, ops2, _r2) in seq[ai + 1:lpm_idx]:
                advanced = _simulate_z_step_full(mn2, ops2, regs, carry)
                if advanced is None:
                    ok = False
                    break
                regs, carry = advanced
            if not ok or 30 not in regs or 31 not in regs:
                ok = False
                break
            addresses.append((regs[31] << 8) | regs[30])
        if not ok:
            continue
        if any(addresses[i + 1] != addresses[i] + 1 for i in range(len(addresses) - 1)):
            continue
        data = [_flash_byte(program, a) for a in addresses]
        if any(b is None for b in data):
            continue
        return {"base": addresses[0], "bytes": data, "mask": mask, "idx_reg": idx_reg}
    return None


def _simulate_z_step_full(mnemonic: str, ops: list[str], regs: dict[int, int],
                          carry: int) -> Optional[tuple[dict[int, int], int]]:
    """Конкретная симуляция Z-вычисления; None — шаг вне семейства."""

    def reg_no(token: str) -> Optional[int]:
        m = re.fullmatch(r"r(\d+)", token.strip())
        return int(m.group(1)) if m else None

    def need(r: Optional[int]) -> Optional[int]:
        return regs.get(r) if r is not None else None

    mn = mnemonic
    if mn == "mov" and len(ops) == 2:
        d, s = reg_no(ops[0]), need(reg_no(ops[1]))
        if d is None or s is None:
            return None
        regs[d] = s
        return regs, carry
    if mn == "ldi" and len(ops) == 2:
        d, k = reg_no(ops[0]), _try_int(ops[1])
        if d is None or k is None:
            return None
        regs[d] = k & 0xFF
        return regs, carry
    if mn == "clr" and ops:
        d = reg_no(ops[0])
        if d is None:
            return None
        regs[d] = 0
        return regs, carry
    if mn in ("subi", "sbci", "addi", "adc") and len(ops) == 2:
        # addi в AVR нет — оставлено только для полноты таблицы
        d = reg_no(ops[0])
        v = need(d)
        if d is None or v is None:
            return None
        if mn == "adc":
            s = need(reg_no(ops[1]))
            if s is None:
                return None
            total = v + s + carry
            regs[d] = total & 0xFF
            return regs, 1 if total > 0xFF else 0
        k = _try_int(ops[1])
        if k is None:
            return None
        if mn == "subi":
            regs[d] = (v - k) & 0xFF
            return regs, 1 if v < k else 0
        total = k + carry  # sbci
        regs[d] = (v - total) & 0xFF
        return regs, 1 if v < total else 0
    if mn == "andi" and len(ops) == 2:
        d, k = reg_no(ops[0]), _try_int(ops[1])
        v = need(d)
        if d is None or k is None or v is None:
            return None
        regs[d] = v & k
        return regs, carry
    return None


def _rewrite_progmem_section(section: str, entry: int, table_name: str,
                             info: Mapping[str, Any]) -> Optional[str]:
    lines = section.splitlines()
    if not lines:
        return None
    sig_idx = next(
        (i for i, ln in enumerate(lines)
         if ln.startswith("static ") and f"fn_0x{entry:04X}(" in ln), None)
    if sig_idx is None:
        return None
    idx_param = f"in_r{info['idx_reg']}"
    if idx_param not in lines[sig_idx]:
        return None
    header = lines[0] + "  // GUESS progmem_table"
    return "\n".join([
        header,
        lines[sig_idx],
        "{",
        f"    return pgm_read_byte(&{table_name}[{idx_param} & 0x{int(info['mask']):02X}]);",
        "}",
    ])


def _detect_sram_claims(program: Any, texts: list[str]) -> tuple[dict[int, dict[str, Any]], list[Guess]]:
    joined = "\n".join(texts)
    addrs: set[int] = set()
    for m in re.finditer(r"__sram_0x([0-9A-Fa-f]+)", joined):
        addrs.add(int(m.group(1), 16))
    for m in re.finditer(r"volatile uint8_t \*\)\s*(0x[0-9A-Fa-f]+)", joined):
        a = int(m.group(1), 16)
        if a >= 0x100:
            addrs.add(a)
    refs: dict[int, dict[str, Any]] = {}
    guesses: list[Guess] = []
    claimed: set[int] = set()
    functions = getattr(program, "functions", None) or {}
    # 16-битные счётчики: ISR делает lds A; subi 0xFF/0x01; sts A.
    for entry in sorted(functions):
        if not getattr(functions[entry], "is_isr", False):
            continue
        seq = _sequence(program, entry)
        for i, (_a, mn, ops, _r) in enumerate(seq):
            if mn != "lds" or len(ops) < 2:
                continue
            base = _try_int(ops[1])
            reg = ops[0].strip()
            if base is None:
                continue
            for j in range(i + 1, min(i + 7, len(seq))):
                _a2, mn2, ops2, _r2 = seq[j]
                if mn2 != "subi" or len(ops2) < 2 or ops2[0].strip() != reg:
                    continue
                step = _try_int(ops2[1])
                for k in range(j + 1, min(j + 4, len(seq))):
                    if seq[k][1] == "sts" and len(seq[k][2]) >= 1 \
                            and _try_int(seq[k][2][0]) == base:
                        if step == 0xFF:
                            name, note = "ticks", "ISR инкрементирует 16-битный счётчик"
                        elif step == 0x01:
                            name, note = "countdown", "ISR декрементирует 16-битный счётчик"
                        else:
                            break
                        refs[base] = {"kind": "counter", "name": name, "part": "low"}
                        refs[base + 1] = {"kind": "counter", "name": name, "part": "high"}
                        claimed.update({base, base + 1})
                        addrs.update({base, base + 1})
                        guesses.append(Guess(entry, base, "sram_counter", "medium", note))
                        break
                break
    rest = sorted(addrs - claimed)
    runs: list[list[int]] = []
    for a in rest:
        if runs and a == runs[-1][-1] + 1:
            runs[-1].append(a)
        else:
            runs.append([a])
    for run in runs:
        if len(run) >= 2:
            arr = f"g_sram_0x{run[0]:04X}"
            for off, a in enumerate(run):
                refs[a] = {"kind": "array", "name": arr, "offset": off}
            guesses.append(Guess(0, run[0], "sram_coalesce", "medium",
                                 f"слиты {len(run)} смежных SRAM-байт в массив {arr}"))
        else:
            a = run[0]
            refs[a] = {"kind": "var", "name": f"g_sram_0x{a:04X}"}
            guesses.append(Guess(0, a, "sram_name", "low", "одиночный SRAM-байт переименован"))
    return refs, guesses


_SRAM_TOKEN = r"(?:__sram_0x([0-9A-Fa-f]+)|\*\(\(volatile uint8_t \*\)\s*(0x[0-9A-Fa-f]+)\))"
_SRAM_TOKEN_RE = re.compile(_SRAM_TOKEN)


def _sram_addr_of(match: re.Match) -> Optional[int]:
    text = match.group(1) or match.group(2)
    try:
        return int(text, 16) if text else None
    except ValueError:
        return None


def _sram_read_expr(info: Mapping[str, Any]) -> str:
    if info.get("kind") == "counter":
        return (f"(uint8_t){info['name']}" if info.get("part") == "low"
                else f"(uint8_t)({info['name']} >> 8)")
    if info.get("kind") == "array":
        return f"{info['name']}[{int(info.get('offset') or 0)}]"
    return str(info.get("name") or "")


def _transform_sram_text(text: str, refs: Mapping[int, Mapping[str, Any]]) -> str:
    def repl(m: re.Match) -> str:
        addr = _sram_addr_of(m)
        if addr is None or addr not in refs:
            return m.group(0)
        return _sram_read_expr(refs[addr])

    lhs_re = re.compile(rf"^(\s*)(?:\(\s*)?{_SRAM_TOKEN}\s*\)?\s*=\s*(.+);\s*$")
    out: list[str] = []
    for line in text.splitlines():
        m = lhs_re.match(line)
        if m:
            # группы: 1=indent, 2=__sram hex, 3=raw hex, 4=expr
            addr_text = m.group(2) or m.group(3)
            addr = int(addr_text, 16) if addr_text else None
            info = refs.get(addr) if addr is not None else None
            if info is not None:
                indent, expr = m.group(1), _SRAM_TOKEN_RE.sub(repl, m.group(4))
                name = str(info["name"])
                if info.get("kind") == "counter" and info.get("part") == "low":
                    out.append(f"{indent}{name} = (uint16_t)(({name} & 0xFF00u) | (uint8_t)({expr}));")
                elif info.get("kind") == "counter":
                    out.append(f"{indent}{name} = (uint16_t)(({name} & 0x00FFu) | ((uint8_t)({expr}) << 8));")
                elif info.get("kind") == "array":
                    out.append(f"{indent}{name}[{int(info.get('offset') or 0)}] = {expr};")
                else:
                    out.append(f"{indent}{name} = {expr};")
                continue
        out.append(_SRAM_TOKEN_RE.sub(repl, line))
    return "\n".join(out)


def _transform_sram_decls(lines: list[str],
                          refs: Mapping[int, Mapping[str, Any]]) -> list[str]:
    lengths: dict[str, int] = {}
    for info in refs.values():
        lengths[str(info.get("name"))] = lengths.get(str(info.get("name")), 0) + 1
    out: list[str] = []
    emitted: set[str] = set()
    decl_re = re.compile(r"^\s*static uint8_t __sram_0x([0-9A-Fa-f]+)\s*;")
    for ln in lines:
        m = decl_re.match(ln)
        if not m:
            out.append(ln)
            continue
        addr = int(m.group(1), 16)
        info = refs.get(addr)
        if info is None:
            out.append(ln)
            continue
        name = str(info["name"])
        if name in emitted:
            continue  # остальные байты объекта уже объявлены одним объектом
        emitted.add(name)
        if info.get("kind") == "counter":
            out.append(f"static uint16_t {name};  /* GUESS sram_counter */")
        elif info.get("kind") == "array":
            out.append(f"static uint8_t {name}[{lengths.get(name, 1)}];  /* GUESS sram_coalesce */")
        else:
            out.append(f"static uint8_t {name};  /* GUESS sram_name */")
    # Объекты, встретившиеся только сырыми указателями (без __sram-объявления).
    for info in refs.values():
        name = str(info["name"])
        if name in emitted:
            continue
        emitted.add(name)
        if info.get("kind") == "counter":
            out.append(f"static uint16_t {name};  /* GUESS sram_counter */")
        elif info.get("kind") == "array":
            out.append(f"static uint8_t {name}[{lengths.get(name, 1)}];  /* GUESS sram_coalesce */")
        else:
            out.append(f"static uint8_t {name};  /* GUESS sram_name */")
    return out
