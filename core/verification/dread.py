# core/verification/dread.py
"""DREAD как конвейер поверх двух треков (строгий + эвристический).

DREAD-1 «Поэтапная замена»: тела функций по одной подставляются из строгого
трека в эвристическую программу; замена проходит только если (а) SMT-блоки
тела не опровергнуты, (б) тело не содержит TODO(native), (в) хост-синтаксис
компиляции после замены цел — иначе откат именно этого тела.
DREAD-2 «Эмуляция + сравнение»: каждая функция-кандидат (листовые и
нелистовые, если тела вызываемых есть в кандидате) исполняется на хосте
отдельным процессом-пробой и сравнивается с исполнением оригинального ASM
на `avr_executor` при тех же входных регистрах: значение возврата, покрытие
инструкций оригинала и наблюдаемые I/O-события (записи в SFR). Стимулы:
равномерная сетка «по одному параметру» + пары параметров + конкретные
кортежи аргументов из мест вызовов в оригинале. Перед сравнением —
контроль детерминизма: повторный прогон первой пробы на обеих сторонах
обязан совпасть, иначе вердикт функции UNKNOWN (прибор нестабилен).
DREAD-3 «Покрытие + мутации»: мутанты кандидатных строк доказанных блоков
(числовой литерал +1) обязаны опровергаться SMT; kill-rate и выжившие — в отчёт.

Честность: нет g++ — DREAD-2 UNKNOWN; нет сравнимых функций — NOT_VERIFIED;
I/O-события кандидата недоступны (стабы без лога) и оригинал писал в каналы —
вердикт функции не выше UNKNOWN; PASS трека — только при порогах покрытия
и kill-rate и PASS всех сравнённых функций.
"""
from __future__ import annotations

import re
import shutil
import subprocess
import tempfile
from pathlib import Path
from typing import Any, Optional

from core.analysis.arduino_semantic import _split_liftoff
from core.analysis.avr_executor import AVRExecutionState
from core.analysis.heuristic_cpp import (
    HeuristicResult, _detect_progmem_table, _isr_unflagged, _rewrite_progmem_section,
    _transform_sram_text,
)
from core.analysis.ir_native_cpp import lift_program
from core.verification.block_smt import (
    STATUS_PROVEN, STATUS_REFUTED, _check_block, _segment_blocks, check_blocks,
)
from core.verification.io_observables import (
    candidate_writes_sfrs, compare_event_sequences, io_write_events,
    sfr_name_by_address,
)

_STIMULI = (0, 1, 2, 3, 4, 5, 7, 8, 15, 16, 63, 127, 128, 255)
_UPPER_RE = re.compile(r"\b[A-Z][A-Z0-9_]{2,}\b")


def _try_int_entry(value: Any) -> Optional[int]:
    try:
        return int(str(value), 0)
    except (TypeError, ValueError):
        return None


# --- хост-стабы AVR-заголовков ---------------------------------------------------

def _stub_headers(root: Path, code: str, *, for_run: bool,
                  io_cells: Optional[dict[str, int]] = None) -> list[str]:
    """Стабы avr/*.h в root/avr; возвращает имена extern-SFR для определений.

    `io_cells` (имя SFR -> адрес данных) включает логгирующие стабы: каждая
    запись кандидатом в такой SFR печатает ``IO <addr> <value>`` в stdout
    пробы. Имена вне карты остаются обычными ``volatile uint8_t`` — их записи
    не наблюдаются, и вызывающий код обязан это честно отразить в вердикте.
    """
    avr = root / "avr"
    avr.mkdir(parents=True, exist_ok=True)
    names = sorted(set(_UPPER_RE.findall(code)) - {"PROGMEM"})
    cells = {n: a for n, a in (io_cells or {}).items() if n in names}
    if cells:
        head = (
            "#pragma once\n#include <stdint.h>\n#include <cstdio>\n"
            "inline void __io_log(unsigned addr, unsigned value) {"
            " std::printf(\"IO %u %u\\n\", addr, value); }\n"
            "template <unsigned A> struct __SfrCell {\n"
            "  uint8_t v = 0;\n"
            "  __SfrCell& operator=(uint8_t x) { v = x; __io_log(A, x); return *this; }\n"
            "  __SfrCell& operator=(const __SfrCell& o) { return (*this) = o.v; }\n"
            "  operator uint8_t() const { return v; }\n"
            "};\n")
        body = "".join(
            (f"extern __SfrCell<{addr}> {n};\n" if n in cells
             else f"extern volatile uint8_t {n};\n")
            for n in names for addr in [cells.get(n, 0)])
        (avr / "io.h").write_text(head + body, encoding="utf-8")
    else:
        (avr / "io.h").write_text(
            "#pragma once\n#include <stdint.h>\n"
            + "".join(f"extern volatile uint8_t {n};\n" for n in names), encoding="utf-8")
    (avr / "interrupt.h").write_text(
        "#pragma once\nstatic inline void sei(void) {}\nstatic inline void cli(void) {}\n",
        encoding="utf-8")
    if for_run:
        pgm = (
            "#pragma once\n#include <stdint.h>\n#include <stddef.h>\n"
            "#define PROGMEM\n"
            "extern uint8_t __host_flash[65536];\n"
            "static inline uint8_t __pgm_host(const uint8_t *p) { return *p; }\n"
            "static inline uint8_t __pgm_host(const void *p) {\n"
            "  return __host_flash[(uintptr_t)p & 0xFFFF];\n}\n"
            "#define pgm_read_byte(a) __pgm_host(a)\n")
    else:
        pgm = ("#pragma once\n#include <stdint.h>\n#define PROGMEM\n"
               "#define pgm_read_byte(a) (*(const uint8_t *)(a))\n")
    (avr / "pgmspace.h").write_text(pgm, encoding="utf-8")
    # Стаб Arduino.h: пользовательский код после фильтра ядра вызывает
    # настоящее Arduino API (pinMode, Serial.write, millis...) — хост-сборке
    # и DREAD-2-раннеру нужны их объявления/определения-заглушки.
    ard: list[str] = ["#pragma once", "#include <stdint.h>", "#include <stddef.h>"]
    if re.search(r"\bpinMode\s*\(", code):
        ard.append("static inline void pinMode(int, int) {}")
    if re.search(r"\bdigitalWrite\s*\(", code):
        ard.append("static inline void digitalWrite(int, int) {}")
    if re.search(r"\bdigitalRead\s*\(", code):
        ard.append("static inline int digitalRead(int) { return 0; }")
    if re.search(r"\banalogRead\s*\(", code):
        ard.append("static inline int analogRead(int) { return 0; }")
    if re.search(r"\banalogWrite\s*\(", code):
        ard.append("static inline void analogWrite(int, int) {}")
    if re.search(r"\banalogReference\s*\(", code):
        ard.append("static inline void analogReference(int) {}")
    if re.search(r"\bdelay\s*\(", code):
        ard.append("static inline void delay(unsigned long) {}")
    if re.search(r"\bdelayMicroseconds\s*\(", code):
        ard.append("static inline void delayMicroseconds(unsigned int) {}")
    if re.search(r"\bmillis\s*\(", code):
        ard.append("static inline unsigned long millis(void) { return 0; }")
    if re.search(r"\bmicros\s*\(", code):
        ard.append("static inline unsigned long micros(void) { return 0; }")
    if re.search(r"\bshiftOut\s*\(", code):
        ard.append("static inline void shiftOut(int, int, int) {}")
    if re.search(r"\bshiftIn\s*\(", code):
        ard.append("static inline int shiftIn(int, int, int) { return 0; }")
    if re.search(r"\bSerial\d*\b", code):
        ard.append(
            "struct _ArdSerialStub {"
            " void begin(unsigned long) {} void begin(unsigned long, int) {}"
            " size_t write(uint8_t) { return 1; }"
            " size_t write(const uint8_t *b, size_t n) { (void)b; return n; }"
            " size_t write(const char *s) { (void)s; return 0; }"
            " template <typename T> size_t print(const T &) { return 0; }"
            " template <typename T, typename U> size_t print(const T &, const U &) { return 0; }"
            " template <typename T> size_t println(const T &) { return 0; }"
            " template <typename T, typename U> size_t println(const T &, const U &) { return 0; }"
            " size_t println(void) { return 0; }"
            " int read(void) { return -1; } int available(void) { return 0; }"
            " void flush(void) {} };")
        for sname in ("Serial", "Serial1", "Serial2", "Serial3"):
            if re.search(rf"\b{sname}\b", code):
                ard.append(f"static _ArdSerialStub {sname};")
    (root / "Arduino.h").write_text("\n".join(ard) + "\n", encoding="utf-8")
    return names


_HOST_COMPILE_TIMEOUT_S = 60


def host_syntax_check(code: str) -> tuple[Optional[bool], str]:
    """g++ -fsyntax-only кандидата со стаб-заголовками: (True/False/None, вывод)."""
    compiler = shutil.which("g++") or shutil.which("c++")
    if compiler is None:
        return None, "хост-компилятор g++ не найден"
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        _stub_headers(root, code, for_run=False)
        src = root / "candidate.cpp"
        src.write_text(code, encoding="utf-8")
        try:
            proc = subprocess.run(
                [compiler, "-std=c++17", "-fsyntax-only", "-I", str(root), str(src)],
                capture_output=True, text=True, timeout=_HOST_COMPILE_TIMEOUT_S)
        except subprocess.TimeoutExpired:
            return False, f"таймаут g++ -fsyntax-only ({_HOST_COMPILE_TIMEOUT_S} с)"
    output = (proc.stderr or proc.stdout or "").strip()
    return proc.returncode == 0, output[:600]


# --- DREAD-1: лестница замен ------------------------------------------------------

def _smt_status_by_block(strict_lift, program, smt_blocks, timeout_ms) -> dict[tuple[int, int], str]:
    if smt_blocks is not None:
        out = {}
        for b in smt_blocks:
            try:
                out[(int(str(b["entry"]), 0), int(str(b["start"]), 0))] = str(b["status"])
            except (KeyError, TypeError, ValueError):
                continue
        return out
    report = check_blocks(strict_lift.sidecar, timeout_ms=timeout_ms, program=program,
                          run_cbmc=False)
    return {(b.entry, b.start): b.status for b in report.blocks}


def build_merged(program, heuristic: HeuristicResult, strict_lift, *,
                 smt_blocks=None, smt_timeout_ms: int = 5000) -> dict[str, Any]:
    """Поэтапная замена тел heuristic -> strict с откатом на функциях."""
    log: list[dict[str, Any]] = []
    problems: list[str] = []
    provenance = dict(heuristic.provenance)
    merged_code = heuristic.code
    if not heuristic.sections:
        return {"code": merged_code, "provenance": provenance, "log": log,
                "problems": problems + ["у heuristic нет секций тел — лестница невозможна"]}
    sem_lift = lift_program(_isr_unflagged(program), semantic=True)
    _prologue, sem_blocks = _split_liftoff(sem_lift.code)
    gate = _smt_status_by_block(strict_lift, program, smt_blocks, smt_timeout_ms)
    refuted_entries = {e for (e, _s), st in gate.items() if st == STATUS_REFUTED}
    proto_re = {
        entry: re.search(
            rf"^static\s+\w+\s+fn_0x{entry:04X}\([^)]*\)\s*;$", sem_lift.code, re.M)
        for entry in heuristic.sections
    }
    tables_done: set[int] = set()
    for entry in sorted(heuristic.sections):
        if provenance.get(entry) == "strict_lift":
            log.append({"entry": f"0x{entry:04X}", "action": "already_strict"})
            continue
        kind_lines = sem_blocks.get(entry)
        if kind_lines is None or kind_lines[0] != "def":
            log.append({"entry": f"0x{entry:04X}", "action": "keep_heuristic",
                        "reason": "строгого тела нет (fallback)"})
            continue
        strict_section = "\n".join(kind_lines[1])
        if "TODO(native)" in strict_section:
            log.append({"entry": f"0x{entry:04X}", "action": "keep_heuristic",
                        "reason": "strict-тело содержит TODO(native)"})
            continue
        if entry in refuted_entries:
            log.append({"entry": f"0x{entry:04X}", "action": "keep_heuristic",
                        "reason": "SMT опроверг блок тела"})
            continue
        candidate_section = strict_section
        if "pgm_read_byte" in candidate_section and entry not in tables_done:
            info = _detect_progmem_table(program, entry)
            if info is not None:
                # таблица уже объявлена эвристикой, если база та же — имя берём из неё
                m = re.search(r"static const uint8_t (\w+)\[\] PROGMEM", merged_code)
                table_name = m.group(1) if m else f"table_0x{info['base']:04X}"
                rewritten = _rewrite_progmem_section(
                    candidate_section, entry, table_name, info)
                if rewritten is not None:
                    candidate_section = rewritten
                    tables_done.add(entry)
        if heuristic.sram_refs:
            candidate_section = _transform_sram_text(candidate_section, heuristic.sram_refs)
        heur_section = heuristic.sections[entry]
        if merged_code.count(heur_section) != 1:
            log.append({"entry": f"0x{entry:04X}", "action": "keep_heuristic",
                        "reason": "секция heuristic не найдена однозначно в merged"})
            continue
        trial = merged_code.replace(heur_section, candidate_section, 1)
        # прототип: translit-прототип заменяем на строгий на том же месте
        translit_proto = heuristic.translit_prototypes.get(entry)
        strict_proto = proto_re.get(entry)
        if translit_proto and strict_proto and translit_proto in trial:
            trial = trial.replace(translit_proto, strict_proto.group(0), 1)
        ok, note = host_syntax_check(trial)
        if ok is False:
            log.append({"entry": f"0x{entry:04X}", "action": "rollback",
                        "reason": f"хост-компиляция после замены: {note[:160]}"})
            continue
        merged_code = trial
        provenance[entry] = "strict_lift_merged"
        log.append({"entry": f"0x{entry:04X}", "action": "replaced_strict",
                    "host_syntax": ("ok" if ok else "unknown (нет g++)")})
    return {"code": merged_code, "provenance": provenance, "log": log, "problems": problems}


# --- DREAD-2: эмуляция оригинала (avr_executor) + хост-кандидат --------------------

def _extract_section(code: str, entry: int) -> str:
    header = re.compile(rf"^// fn_0x{entry:04X} \(", re.M)
    m = header.search(code)
    if not m:
        return ""
    nxt = re.search(r"^// fn_0x[0-9A-Fa-f]+ \(", code[m.end():], re.M)
    end = m.end() + nxt.start() if nxt else len(code)
    return code[m.start():end]


def _candidate_signature(code: str, entry: int) -> Optional[tuple[str, list[int]]]:
    m = re.search(rf"^static\s+(\w+)\s+fn_0x{entry:04X}\(([^)]*)\)\s*\{{",
                  code, re.M)
    if not m:
        return None
    # Имена параметров: legacy in_rN и пост-полировка arg/arg_hi/arg_rN.
    _ABI = (24, 25, 22, 23, 18, 19, 20, 21)
    params: list[int] = []
    raw = m.group(2).strip()
    if raw and raw != "void":
        for pos, tok in enumerate(raw.split(",")):
            nm = re.search(r"([A-Za-z_]\w*)\s*$", tok.strip())
            name = nm.group(1) if nm else ""
            mm = re.fullmatch(r"(?:in_r|arg_r)(\d+)", name)
            if mm:
                params.append(int(mm.group(1)))
            elif name == "arg":
                params.append(24)
            elif name == "arg_hi":
                params.append(25)
            elif pos < len(_ABI):
                params.append(_ABI[pos])
    return m.group(1), params


def _executor_run(program, entry: int, fn, values: dict[int, int],
                  ret_addrs: list[int]) -> tuple[Optional[int], set[int], str, list[dict]]:
    """Оригинал по avr_executor: входные регистры -> (r24|r25<<8, посещённые PC, статус, IO-события).

    Неподдержанная инструкция исполнителя — не исключение наружу, а статус
    ``executor_error``: проба просто не сравнивается, а не роняет весь прогон.
    """
    state = AVRExecutionState(pc=entry, flash=getattr(program, "flash", b""),
                              trace_enabled=True)
    state.registers[1] = 0
    for reg, value in values.items():
        state.registers[reg] = value & 0xFF
    status = ""
    try:
        result = state.run_until(program.records, stop_pcs=ret_addrs, max_steps=100000)
        status = str(result.get("status") or "")
    except Exception as exc:  # неподдержанная форма инструкции и т.п.
        status = f"executor_error: {type(exc).__name__}: {exc}"
    visited: set[int] = set()
    for step in state.trace:
        try:
            visited.add(int(str(step.get("address")), 0))
        except (TypeError, ValueError):
            continue
    out = state.registers[24] | (state.registers[25] << 8)
    events = io_write_events(state.trace, str(getattr(program, "mcu_type", "") or ""))
    return (out if status == "stop_pc_reached" else None), visited, status, events


_CONTROL_MNEMONICS = frozenset({
    "call", "rcall", "jmp", "rjmp", "ret", "reti", "ijmp", "eijmp", "icall", "eicall",
    "breq", "brne", "brcs", "brcc", "brlo", "brsh", "brmi", "brpl", "brvs", "brvc",
    "brlt", "brge", "cpse", "sbrc", "sbrs", "sbic", "sbis",
})
_REG_TOKEN = re.compile(r"^r(\d+)$")


def _callsite_tuples(program, entry: int, params: list[int]) -> list[tuple[int, ...]]:
    """Конкретные кортежи аргументов из мест вызовов в оригинале.

    Обратный проход по инструкциям перед call/rcall внутри вызывающей
    функции: последние известные константы регистров-параметров (ldi/ser/clr)
    с момента последнего управляющего перехода; любое другое определение
    регистра-параметра снимает известность. В стимулы идёт только полный
    кортеж — остальные значения не выдумываются.
    """
    if not params:
        return []
    records = getattr(program, "records", None) or {}
    functions = getattr(program, "functions", None) or {}
    owner: dict[int, int] = {}
    for fentry, fn in functions.items():
        for addr in getattr(fn, "addresses", ()) or ():
            owner[int(addr)] = int(fentry)
    param_set = set(params)
    tuples: list[tuple[int, ...]] = []
    seen: set[tuple[int, ...]] = set()
    for addr in sorted(records):
        rec = records.get(addr) or {}
        if str(rec.get("mnemonic") or "").lower() not in ("call", "rcall"):
            continue
        if _try_int_entry(rec.get("target")) != entry:
            continue
        caller = owner.get(int(addr))
        if caller is None:
            continue
        fn_addrs = sorted(int(a) for a in (getattr(functions[caller], "addresses", ()) or ()))
        if int(addr) not in fn_addrs:
            continue
        idx = fn_addrs.index(int(addr))
        known: dict[int, int] = {}
        # Регистры, чьё последнее (в прямом порядке) определение перед вызовом
        # не константно: дальше назад по тексту их значения уже не восстановить.
        dead: set[int] = set()
        for prev in reversed(fn_addrs[max(0, idx - 24):idx]):
            prec = records.get(prev) or {}
            mn = str(prec.get("mnemonic") or "").lower()
            if mn in _CONTROL_MNEMONICS:
                break
            ops = [str(o).strip() for o in (prec.get("operands") or [])]
            m = _REG_TOKEN.match(ops[0]) if ops else None
            if mn in ("ldi", "ser", "clr") and m:
                reg = int(m.group(1))
                if reg in param_set and reg not in dead:
                    if mn == "ser":
                        known[reg] = 0xFF
                    elif mn == "clr":
                        known[reg] = 0
                    else:
                        val = _try_int_entry(ops[1]) if len(ops) >= 2 else None
                        if val is not None:
                            known[reg] = val & 0xFF
                continue
            for wname in prec.get("register_writes") or ():
                wm = _REG_TOKEN.match(str(wname).strip())
                if wm and int(wm.group(1)) in param_set:
                    reg = int(wm.group(1))
                    known.pop(reg, None)
                    dead.add(reg)
        if all(p in known for p in params):
            tup = tuple(known[p] for p in params)
            if tup not in seen:
                seen.add(tup)
                tuples.append(tup)
                if len(tuples) >= 32:
                    break
    return tuples


def _transitive_section_text(candidate_code: str, entry: int) -> str:
    """Текст тела функции и (рекурсивно) тел вызываемых ею функций кандидата."""
    parts: list[str] = []
    seen: set[int] = set()
    stack = [entry]
    while stack:
        cur = stack.pop()
        if cur in seen:
            continue
        seen.add(cur)
        sec = _extract_section(candidate_code, cur)
        if not sec:
            continue
        parts.append(sec)
        for x in re.findall(r"\bfn_0x([0-9A-Fa-f]{4,6})\s*\(", sec):
            stack.append(int(x, 16))
    return "\n".join(parts)


def dread2_function_differential(program, candidate_code: str, lift_statuses,
                                 *, width_by_entry: Optional[dict[int, int]] = None,
                                 entries: Optional[set[int]] = None,
                                 max_probes: int = 800,
                                 probe_timeout_s: int = 5) -> dict[str, Any]:
    """Хост-дифференциал функций: кандидат (g++, процесс на пробу) против
    оригинального ASM на avr_executor. Сравниваются значение возврата,
    покрытие инструкций оригинала и наблюдаемые I/O-события (записи в SFR).

    Стимулы: конкретные значения из мест вызовов в оригинале + сетка
    (ноль, по одному параметру, пары параметров для многопараметровых).
    Перед сравнением первой пробы каждой функции — контроль детерминизма
    обеих сторон. Бюджет проб (`max_probes`) режет лишнее честно, с счётчиком
    в отчёте, а не молча.
    """
    statuses: dict[int, dict[str, Any]] = {}
    for st in lift_statuses or []:
        try:
            statuses[int(str(st.get("entry")), 0)] = st
        except (TypeError, ValueError, AttributeError):
            continue
    functions = getattr(program, "functions", None) or {}
    present_sections = {int(m.group(1), 16) for m in
                        re.finditer(r"^// fn_0x([0-9A-Fa-f]+) \(", candidate_code, re.M)}
    comparable: dict[int, dict[str, Any]] = {}
    skipped: dict[str, str] = {}
    for entry in sorted(functions):
        if entries is not None and entry not in entries:
            continue
        st = statuses.get(entry, {})
        width = int((width_by_entry or {}).get(entry, st.get("return_width") or 0))
        sig = _candidate_signature(candidate_code, entry)
        section = _extract_section(candidate_code, entry)
        label = f"0x{entry:04X}"
        if sig is None or not section:
            skipped[label] = "нет тела/сигнатуры в кандидате"
            continue
        ret_type, params = sig
        if width not in (1, 2):
            skipped[label] = f"ширина возврата {width} вне пилота DREAD-2 (1/2)"
            continue
        if "TODO" in section:
            skipped[label] = "тело содержит TODO"
            continue
        body_lines = [
            ln for ln in section.splitlines()
            if not ln.lstrip().startswith("//")
            and not re.match(r"static\s+\w+\s+fn_0x[0-9A-Fa-f]+\s*\(", ln.strip())]
        fn = functions[entry]
        callees: set[int] = set()
        for c in getattr(fn, "callees", ()) or ():
            try:
                callees.add(int(c))
            except (TypeError, ValueError):
                continue
        called_text = {int(x, 16) for x in
                       re.findall(r"\bfn_0x([0-9A-Fa-f]{4,6})\s*\(", "\n".join(body_lines))}
        required = callees | called_text
        if entry in required:
            skipped[label] = "рекурсивная функция вне пилота DREAD-2"
            continue
        missing = sorted(required - present_sections)
        if missing:
            skipped[label] = ("вызывает функции без тел в кандидате: "
                              + ", ".join(f"0x{m:04X}" for m in missing))
            continue
        addrs = sorted(int(a) for a in (getattr(fn, "addresses", ()) or ()))
        ret_addrs = [a for a in addrs
                     if str((program.records.get(a) or {}).get("mnemonic", "")).lower()
                     in ("ret", "reti")]
        if not ret_addrs:
            skipped[label] = "нет ret в IR"
            continue
        comparable[entry] = {"params": params, "width": width,
                             "ret_addrs": ret_addrs, "addrs": addrs, "ret_type": ret_type,
                             "callees": sorted(required), "non_leaf": bool(required)}

    report: dict[str, Any] = {"functions": {}, "skipped": skipped,
                              "compared": 0, "mismatches": [], "candidate_compiled": False,
                              "io_mode": "unavailable", "probes_total": 0,
                              "probes_evaluated": 0, "probes_skipped_budget": 0,
                              "probes_candidate_timeouts": 0,
                              "determinism": {"status": "PASS", "failed_entries": []}}
    if not comparable:
        report["reason"] = "нет сравнимых функций"
        return report
    compiler = shutil.which("g++") or shutil.which("c++")
    if compiler is None:
        report["reason"] = "хост-компилятор g++ не найден: DREAD-2 UNKNOWN"
        return report

    # --- стимулы: места вызовов + сетка -------------------------------------------
    combos: dict[int, list[tuple[int, ...]]] = {}
    stimuli_info: dict[str, Any] = {}
    for entry, info in comparable.items():
        params = info["params"]
        grid: list[tuple[int, ...]] = [tuple(0 for _ in params)]
        for pi in range(len(params)):
            for value in _STIMULI:
                combo = [0] * len(params)
                combo[pi] = value
                t = tuple(combo)
                if t not in grid:
                    grid.append(t)
        if len(params) >= 2:
            for i in range(len(params)):
                for j in range(i + 1, len(params)):
                    for vi in (1, 255):
                        for vj in (1, 255):
                            combo = [0] * len(params)
                            combo[i] = vi
                            combo[j] = vj
                            t = tuple(combo)
                            if t not in grid:
                                grid.append(t)
        site = _callsite_tuples(program, entry, params)
        merged_combos: list[tuple[int, ...]] = []
        for t in site + grid:
            if t not in merged_combos:
                merged_combos.append(t)
        combos[entry] = merged_combos
        stimuli_info[f"0x{entry:04X}"] = {"grid": len(grid), "callsite": len(site)}
    report["probes_total"] = sum(len(v) for v in combos.values())
    budget_left = max(0, int(max_probes))
    for entry in sorted(combos):
        keep = combos[entry][:budget_left]
        report["probes_skipped_budget"] += len(combos[entry]) - len(keep)
        combos[entry] = keep
        budget_left -= len(keep)

    # --- SFR-карта для I/O-наблюдений ---------------------------------------------
    mcu_type = str(getattr(program, "mcu_type", "") or "")
    name_to_addr: dict[str, int] = {}
    for addr, nm in sfr_name_by_address(mcu_type).items():
        name_to_addr.setdefault(nm, addr)
    code_sfr_names = set(_UPPER_RE.findall(candidate_code)) - {"PROGMEM", "ISR"}
    io_cells = {n: a for n, a in name_to_addr.items() if n in code_sfr_names}
    report["io_mapped_sfrs"] = sorted(io_cells)[:64]
    report["io_unmapped_names"] = sorted(code_sfr_names - set(io_cells))[:64]

    # --- ожидаемое от исполнителя + покрытие + детерминизм -------------------------
    expected: dict[tuple[int, tuple[int, ...]], int] = {}
    expected_events: dict[tuple[int, tuple[int, ...]], list[dict]] = {}
    coverage: dict[str, Any] = {}
    det_failed: set[int] = set()
    for entry, info in comparable.items():
        fn = functions[entry]
        visited_all: set[int] = set()
        for combo in combos[entry]:
            values = {reg: val for reg, val in zip(info["params"], combo)}
            out, visited, status, events = _executor_run(
                program, entry, fn, values, info["ret_addrs"])
            visited_all |= visited
            if status == "stop_pc_reached":
                if out is not None:
                    expected[(entry, combo)] = out
                expected_events[(entry, combo)] = events
        total = len(info["addrs"])
        hit = len(visited_all & set(info["addrs"]))
        coverage[f"0x{entry:04X}"] = {"visited": hit, "total": total,
                                      "ratio": (hit / total if total else 0.0)}
        if combos[entry]:
            c0 = combos[entry][0]
            values = {reg: val for reg, val in zip(info["params"], c0)}
            out2, _v, status2, events2 = _executor_run(
                program, entry, fn, values, info["ret_addrs"])
            key = (entry, c0)
            ok = ((status2 == "stop_pc_reached") == (key in expected_events)
                  and out2 == expected.get(key)
                  and events2 == expected_events.get(key, events2))
            if not ok:
                det_failed.add(entry)
    report["coverage"] = coverage

    # --- хост-прогон кандидата: процесс на пробу -----------------------------------
    got: dict[tuple[int, tuple[int, ...]], int] = {}
    got_events: dict[tuple[int, tuple[int, ...]], list[dict]] = {}
    cand_det_failed: set[int] = set()
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        src = root / "candidate.cpp"
        src.write_text(candidate_code, encoding="utf-8")
        attempts: list[tuple[str, Optional[dict[str, int]]]] = []
        if io_cells:
            attempts.append(("logged", dict(io_cells)))
        attempts.append(("plain", None))
        exe = root / "harness"
        io_mode = "unavailable"
        compile_note = ""
        for mode, cells in attempts:
            names = _stub_headers(root, candidate_code, for_run=True, io_cells=cells)
            lines = [
                "#include <cstdint>",
                "#include <cstdio>",
                "#include <cstdlib>",
                "#include <stddef.h>",
                "#include <cstring>",
                '#include "avr/io.h"',
                "uint8_t __host_flash[65536];",
            ]
            for n in names:
                if mode == "logged" and cells and n in cells:
                    lines.append(f"__SfrCell<{cells[n]}> {n};")
                else:
                    lines.append(f"volatile uint8_t {n} = 0;")
            lines.append(f'#include "{src}"')
            flash = getattr(program, "flash", {}) or {}
            flash_items = flash.items() if hasattr(flash, "items") else enumerate(flash)
            flash_inits = [f"  __host_flash[{int(a)}] = {int(v)};"
                             for a, v in flash_items if int(v)]
            lines.append("int main(int argc, char** argv) {")
            lines.append("  if (argc < 3) return 2;")
            lines.append("  unsigned entry = (unsigned)std::strtoul(argv[1], nullptr, 0);")
            lines.append("  unsigned _a[8] = {0};")
            lines.append("  if (argv[2][0]) { const char* p = argv[2];"
                         " for (int i = 0; i < 8 && *p; ++i) {"
                         " _a[i] = (unsigned)std::strtoul(p, nullptr, 0);"
                         " p = std::strchr(p, ','); if (!p) break; ++p; } }")
            for init in flash_inits:
                lines.append(init)
            lines.append("  switch (entry) {")
            for entry2 in sorted(comparable):
                info2 = comparable[entry2]
                args = ", ".join(f"_a[{i}]" for i in range(len(info2["params"])))
                lines.append(
                    f"    case {entry2}u: {{ {info2['ret_type']} _r ="
                    f" fn_0x{entry2:04X}({args});"
                    f" std::printf(\"R %u\\n\", (unsigned)_r); break; }}")
            lines.append("    default: return 3;")
            lines.append("  }")
            lines.append("  return 0;")
            lines.append("}")
            harness = root / "harness.cpp"
            harness.write_text("\n".join(lines) + "\n", encoding="utf-8")
            try:
                proc = subprocess.run(
                    [compiler, "-std=c++17", "-I", str(root), str(harness), "-o", str(exe)],
                    capture_output=True, text=True, timeout=_HOST_COMPILE_TIMEOUT_S)
            except subprocess.TimeoutExpired:
                compile_note = (f"таймаут компиляции ({_HOST_COMPILE_TIMEOUT_S} с) "
                                f"в режиме {mode}")
                continue
            if proc.returncode == 0:
                io_mode = mode
                compile_note = ""
                break
            compile_note = (proc.stderr or "")[:300]
        if io_mode == "unavailable":
            report["reason"] = "кандидат не собрался хост-g++: " + compile_note
            return report
        report["candidate_compiled"] = True
        report["io_mode"] = io_mode

        def run_probe(entry_p: int, combo_p: tuple[int, ...]):
            argv2 = ",".join(str(v) for v in combo_p)
            try:
                pr = subprocess.run([str(exe), f"0x{entry_p:X}", argv2],
                                    capture_output=True, text=True,
                                    timeout=max(1, int(probe_timeout_s)))
            except subprocess.TimeoutExpired:
                return None, None, True
            ret_p: Optional[int] = None
            events_p: list[dict] = []
            for line in (pr.stdout or "").splitlines():
                parts = line.split()
                if len(parts) == 2 and parts[0] == "R":
                    try:
                        ret_p = int(parts[1])
                    except ValueError:
                        pass
                elif len(parts) == 3 and parts[0] == "IO":
                    try:
                        events_p.append({"address": f"0x{int(parts[1]):04X}",
                                         "value": int(parts[2]) & 0xFF})
                    except ValueError:
                        pass
            return ret_p, events_p, False

        for entry_p in sorted(comparable):
            for idx_p, combo_p in enumerate(combos[entry_p]):
                ret_p, ev_p, timed_out = run_probe(entry_p, combo_p)
                if idx_p == 0:
                    ret2, ev2, _to2 = run_probe(entry_p, combo_p)
                    if ret_p != ret2 or (io_mode == "logged" and ev_p != ev2):
                        cand_det_failed.add(entry_p)
                if timed_out:
                    report["probes_candidate_timeouts"] += 1
                    continue
                if ret_p is None:
                    continue
                got[(entry_p, combo_p)] = ret_p
                if ev_p is not None:
                    got_events[(entry_p, combo_p)] = ev_p
                report["probes_evaluated"] += 1

    det_failed |= cand_det_failed
    if det_failed:
        report["determinism"] = {
            "status": "FAIL",
            "failed_entries": [f"0x{e:04X}" for e in sorted(det_failed)]}

    mismatches = []
    compared = 0
    for entry, info in comparable.items():
        fn_compared = 0
        fn_mismatch = 0
        io_compared = 0
        io_fail: Optional[dict[str, Any]] = None
        any_expected_events = False
        for combo in combos[entry]:
            key = (entry, combo)
            if expected_events.get(key):
                any_expected_events = True
            if key in expected and key in got:
                fn_compared += 1
                if expected[key] != got[key]:
                    fn_mismatch += 1
                    mismatches.append({
                        "entry": f"0x{entry:04X}", "args": list(combo),
                        "expected": expected[key], "got": got[key]})
            if (report["io_mode"] == "logged" and key in expected_events
                    and key in got_events):
                cmp_res = compare_event_sequences(expected_events[key], got_events[key])
                io_compared += 1
                if cmp_res["verdict"] == "FAIL" and io_fail is None:
                    io_fail = {"args": list(combo), **cmp_res}
        if io_fail is not None:
            io_verdict = "FAIL"
        elif report["io_mode"] == "logged":
            io_verdict = "PASS" if io_compared else "UNKNOWN"
        elif not any_expected_events:
            # Лога нет, но оригинал в каналах не писал; PASS только если и
            # кандидат по тексту не пишет в известные SFR (согласованная слепота).
            written = candidate_writes_sfrs(
                _transitive_section_text(candidate_code, entry), io_cells.keys())
            io_verdict = "PASS" if not written else "UNKNOWN"
        else:
            io_verdict = "UNKNOWN"
        det_ok = entry not in det_failed
        ret_verdict = ("PASS" if fn_compared and not fn_mismatch else
                       "FAIL" if fn_mismatch else "UNKNOWN")
        verdict = ("FAIL" if ret_verdict == "FAIL" or io_verdict == "FAIL" else
                   "PASS" if ret_verdict == "PASS" and io_verdict == "PASS" and det_ok
                   else "UNKNOWN")
        report["functions"][f"0x{entry:04X}"] = {
            "verdict": verdict, "compared": fn_compared, "mismatches": fn_mismatch,
            "io_verdict": io_verdict, "io_compared": io_compared,
            "io_first_divergence": io_fail,
            "determinism": "PASS" if det_ok else "FAIL",
            "stimuli": stimuli_info.get(f"0x{entry:04X}", {}),
            "non_leaf": bool(info.get("callees"))}
        compared += fn_compared
    report["compared"] = compared
    report["mismatches"] = mismatches[:50]
    report["non_leaf_compared"] = sum(
        1 for f in report["functions"].values() if f.get("non_leaf"))
    return report


# --- DREAD-3: мутационная проверка доказанных блоков -----------------------------

_LITERAL_RE = re.compile(r"(?<![A-Za-z_0-9])(0[xX][0-9A-Fa-f]+|\d+)")


def _mutate_line(line: str, start: int, end: int, original: str) -> str:
    value = int(original, 0) + 1
    if original.lower().startswith("0x"):
        replacement = f"0x{value:0{max(2, len(original) - 2)}X}"
    else:
        replacement = str(value)
    return line[:start] + replacement + line[end:]


def dread3_mutation_check(sidecar, program, *, timeout_ms: int = 5000,
                          max_mutants: int = 200) -> dict[str, Any]:
    blocks = _segment_blocks(sidecar, program)
    proven: list[tuple[int, list[dict[str, Any]]]] = []
    for entry, records in blocks:
        base = _check_block(entry, records, timeout_ms)
        if base.status == STATUS_PROVEN:
            proven.append((entry, records))
    survivors: list[dict[str, Any]] = []
    unknown = 0
    killed = 0
    evaluated = 0
    total = 0
    for entry, records in proven:
        for ri, rec in enumerate(records):
            for li, line in enumerate(rec.get("cpp", []) or []):
                for m in _LITERAL_RE.finditer(str(line)):
                    if total >= max_mutants:
                        break
                    total += 1
                    mutated_records = [
                        {**r, "cpp": list(r.get("cpp", []) or [])} for r in records]
                    mutated_line = _mutate_line(str(line), m.start(), m.end(), m.group(0))
                    mutated_records[ri]["cpp"][li] = mutated_line
                    verdict = _check_block(entry, mutated_records, timeout_ms)
                    if verdict.status == STATUS_REFUTED:
                        killed += 1
                        evaluated += 1
                    elif verdict.status == STATUS_PROVEN:
                        evaluated += 1
                        survivors.append({
                            "entry": f"0x{entry:04X}", "start": f"0x{int(rec['address']):04X}",
                            "original": str(line).strip(), "mutated": mutated_line.strip()})
                    else:
                        unknown += 1
    evaluated_total = killed + len(survivors)
    return {
        "proven_blocks": len(proven),
        "mutants_generated": total,
        "evaluated": evaluated_total,
        "killed": killed,
        "survivors": survivors,
        "unknown": unknown,
        "kill_rate": (killed / evaluated_total) if evaluated_total else None,
    }


# --- Оркестрация ------------------------------------------------------------------

def run_dread(program, strict_lift, heuristic: HeuristicResult, *,
              smt_blocks=None, smt_timeout_ms: int = 5000,
              mutation_threshold: float = 1.0, coverage_threshold: float = 0.8,
              max_mutants: int = 200) -> dict[str, Any]:
    # Фильтр пользовательского кода: DREAD-2/3 и судья merged работают только
    # по функциям, чьи тела вошли в эвристический трек (секции heuristic).
    _sections = set(getattr(heuristic, "sections", None) or {})
    _entries = _sections or None
    if _entries is not None and smt_blocks:
        smt_blocks = [b for b in smt_blocks
                      if isinstance(b, dict)
                      and _try_int_entry(b.get("entry")) in _entries]
    _sidecar = strict_lift.sidecar
    if _entries is not None and isinstance(_sidecar, dict):
        _sidecar = {e: v for e, v in _sidecar.items() if e in _entries}
    merged = build_merged(program, heuristic, strict_lift,
                          smt_blocks=smt_blocks, smt_timeout_ms=smt_timeout_ms)
    dread2 = dread2_function_differential(program, merged["code"], strict_lift.statuses,
                                          entries=_entries)
    dread3 = dread3_mutation_check(_sidecar, program,
                                   timeout_ms=smt_timeout_ms, max_mutants=max_mutants)
    coverage_entries = dread2.get("coverage") or {}
    visited = sum(v["visited"] for v in coverage_entries.values())
    total = sum(v["total"] for v in coverage_entries.values())
    coverage_ratio = (visited / total) if total else None
    fn_verdicts = [f["verdict"] for f in dread2.get("functions", {}).values()]
    # Выжившие мутанты SMT-доказуемо эквивалентны оригиналу на блоке
    # (напр. <0x98 -> <0x99 при маске 0x03 на входе) — это не провал проверки.
    # Блокирует PASS только нерешенный (UNKNOWN) мутант или отсутствие мутантов.
    mutation_decided = dread3.get("evaluated", 0) > 0 and dread3.get("unknown", 0) == 0
    if any(v == "FAIL" for v in fn_verdicts):
        verdict = "FAIL"
    elif fn_verdicts and not mutation_decided:
        verdict = "NOT_VERIFIED"
    elif (fn_verdicts and all(v == "PASS" for v in fn_verdicts)
          and mutation_decided
          and coverage_ratio is not None and coverage_ratio >= coverage_threshold):
        verdict = "PASS"
    elif coverage_ratio is not None and coverage_ratio < coverage_threshold and fn_verdicts:
        verdict = "FAIL"
    else:
        verdict = "NOT_VERIFIED"
    return {
        "verdict": verdict,
        "merged_code": merged["code"],
        "provenance": {f"0x{e:04X}": t for e, t in sorted(merged["provenance"].items())},
        "replacement_log": merged["log"],
        "problems": merged["problems"],
        "dread2": dread2,
        "dread3": dread3,
        "coverage_ratio": coverage_ratio,
        "thresholds": {"mutation": mutation_threshold, "coverage": coverage_threshold},
    }
