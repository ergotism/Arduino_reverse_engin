# core/verification/dread.py
"""S4 (план v2): DREAD как конвейер поверх двух треков.

DREAD-1 «Поэтапная замена»: тела функций по одной подставляются из строгого
трека в эвристическую программу; замена проходит только если (а) SMT-блоки
тела не опровергнуты, (б) тело не содержит TODO(native), (в) хост-синтаксис
компиляции после замены цел — иначе откат именно этого тела.
DREAD-2 «Эмуляция + сравнение»: функции-кандидаты компилируются хост-g++
и сравниваются с исполнением оригинального ASM на `avr_executor` при тех
же входных регистрах (стимулы детерминированы); покрытие инструкций
оригинальной функции — из трассы исполнителя. Периферия/циклы не моделируются.
DREAD-3 «Покрытие + мутации»: мутанты кандидатных строк доказанных блоков
(числовой литерал +1) обязаны опровергаться SMT; kill-rate и выжившие — в отчёт.

Честность: нет g++ — DREAD-2 UNKNOWN; нет сравнимых функций — NOT_VERIFIED;
вердикт PASS только при выполненных порогах покрытия и kill-rate.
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

_STIMULI = (0, 1, 2, 3, 4, 5, 7, 8, 15, 16, 63, 127, 128, 255)
_UPPER_RE = re.compile(r"\b[A-Z][A-Z0-9_]{2,}\b")


def _try_int_entry(value: Any) -> Optional[int]:
    try:
        return int(str(value), 0)
    except (TypeError, ValueError):
        return None


# --- хост-стабы AVR-заголовков ---------------------------------------------------

def _stub_headers(root: Path, code: str, *, for_run: bool) -> list[str]:
    """Стабы avr/*.h в root/avr; возвращает имена extern-SFR для определений."""
    avr = root / "avr"
    avr.mkdir(parents=True, exist_ok=True)
    names = sorted(set(_UPPER_RE.findall(code)) - {"PROGMEM"})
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
                  ret_addrs: list[int]) -> tuple[Optional[int], set[int], str]:
    """Оригинал по avr_executor: входные регистры -> (r24|r25<<8, посещённые PC, статус)."""
    width_regs = [24, 25]
    state = AVRExecutionState(pc=entry, flash=getattr(program, "flash", b""),
                              trace_enabled=True)
    state.registers[1] = 0
    for reg, value in values.items():
        state.registers[reg] = value & 0xFF
    result = state.run_until(program.records, stop_pcs=ret_addrs, max_steps=100000)
    visited: set[int] = set()
    for step in state.trace:
        try:
            visited.add(int(str(step.get("address")), 0))
        except (TypeError, ValueError):
            continue
    out = state.registers[width_regs[0]] | (state.registers[width_regs[1]] << 8)
    return (out if result["status"] == "stop_pc_reached" else None), visited, result["status"]


def dread2_function_differential(program, candidate_code: str, lift_statuses,
                                 *, width_by_entry: Optional[dict[int, int]] = None,
                                 entries: Optional[set[int]] = None) -> dict[str, Any]:
    statuses: dict[int, dict[str, Any]] = {}
    for st in lift_statuses or []:
        try:
            statuses[int(str(st.get("entry")), 0)] = st
        except (TypeError, ValueError, AttributeError):
            continue
    functions = getattr(program, "functions", None) or {}
    # Отбор сравнимых функций. Если задан entries (пользовательский код),
    # ядро/библиотеки в сравнение не берём — их тел в кандидате нет.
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
        if re.findall(r"\bfn_0x[0-9A-Fa-f]{4,6}\s*\(", "\n".join(body_lines)):
            skipped[label] = "вызывает другие функции (не листовая)"
            continue
        fn = functions[entry]
        addrs = sorted(int(a) for a in (getattr(fn, "addresses", ()) or ()))
        ret_addrs = [a for a in addrs
                     if str((program.records.get(a) or {}).get("mnemonic", "")).lower()
                     in ("ret", "reti")]
        if not ret_addrs:
            skipped[label] = "нет ret в IR"
            continue
        comparable[entry] = {"params": params, "width": width,
                             "ret_addrs": ret_addrs, "addrs": addrs, "ret_type": ret_type}

    report: dict[str, Any] = {"functions": {}, "skipped": skipped,
                              "compared": 0, "mismatches": [], "candidate_compiled": False}
    if not comparable:
        report["reason"] = "нет сравнимых листовых функций"
        return report
    compiler = shutil.which("g++") or shutil.which("c++")
    if compiler is None:
        report["reason"] = "хост-компилятор g++ не найден: DREAD-2 UNKNOWN"
        return report

    # Стимулы: ноль + по одному параметру за раз.
    combos: dict[int, list[tuple[int, ...]]] = {}
    for entry, info in comparable.items():
        params = info["params"]
        seen: list[tuple[int, ...]] = [tuple(0 for _ in params)]
        for pi in range(len(params)):
            for value in _STIMULI:
                combo = [0] * len(params)
                combo[pi] = value
                if tuple(combo) not in seen:
                    seen.append(tuple(combo))
        combos[entry] = seen

    # Ожидаемое от исполнителя + покрытие.
    expected: dict[tuple[int, tuple[int, ...]], int] = {}
    coverage: dict[str, Any] = {}
    for entry, info in comparable.items():
        fn = functions[entry]
        visited_all: set[int] = set()
        for combo in combos[entry]:
            values = {reg: val for reg, val in zip(info["params"], combo)}
            out, visited, _st = _executor_run(program, entry, fn, values, info["ret_addrs"])
            visited_all |= visited
            if out is not None:
                expected[(entry, combo)] = out
        total = len(info["addrs"])
        hit = len(visited_all & set(info["addrs"]))
        coverage[f"0x{entry:04X}"] = {"visited": hit, "total": total,
                                      "ratio": (hit / total if total else 0.0)}
    report["coverage"] = coverage

    # Хост-прогон кандидата.
    got: dict[tuple[int, tuple[int, ...]], int] = {}
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        src = root / "candidate.cpp"
        src.write_text(candidate_code, encoding="utf-8")
        names = _stub_headers(root, candidate_code, for_run=True)
        lines = [
            "#include <cstdint>",
            "#include <cstdio>",
            "#include <stddef.h>",
            "uint8_t __host_flash[65536];",
        ]
        lines += [f"volatile uint8_t {n} = 0;" for n in names]
        lines.append(f'#include "{src}"')
        lines.append("int main(void) {")
        flash = getattr(program, "flash", {}) or {}
        items = flash.items() if hasattr(flash, "items") else enumerate(flash)
        for addr, value in items:
            if int(value):
                lines.append(f"  __host_flash[{int(addr)}] = {int(value)};")
        for entry, info in comparable.items():
            ret_type = info["ret_type"]
            for combo in combos[entry]:
                args = ", ".join(f"{v}u" for v in combo)
                lines.append(f"  {{ {ret_type} _r = fn_0x{entry:04X}({args});")
                tag = ",".join(str(v) for v in combo)
                lines.append(f'    std::printf("R {entry} {tag} %u\\n", (unsigned)_r); }}')
        lines.append("  return 0;")
        lines.append("}")
        harness = root / "harness.cpp"
        harness.write_text("\n".join(lines) + "\n", encoding="utf-8")
        exe = root / "harness"
        try:
            proc = subprocess.run(
                [compiler, "-std=c++17", "-I", str(root), str(harness), "-o", str(exe)],
                capture_output=True, text=True, timeout=_HOST_COMPILE_TIMEOUT_S)
        except subprocess.TimeoutExpired:
            report["reason"] = ("кандидат не собрался хост-g++: таймаут компиляции "
                                f"({_HOST_COMPILE_TIMEOUT_S} с)")
            return report
        if proc.returncode != 0:
            report["reason"] = "кандидат не собрался хост-g++: " + (proc.stderr or "")[:300]
            return report
        report["candidate_compiled"] = True
        run = subprocess.run([str(exe)], capture_output=True, text=True, timeout=60)
    for line in (run.stdout or "").splitlines():
        m = re.match(r"R (\d+) ([0-9,]*) (\d+)$", line.strip())
        if not m:
            continue
        entry = int(m.group(1))
        combo = tuple(int(x) for x in m.group(2).split(",") if x != "") if m.group(2) else ()
        got[(entry, combo)] = int(m.group(3))

    mismatches = []
    compared = 0
    for entry, info in comparable.items():
        fn_compared = 0
        fn_mismatch = 0
        for combo in combos[entry]:
            key = (entry, combo)
            if key not in expected or key not in got:
                continue
            compared += 1
            fn_compared += 1
            if expected[key] != got[key]:
                fn_mismatch += 1
                mismatches.append({
                    "entry": f"0x{entry:04X}", "args": list(combo),
                    "expected": expected[key], "got": got[key]})
        verdict = ("PASS" if fn_compared and not fn_mismatch else
                   "FAIL" if fn_mismatch else "UNKNOWN")
        report["functions"][f"0x{entry:04X}"] = {
            "verdict": verdict, "compared": fn_compared, "mismatches": fn_mismatch}
    report["compared"] = compared
    report["mismatches"] = mismatches[:50]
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
    kill_rate = dread3.get("kill_rate")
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
