# core/analysis/arduino_semantic.py
"""Семантический ярус Arduino v2: готовый скетч с телами функций из §8-лифтера.

Осознанное ослабление fail-closed контракта доказанного эмиттера (решение
пользователя 2026-12-28): вместо пустого ``loop()`` + TODO здесь — настоящий
скетч: ``setup()`` из доказанных вызовов evidence (+ ``attachInterrupt`` по
отпечаткам), тела пользовательских функций из native-лифтера в semantic-режиме
(вызовы с ABI-аргументами по регистрам r24/r25/r22/r23...), библиотеки по
``bundle.libraries`` (Servo/Wire/SPI/EEPROM/SoftwareSerial), ISR — обёртками
``ISR(...)``/обработчиками attachInterrupt. Точечные замены в телах:
``PORTx |= / &= ~`` → ``digitalWrite`` при известной привязке пина; подсчитанные
циклы задержки помечаются аннотацией ``sem_delay_loop`` (код остаётся).
Каждая догадка — ``UNVERIFIED sem_*``; статус файла всегда UNVERIFIED,
доказанный вариант по-прежнему лежит рядом (PARTIAL_SKETCH + native.cpp).
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field, replace
from typing import Any, Mapping, Optional

from core.analysis.arduino_emitter import _pin_arg
from core.analysis.arduino_evidence import EvidenceBundle
from core.analysis.dataflow import parse_imm, parse_reg
from core.analysis.ir_native_cpp import _STACK_HELPER, lift_program
from core.mcu_profiles import board_fqbn, get_board_preset

SEMANTIC_GENERATOR = "arduino_semantic"
SEMANTIC_GENERATOR_VERSION = "2"
SEMANTIC_MARKER = "// RECONSTRUCTION_STATUS: SEMANTIC_SKETCH_UNVERIFIED"

_MIN_DELAY_US = 50            # короче — не задержка, а служебный цикл

# Имена, которые нельзя занимать хелперам скетча (ядро/библиотеки Arduino).
_RESERVED_FN = {
    "setup", "loop", "main", "init", "delay", "delayMicroseconds", "millis",
    "micros", "pinMode", "digitalWrite", "digitalRead", "analogRead",
    "analogWrite", "tone", "noTone", "pulseIn", "pulseInLong", "shiftOut",
    "shiftIn", "attachInterrupt", "detachInterrupt", "Serial", "Wire", "SPI",
    "EEPROM", "interrupts", "noInterrupts", "yield",
}

_LIB_INCLUDES = {
    "Servo": "#include <Servo.h>",
    "Wire": "#include <Wire.h>",
    "SPI": "#include <SPI.h>",
    "EEPROM": "#include <EEPROM.h>",
    "SoftwareSerial": "#include <SoftwareSerial.h>",
}
_LIB_GLOBALS = {
    "Servo": "Servo servo;  // UNVERIFIED sem_library: объект Servo (attach — в setup)",
}


@dataclass
class SemanticResult:
    ino_code: Optional[str]
    status: str = "UNVERIFIED"   # ярус догадок: доказанным не бывает никогда
    idioms: list[dict[str, Any]] = field(default_factory=list)
    problems: list[str] = field(default_factory=list)
    used_api: list[str] = field(default_factory=list)


def is_semantic_source(code: str) -> bool:
    return SEMANTIC_MARKER in str(code or "")


def _as_bundle(evidence: EvidenceBundle | Mapping[str, Any]) -> EvidenceBundle:
    return evidence if isinstance(evidence, EvidenceBundle) else EvidenceBundle.from_dict(evidence)


def _target_int(record: Mapping[str, Any]) -> Optional[int]:
    target = record.get("target")
    if target is None:
        return None
    try:
        return int(str(target), 0)
    except (TypeError, ValueError):
        return None


def _sequence(program: Any, entry: int) -> list[tuple[int, str, list[str], Mapping[str, Any]]]:
    """Инструкции функции по возрастанию адреса: (addr, mnemonic, operands, record)."""
    function = program.functions.get(entry)
    if function is None:
        return []
    out = []
    for address in sorted(function.addresses):
        record = program.records.get(address)
        if not record:
            continue
        mnemonic = str(record.get("mnemonic", "")).lower()
        if mnemonic:
            ops = [str(op).strip() for op in record.get("operands", [])]
            out.append((int(address), mnemonic, ops, record))
    return out


def _delay_text(us: int) -> str:
    if us >= 1500:
        return f"≈{max(1, round(us / 1000))} мс"
    return f"≈{us} мкс"


def _find_delay_loops(seq, f_cpu: int) -> dict[int, tuple[int, int]]:
    """Подсчитанные циклы: {индекс начала: (индекс после цикла, микросекунды)}.

    Шаблоны классического AVR: ``ldi rN,K; dec rN; brne`` (3 цикла/итерация)
    и 16-битный ``ldi/subi/sbci/brne`` (4 цикла). Вложенные циклы оцениваются
    по внутреннему — занижение отражено в шапке скетча.
    """
    found: dict[int, tuple[int, int]] = {}
    if f_cpu <= 0:
        return found
    n = len(seq)

    def reg_of(index: int) -> Optional[int]:
        return parse_reg(seq[index][2][0]) if seq[index][2] else None

    def imm_of(index: int, operand: int = 1) -> Optional[int]:
        ops = seq[index][2]
        return parse_imm(ops[operand]) if len(ops) > operand else None

    index = 0
    while index < n:
        cycles = None
        span = 0
        if (seq[index][1] == "ldi" and index + 4 < n and seq[index + 1][1] == "ldi"
                and seq[index + 2][1] == "subi" and seq[index + 3][1] == "sbci"
                and seq[index + 4][1] == "brne"):
            reg = reg_of(index)
            lo, hi = imm_of(index), imm_of(index + 1)
            if (reg is not None and reg_of(index + 1) == reg + 1 and reg_of(index + 2) == reg
                    and reg_of(index + 3) == reg + 1 and imm_of(index + 2) == 1
                    and imm_of(index + 3) == 0 and lo is not None and hi is not None
                    and _target_int(seq[index + 4][3]) == seq[index + 2][0]):
                count = (lo & 0xFF) | ((hi & 0xFF) << 8)
                cycles, span = 4 * (count or 65536), 5
        if cycles is None and seq[index][1] == "ldi" and index + 2 < n \
                and seq[index + 2][1] == "brne":
            reg = reg_of(index)
            head_ok = (seq[index + 1][1] == "dec" and reg_of(index + 1) == reg) or (
                seq[index + 1][1] == "subi" and reg_of(index + 1) == reg and imm_of(index + 1) == 1)
            value = imm_of(index)
            if (reg is not None and head_ok and value is not None
                    and _target_int(seq[index + 2][3]) == seq[index + 1][0]):
                cycles, span = 3 * ((value & 0xFF) or 256), 3
        if cycles is not None:
            us = cycles * 1_000_000 // f_cpu
            if us >= _MIN_DELAY_US:
                found[index] = (index + span, us)
            index += span
            continue
        index += 1
    return found


def _pin_bindings(bundle: EvidenceBundle, mcu: str) -> dict[tuple[str, int], str]:
    """(буква порта, бит) -> аргумент пина Arduino, по pinMode-вызовам ВСЕХ уровней.

    Семантический ярус вправе пользоваться и подсказками: привязка помечается
    догадкой вместе со всей строкой мигания.
    """
    bindings: dict[tuple[str, int], str] = {}
    for call in bundle.api_calls:
        port = str(call.get("port") or "").upper()
        if port.startswith("PORT"):
            port = port[4:]
        bit = call.get("bit")
        if len(port) != 1 or not isinstance(bit, int):
            continue
        arg = _pin_arg(call, mcu)
        if arg is None and isinstance(call.get("pin"), int):
            arg = str(call["pin"])
        if arg is not None:
            bindings.setdefault((port, bit & 7), arg)
    return bindings


def _sketch_fn_name(name: str, entry: int, taken: set[str]) -> str:
    cleaned = re.sub(r"\W", "_", str(name or "")) or f"sub_{entry:04X}"
    if cleaned[0].isdigit():
        cleaned = f"fn_{cleaned}"
    if cleaned in _RESERVED_FN:
        cleaned = f"{cleaned}_user"
    base, suffix = cleaned, 2
    while cleaned in taken:
        cleaned = f"{base}_{suffix}"
        suffix += 1
    taken.add(cleaned)
    return cleaned


def _loop_candidate(program: Any, entries: list[int]) -> Optional[int]:
    """Функция loop(): доверенное имя — первая улика; иначе обратный безусловный
    переход внутри функции (+ вызов из reset-цепочки)."""
    best: Optional[int] = None
    best_score = -1
    reset_fn = program.functions.get(program.reset_address)
    reset_callees = set(getattr(reset_fn, "callees", ()) or ()) if reset_fn else set()
    for entry in sorted(entries):
        function = program.functions[entry]
        score = 0
        if str(getattr(function, "name", "")).lower() == "loop":
            score += 10
        if entry in reset_callees:
            score += 1
        for addr, mnemonic, _ops, record in _sequence(program, entry):
            target = _target_int(record)
            if mnemonic in ("rjmp", "jmp") and target is not None and entry <= target <= addr:
                score += 2
                break
        if score > best_score:
            best, best_score = entry, score
    return best if best_score > 0 else None


# --- Разбор вывода лифтера на пролог и тела функций ----------------------------

_DEF_COMMENT_RE = re.compile(
    r"^// fn_0x[0-9A-Fa-f]+ \(.*\) @ (0x[0-9A-Fa-f]+) — (native_ok|native_partial)$")
_FALLBACK_RE = re.compile(r"^/\* fn_0x[0-9A-Fa-f]+ \(.*\) @ (0x[0-9A-Fa-f]+): fallback_ir")
_HEADER_RE = re.compile(r"^static .*fn_0x[0-9A-Fa-f]+\(.*\)$")


def _brace_delta(line: str) -> int:
    stripped = re.sub(r"/\*.*?\*/", "", line)
    return stripped.count("{") - stripped.count("}")


def _split_liftoff(code: str) -> tuple[list[str], dict[int, tuple[str, list[str]]]]:
    """(пролог без шапки/include, {entry: (kind, строки блока)}) из текста лифтера."""
    lines = code.splitlines()
    # Шапка лифтера: две строки комментария + #include <stdint.h> — в скетче не нужны.
    idx = 0
    while idx < len(lines) and (lines[idx].startswith("// Сгенерировано") or idx < 2
                                and lines[idx].startswith("//")):
        idx += 1
    if idx < len(lines) and lines[idx].startswith("#include <stdint.h>"):
        idx += 1
    prologue: list[str] = []
    blocks: dict[int, tuple[str, list[str]]] = {}
    pos = idx
    while pos < len(lines):
        line = lines[pos]
        fallback = _FALLBACK_RE.match(line)
        if fallback:
            blocks[int(fallback.group(1), 16)] = ("fallback", [line])
            pos += 1
            continue
        defined = _DEF_COMMENT_RE.match(line)
        if defined and pos + 2 < len(lines) and _HEADER_RE.match(lines[pos + 1]):
            entry = int(defined.group(1), 16)
            block = [line, lines[pos + 1]]
            pos += 2
            depth = 0
            opened = False
            while pos < len(lines):
                current = lines[pos]
                block.append(current)
                pos += 1
                depth += _brace_delta(current)
                if "{" in current:
                    opened = True
                if opened and depth == 0:
                    break
            blocks[entry] = ("def", block)
            continue
        prologue.append(line)
        pos += 1
    return prologue, blocks


def _rename_fn(text_lines: list[str], entry: int, new_name: str) -> list[str]:
    pattern = re.compile(rf"\bfn_0x{entry:04X}\b")
    return [pattern.sub(new_name, line) for line in text_lines]


_PORT_SET_RE = re.compile(r"^(\s*)PORT([A-Z]) \|= \(1 << (\d+)\);$")
_PORT_CLEAR_RE = re.compile(r"^(\s*)PORT([A-Z]) &= ~\(1 << (\d+)\);$")


# --- Регистровая транслитерация IR (fallback для fallback_ir-функций) --------
#
# Лифтер отказывает большинству функций настоящей скомпилированной прошивки
# (доступы по указателю X/Y/Z, косвенные переходы, рекурсия). Семантический
# ярус не вправе после этого писать заглушку: тела строятся прямой
# транслитерацией инструкций в регистровую C++ модель (r0..r31, флаги,
# goto-метки по адресам). Всё помечено sem_transliteration и остаётся
# догадкой, но скетч при этом полный: loop(), функции, вызовы.

_FLAG_VARS = ("_C", "_Z", "_N", "_V", "_S", "_H", "_T", "_I")
_FLAG_BY_BIT = {0: "_C", 1: "_Z", 2: "_N", 3: "_V", 4: "_S", 5: "_H", 6: "_T", 7: "_I"}
_BRANCH_COND = {
    "breq": "_Z", "brzs": "_Z", "brne": "!_Z", "brzc": "!_Z",
    "brcs": "_C", "brlo": "_C", "brcc": "!_C", "brsh": "!_C",
    "brmi": "_N", "brpl": "!_N", "brge": "!(_N ^ _V)", "brlt": "(_N ^ _V)",
    "brhs": "!_H", "brhc": "_H", "brts": "!_T", "brtc": "_T",
    "brvs": "!_V", "brvc": "_V",
}
_POINTER_OPS = frozenset({"ld", "st", "ldd", "std", "xch", "las", "lac", "lat"})
_INDIRECT_OPS = frozenset({"ijmp", "eijmp", "icall", "eicall"})
# Мнемоники, у которых первый регистровый операнд только читается.
_READONLY_FIRST = frozenset({
    "cp", "cpc", "cpi", "tst", "push", "out", "sts", "st", "std",
})


def _translit_rw(mnemonic: str, ops: list[str]) -> tuple[set[int], set[int]]:
    """(читаемые, записываемые) регистры инструкции для live-in анализа."""
    regs = [parse_reg(op) for op in ops]
    present = [r for r in regs if r is not None]
    if mnemonic == "movw":
        pair = [r for r in present[:2]]
        return set(present), set(pair[:1]) | ({pair[0] + 1} if pair else set())
    if mnemonic in ("adiw", "sbiw"):
        lo = present[0] if present else None
        return ({lo, lo + 1} if lo is not None else set()), ({lo, lo + 1} if lo is not None else set())
    if mnemonic in ("mul", "muls", "mulsu", "fmul", "fmuls", "fmulsu"):
        return set(present), {0, 1}
    if mnemonic in ("in", "pop", "lds"):
        return set(), ({present[0]} if present else set())
    if mnemonic in _READONLY_FIRST or mnemonic == "brbs" or mnemonic == "brbc":
        return set(present), set()
    if mnemonic in ("cpse", "sbrc", "sbrs", "bst"):
        return set(present), set()
    if present:
        return set(present[1:] + present[:1]) - {present[0]}, {present[0]}
    return set(), set()


def _translit_params(seq) -> list[int]:
    """ABI-регистры (r24/r25/…), читаемые до первой записи — параметры функции."""
    written: set[int] = set()
    live_in: set[int] = set()
    for _addr, mnemonic, ops, _record in seq:
        reads, writes = _translit_rw(mnemonic, ops)
        live_in |= reads - written
        written |= writes
    return [r for r in _ABI_ORDER if r in live_in]


def _sfr_ref(record: Mapping[str, Any], io_addr: Optional[int], defines: set[str]) -> str:
    for effect in record.get("memory_effects", []) or []:
        detail = str(effect.get("detail") or "")
        if detail and re.fullmatch(r"[A-Za-z_]\w*", detail):
            return detail
    if io_addr is None:
        return "REG_IO_0x00"
    name = f"REG_IO_0x{io_addr:02X}"
    defines.add(f"#define {name} (*((volatile uint8_t *)0x{io_addr + 0x20:04X}))")
    return name


def _translit_stmts(ctx: dict, index: int, addr: int, mnemonic: str,
                    ops: list[str], record: Mapping[str, Any]) -> list[str]:
    """C++-операторы одной инструкции (без отступа). ctx — словарь ниже."""
    def reg(i: int) -> Optional[int]:
        return parse_reg(ops[i]) if len(ops) > i else None

    def imm(i: int) -> Optional[int]:
        return parse_imm(ops[i]) if len(ops) > i else None

    def rn(r: int) -> str:
        return f"r{r}"

    def im(v: int) -> str:
        return f"0x{v & 0xFF:02X}"

    def goto_next(negated: str) -> list[str]:
        target = ctx["seq"][index + 2][0] if index + 2 < len(ctx["seq"]) else None
        label = f"L_0x{target:04X}" if target is not None else "L_end"
        return [f"if ({negated}) goto {label};"]

    flags_zsn = ["_Z = (_t == 0);", "_N = (_t >> 7);", "_S = (_N ^ _V);"]

    def binop(dst: int, src_expr: str, kind: str, assign: bool = True) -> list[str]:
        d = rn(dst)
        if kind in ("add", "adc"):
            carry = " + _C" if kind == "adc" else ""
            out = [f"_t = (uint8_t)({d} + {src_expr}{carry});",
                   f"_C = ((unsigned){d} + (unsigned)({src_expr}{carry}) > 0xFF);",
                   f"_V = ((~({d} ^ {src_expr}) & ({d} ^ _t)) >> 7) & 1;",
                   f"_H = ((({d} & 0x0F) + (({src_expr}{carry}) & 0x0F)) > 0x0F);"]
        elif kind in ("sub", "sbc", "subi", "sbci", "cp", "cpc", "cpi"):
            carry = " + _C" if kind in ("sbc", "cpc", "sbci") else ""
            out = [f"_t = (uint8_t)({d} - {src_expr}{carry});",
                   f"_C = ({d} < (uint8_t)({src_expr}{carry}));",
                   f"_V = ((({d} ^ {src_expr}) & ({d} ^ _t)) >> 7) & 1;",
                   f"_H = (({d} & 0x0F) < (({src_expr}{carry}) & 0x0F));"]
        else:  # логические
            symbol = {"and": "&", "or": "|", "eor": "^"}[kind]
            out = [f"_t = (uint8_t)({d} {symbol} {src_expr});", "_V = 0;"]  # логические C не трогают
        out += flags_zsn
        if assign:
            out.append(f"{d} = _t;")
        return out

    mn = mnemonic
    if mn in ("ldi", "ser"):
        d = reg(0)
        if d is None:
            return [";"]
        value = 0xFF if mn == "ser" else (imm(1) or 0)
        return [f"{rn(d)} = {im(value)};"]
    if mn == "mov":
        d, s = reg(0), reg(1)
        return [f"{rn(d)} = {rn(s)};"] if None not in (d, s) else [";"]
    if mn == "movw":
        d, s = reg(0), reg(1)
        if None in (d, s):
            return [";"]
        return [f"{rn(d)} = {rn(s)};", f"{rn(d + 1)} = {rn(s + 1)};"]
    if mn == "clr":
        d = reg(0)
        if d is None:
            return [";"]
        return [f"{rn(d)} = 0;", "_Z = 1;", "_N = 0;", "_V = 0;", "_S = 0;"]  # clr (eor rd,rd) C не трогает
    if mn in ("add", "adc"):
        d, s = reg(0), reg(1)
        return binop(d, rn(s), mn) if None not in (d, s) else [";"]
    if mn in ("sub", "sbc"):
        d, s = reg(0), reg(1)
        return binop(d, rn(s), mn) if None not in (d, s) else [";"]
    if mn in ("subi", "sbci"):
        d, v = reg(0), imm(1)
        return binop(d, im(v or 0), mn) if d is not None else [";"]
    if mn in ("cpi",):
        d, v = reg(0), imm(1)
        return binop(d, im(v or 0), "cpi", assign=False) if d is not None else [";"]
    if mn in ("cp", "cpc"):
        d, s = reg(0), reg(1)
        return binop(d, rn(s), mn, assign=False) if None not in (d, s) else [";"]
    if mn == "tst":
        d = reg(0)
        if d is None:
            return [";"]
        return [f"_t = {rn(d)};", "_V = 0;", *flags_zsn]  # tst C не трогает
    if mn in ("and", "or", "eor"):
        d, s = reg(0), reg(1)
        return binop(d, rn(s), mn) if None not in (d, s) else [";"]
    if mn in ("andi", "ori", "eori", "cbr"):
        d, v = reg(0), imm(1)
        if d is None or v is None:
            return [";"]
        kind = {"andi": "and", "ori": "or", "eori": "eor", "cbr": "and"}[mn]
        expr = im(v) if mn != "cbr" else im((~v) & 0xFF)
        return binop(d, expr, kind)
    if mn in ("inc", "dec"):
        d = reg(0)
        if d is None:
            return [";"]
        delta = "+ 1" if mn == "inc" else "- 1"
        vflag = "0x80" if mn == "inc" else "0x7F"
        return [f"_t = (uint8_t)({rn(d)} {delta});", f"_V = (_t == {vflag});",
                *flags_zsn, f"{rn(d)} = _t;"]
    if mn == "com":
        d = reg(0)
        if d is None:
            return [";"]
        return [f"_t = (uint8_t)(~{rn(d)});", "_C = 1;", "_V = 0;", *flags_zsn, f"{rn(d)} = _t;"]  # com: C=1
    if mn == "neg":
        d = reg(0)
        if d is None:
            return [";"]
        return [f"_t = (uint8_t)(0 - {rn(d)});", "_C = (_t != 0);",
                "_V = (_t == 0x80);", *flags_zsn, f"{rn(d)} = _t;"]
    if mn == "swap":
        d = reg(0)
        return [f"{rn(d)} = (uint8_t)(({rn(d)} << 4) | ({rn(d)} >> 4));"] if d is not None else [";"]
    if mn in ("lsl", "lsr", "asr", "ror", "rol"):
        d = reg(0)
        if d is None:
            return [";"]
        dd = rn(d)
        if mn == "lsl":
            return [f"_C = ({dd} >> 7);", f"_t = (uint8_t)({dd} << 1);", *flags_zsn, f"{dd} = _t;"]
        if mn == "lsr":
            return [f"_C = ({dd} & 1);", f"_t = (uint8_t)({dd} >> 1);", *flags_zsn, f"{dd} = _t;"]
        if mn == "asr":
            return [f"_C = ({dd} & 1);", f"_t = (uint8_t)((int8_t){dd} >> 1);", *flags_zsn, f"{dd} = _t;"]
        if mn == "ror":
            return [f"_t = (uint8_t)(({dd} >> 1) | (_C << 7));", f"_C = ({dd} & 1);",
                    *flags_zsn, f"{dd} = _t;"]
        return [f"_t = (uint8_t)(({dd} << 1) | _C);", f"_C = ({dd} >> 7);",
                *flags_zsn, f"{dd} = _t;"]
    if mn in ("mul", "muls", "mulsu"):
        d, s = reg(0), reg(1)
        if None in (d, s):
            return [";"]
        cast = "(int8_t)" if mn in ("muls", "mulsu") else ""
        return [f"r0 = (uint8_t)({cast}{rn(d)} * {cast}{rn(s)});",
                f"r1 = (uint8_t)(({cast}{rn(d)} * {cast}{rn(s)}) >> 8);",
                "_C = (r1 != 0);", "_Z = (r1 == 0);"]
    if mn in ("fmul", "fmuls", "fmulsu"):
        return ["; /* UNVERIFIED sem_transliteration: дробное умножение не перенесено */"]
    if mn in ("adiw", "sbiw"):
        d, v = reg(0), imm(1)
        if d is None:
            return [";"]
        op = "+" if mn == "adiw" else "-"
        return [f"_w = (uint16_t)({rn(d)} | ((uint16_t){rn(d + 1)} << 8));",
                f"_w = (uint16_t)(_w {op} {v or 0});",
                "_N = (_w >> 15);", "_V = 0;", "_S = _N;", "_Z = (_w == 0);",
                f"{rn(d)} = (uint8_t)_w;", f"{rn(d + 1)} = (uint8_t)(_w >> 8);"]
    if mn == "in":
        d = reg(0)
        sfr = _sfr_ref(record, imm(1), ctx["defines"])
        return [f"{rn(d)} = {sfr};"] if d is not None else [";"]
    if mn == "out":
        sfr = _sfr_ref(record, imm(0), ctx["defines"])
        s = reg(1)
        return [f"{sfr} = {rn(s)};"] if s is not None else [";"]
    if mn in ("sbi", "cbi"):
        sfr = _sfr_ref(record, imm(0), ctx["defines"])
        bit = imm(1) or 0
        if mn == "sbi":
            return [f"{sfr} |= (1 << {bit});"]
        return [f"{sfr} &= ~(1 << {bit});"]
    if mn in ("sbis", "sbic"):
        sfr = _sfr_ref(record, imm(0), ctx["defines"])
        bit = imm(1) or 0
        cond = f"({sfr} & (1 << {bit}))" if mn == "sbis" else f"!({sfr} & (1 << {bit}))"
        return goto_next(cond)
    if mn in ("sbrs", "sbrc"):
        d = reg(0)
        bit = imm(1) or 0
        if d is None:
            return [";"]
        cond = f"(({rn(d)} >> {bit}) & 1)" if mn == "sbrs" else f"!(({rn(d)} >> {bit}) & 1)"
        return goto_next(cond)
    if mn == "bst":
        d = reg(0)
        return [f"_T = (({rn(d)} >> {(imm(1) or 0)}) & 1);"] if d is not None else [";"]
    if mn == "bld":
        d = reg(0)
        bit = imm(1) or 0
        if d is None:
            return [";"]
        return [f"{rn(d)} = (uint8_t)(({rn(d)} & (uint8_t)~(1u << {bit})) | (uint8_t)(_T << {bit}));"]
    if mn == "push":
        d = reg(0)
        ctx["uses_stack"] = True
        return [f"__sem_stack[__sem_sp++] = {rn(d)};"] if d is not None else [";"]
    if mn == "pop":
        d = reg(0)
        ctx["uses_stack"] = True
        return [f"{rn(d)} = __sem_stack[--__sem_sp];"] if d is not None else [";"]
    if mn == "lds":
        d, a = reg(0), imm(1)
        if d is None or a is None:
            return [";"]
        return [f"{rn(d)} = (*((volatile uint8_t *)0x{a:04X}));"]
    if mn == "sts":
        a, s = imm(0), reg(1)
        if a is None or s is None:
            return [";"]
        return [f"(*((volatile uint8_t *)0x{a:04X})) = {rn(s)};"]
    if mn == "lpm":
        d = reg(0)
        target = rn(d) if d is not None else "r0"
        return [f"{target} = 0; /* UNVERIFIED sem_transliteration: lpm — чтение flash не перенесено */"]
    if mn in _POINTER_OPS:
        d = reg(0)
        ops_text = " ".join(ops)
        note = f"; /* UNVERIFIED sem_transliteration: {mn} {ops_text} — доступ по указателю не перенесён */"
        if mn in ("ld", "ldd", "xch") and d is not None:
            return [f"{rn(d)} = 0; /* UNVERIFIED sem_transliteration: {mn} {ops_text} — доступ по указателю не перенесён */"]
        return [note]
    if mn in _INDIRECT_OPS:
        return [f"; /* UNVERIFIED sem_transliteration: {mn} — косвенный переход по Z не перенесён (fallthrough) */"]
    if mn in ("sei", "cli"):
        word = "sei" if mn == "sei" else "cli"
        return [f"{word}();", f"_I = {1 if mn == 'sei' else 0};"]
    if mn in ("bset", "bclr"):
        bit = imm(0)
        var = _FLAG_BY_BIT.get(bit)
        if var is None:
            return [";"]
        value = 1 if mn == "bset" else 0
        out = [f"{var} = {value};"]
        if var in ("_N", "_V"):
            out.append("_S = (_N ^ _V);")
        return out
    if mn in ("ret", "reti"):
        return ["return;"] if ctx["void_sig"] else ["return r24;"]
    if mn in ("call", "rcall", "jmp", "rjmp"):
        target = _target_int(record)
        if target is not None and target in ctx["addrs"]:
            return [f"goto L_0x{target:04X};"]
        if target is not None and target in ctx["fn_names"]:
            params = ctx["param_regs"].get(target, [])
            args = ", ".join(rn(r) for r in params)
            call = f"{ctx['fn_names'][target]}({args})"
            if mn in ("call", "rcall"):
                if ctx["widths"].get(target) == 0:
                    return [f"(void){call};"]
                return [f"r24 = (uint8_t){call};"]
            out = [f"(void){call};"]
            out.append("return;" if ctx["void_sig"] else "return r24;")
            return out
        shown = f"0x{target:04X}" if target is not None else "?"
        return [f"; /* UNVERIFIED sem_transliteration: цель {shown} не разрешена */"]
    if mn in _BRANCH_COND or mn in ("brbs", "brbc"):
        if mn in ("brbs", "brbc"):
            bit = imm(0)
            var = _FLAG_BY_BIT.get(bit)
            if var is None:
                return [";"]
            cond = var if mn == "brbs" else f"!{var}"
        else:
            cond = _BRANCH_COND[mn]
        target = _target_int(record)
        if target is None:
            return [";"]
        if target in ctx["addrs"]:
            return [f"if ({cond}) goto L_0x{target:04X};"]
        if target in ctx["fn_names"]:
            params = ctx["param_regs"].get(target, [])
            args = ", ".join(rn(r) for r in params)
            out = [f"if ({cond}) {{ (void){ctx['fn_names'][target]}({args}); "
                   + ("return; }" if ctx["void_sig"] else "return r24; }")]
            return out
        return [f"; /* UNVERIFIED sem_transliteration: ветвление 0x{target:04X} вне функции */"]
    if mn == "nop":
        return [";"]
    if mn in ("sleep", "wdr", "spm", "des"):
        return [f"; /* UNVERIFIED sem_transliteration: {mn} пропущена */"]
    ops_text = " ".join(ops)
    return [f"; /* UNVERIFIED sem_transliteration: инструкция {mn} {ops_text} не перенесена */"]


def _transliterate_function(
    program: Any, entry: int, new_name: str, ctx: dict,
    *, void_sig: bool = False, reason: str = "",
) -> Optional[list[str]]:
    """Тело fallback_ir-функции регистровой транслитерацией; None при пустой функции."""
    seq = _sequence(program, entry)
    if not seq:
        return None
    local_ctx = dict(ctx)
    local_ctx["seq"] = seq
    local_ctx["addrs"] = {addr for addr, _m, _o, _r in seq}
    local_ctx["void_sig"] = void_sig

    params = [] if void_sig else _translit_params(seq)
    local_ctx["param_regs"] = {**ctx.get("param_regs", {}), entry: params}
    ctx["param_regs"][entry] = params
    ctx["widths"][entry] = 0 if void_sig else 1

    used: set[int] = {24}
    for _addr, mnemonic, ops, _record in seq:
        for op in ops:
            r = parse_reg(op)
            if r is not None:
                used.add(r)
        if mnemonic in ("mul", "muls", "mulsu", "fmul", "fmuls", "fmulsu", "lpm"):
            used.update({0, 1})

    orig_name = str(getattr(program.functions[entry], "name", "") or new_name)
    param_text = ", ".join(f"uint8_t in_r{r}" for r in params) or "void"
    ret_type = "void" if void_sig else "uint8_t"
    lines: list[str] = [
        f"// {new_name} ({orig_name}) @ 0x{entry:04X} — UNVERIFIED sem_transliteration"
        + (f": {reason}" if reason else ": лифтер отказал"),
        f"static {ret_type} {new_name}({param_text})",
        "{",
    ]
    for r in sorted(used):
        lines.append(f"  uint8_t r{r} = 0;")
    lines.append("  uint8_t _t = 0;")
    lines.append("  uint8_t _c = 0;")
    lines.append("  uint16_t _w = 0;")
    lines.append("  uint8_t " + ", ".join(f"{v} = 0" for v in _FLAG_VARS) + ";")
    for r in params:
        lines.append(f"  r{r} = in_r{r};")

    delays = _find_delay_loops(seq, int(ctx.get("f_cpu") or 0))
    heads: dict[int, int] = {}
    for start, (_end, us) in delays.items():
        head_idx = start + 2 if start + 4 < len(seq) and seq[start + 1][1] == "ldi" else start + 1
        if head_idx < len(seq):
            heads[seq[head_idx][0]] = us

    for index, (addr, mnemonic, ops, record) in enumerate(seq):
        if addr in heads:
            lines.append(
                f"  // UNVERIFIED sem_delay_loop: {_delay_text(heads[addr])} "
                f"(подсчитанный цикл) @0x{addr:04X}")
            ctx["idioms"].append({"pattern_id": "sem_delay_loop",
                                  "line": f"// {_delay_text(heads[addr])} @0x{addr:04X}",
                                  "function": orig_name, "address": f"0x{entry:04X}",
                                  "site": f"0x{addr:04X}"})
        lines.append(f"  L_0x{addr:04X}:")
        for stmt in _translit_stmts(local_ctx, index, addr, mnemonic, ops, record):
            lines.append(f"    {stmt}")
    lines.append("  L_end:")
    lines.append("  return;" if void_sig else "  return r24;")
    lines.append("}")
    ctx["idioms"].append({"pattern_id": "sem_transliteration",
                          "line": new_name, "function": orig_name,
                          "address": f"0x{entry:04X}", "site": f"0x{entry:04X}"})
    return lines


_ABI_ORDER = (24, 25, 22, 23, 18, 19, 20, 21)  # порядок байт-аргументов AVR ABI




def emit_semantic_sketch(
    evidence: EvidenceBundle | Mapping[str, Any],
    *,
    project_name: str = "sketch",
    board_id: str = "",
    fqbn: str = "",
    program: Any = None,
) -> SemanticResult:
    """Готовый скетч: setup() доказан, тела — §8-лифтер (semantic), догадки с sem_*."""
    bundle = _as_bundle(evidence)
    board = board_id or bundle.board_id
    preset = get_board_preset(board) or {}
    resolved_fqbn = fqbn or board_fqbn(board) or ""
    mcu = bundle.mcu or str(preset.get("mcu") or "")
    f_cpu = int(getattr(program, "f_cpu", 0) or bundle.f_cpu or 16_000_000)
    problems: list[str] = []
    idioms: list[dict[str, Any]] = []
    used_api: list[str] = []

    core_present = bool((bundle.arduino_core or {}).get("present"))
    if not core_present:
        problems.append("Arduino Core в прошивке не доказан: семантический скетч всё равно "
                        "сгенерирован явно (действие пользователя), но его main() не перенесён.")

    # --- setup(): только доказанные вызовы, как в строгом эмиттере -------------
    generating = bundle.generating_api_calls()
    if bundle.conflicts:
        generating = []
        problems.append("Есть конфликты доказательств — доказуемые вызовы в setup() не вставлены: "
                        + "; ".join(bundle.conflicts[:2]))
    setup_lines: list[str] = []
    seen_setup: set[tuple[str, Any]] = set()
    includes: list[str] = []

    def add_include(line: str) -> None:
        if line not in includes:
            includes.append(line)

    for call in generating:
        api = call.get("api")
        site = " ".join(call.get("sites", [])[:1])
        if api == "pinMode":
            arg = _pin_arg(call, mcu)
            mode = call.get("mode") or "INPUT"
            if arg is None or ("pinMode", arg, mode) in seen_setup:
                continue
            seen_setup.add(("pinMode", arg, mode))
            setup_lines.append(
                f"  pinMode({arg}, {mode});  // {call.get('pattern_id', '')} {site}".rstrip())
            used_api.append("pinMode")
        elif api == "Serial.begin" and call.get("baud"):
            setup_lines.append(f"  Serial.begin({int(call['baud'])});  // UBRR {site}".rstrip())
            used_api.append("Serial.begin")
        elif api == "Wire.begin":
            setup_lines.append(f"  Wire.begin();  // TWCR {site}".rstrip())
            used_api.append("Wire.begin")
            add_include("#include <Wire.h>")
        elif api == "Wire.setClock" and call.get("hz"):
            setup_lines.append(f"  Wire.setClock({int(call['hz'])});  // TWBR {site}".rstrip())
            used_api.append("Wire.setClock")
            add_include("#include <Wire.h>")
        elif api == "SPI.begin":
            setup_lines.append(f"  SPI.begin();  // SPCR {site}".rstrip())
            used_api.append("SPI.begin")
            add_include("#include <SPI.h>")

    # --- Библиотеки по evidence ---------------------------------------------------
    lib_globals: list[str] = []
    for lib in bundle.libraries:
        name = str(lib.get("name") or "")
        if name in _LIB_INCLUDES:
            add_include(_LIB_INCLUDES[name])
        if name in _LIB_GLOBALS:
            lib_globals.append(_LIB_GLOBALS[name])
            idioms.append({"pattern_id": "sem_library", "line": _LIB_GLOBALS[name],
                           "library": name, "function": "", "site": ""})
        if name == "Servo":
            setup_lines.append(
                "  // UNVERIFIED sem_library: servo.attach(<пин>) — пин не доказан evidence")
            idioms.append({"pattern_id": "sem_library", "line": "servo.attach(?)",
                           "library": name, "function": "setup", "site": ""})
        elif name == "SoftwareSerial":
            setup_lines.append(
                "  // UNVERIFIED sem_library: объект SoftwareSerial и его пины не доказаны; "
                "имя объекта не выдумываем")
    if any(c.get("api") == "tone" for c in bundle.api_calls):
        setup_lines.append(
            "  // UNVERIFIED sem_tone_hint: отпечаток tone() (Timer2 ISR) есть, "
            "пин/частота вызова не доказаны — см. note в шапке")
    if any(c.get("api", "").startswith("EEPROM.") for c in bundle.api_calls) \
            or any(l.get("name") == "EEPROM" for l in bundle.libraries):
        add_include("#include <EEPROM.h>")

    # --- Тела функций из §8-лифтера (semantic) ------------------------------------
    pin_map = _pin_bindings(bundle, mcu)
    prologue: list[str] = []
    body_sections: list[str] = []
    fallback_note: list[int] = []
    setup_fn_name: Optional[str] = None
    loop_lines: list[str] = []

    if program is not None and getattr(program, "functions", None):
        # ISR лифтер отказывает по is_isr; копия программы со снятым флагом
        # даёт их тела (sem_isr помечает догадку).
        copied_fns = {
            entry: (replace(fn, is_isr=False) if getattr(fn, "is_isr", False) else fn)
            for entry, fn in program.functions.items()}
        try:
            lifted_program = replace(program, functions=copied_fns)
        except TypeError:  # не-dataclass (тестовые двойники) — мелкая копия
            import copy as _copy
            lifted_program = _copy.copy(program)
            lifted_program.functions = copied_fns
        sem_lift = lift_program(lifted_program, semantic=True)
        sem_code = sem_lift.code
        lift_reasons: dict[int, str] = {}
        for _st in getattr(sem_lift, "statuses", []) or []:
            try:
                lift_reasons[int(str(_st.get("entry")), 0)] = str(_st.get("reason") or "")
            except (TypeError, ValueError, AttributeError):
                pass
        lifted_widths: dict[int, int] = {}
        lifted_params: dict[int, list[int]] = {}
        for _proto in re.finditer(r"static (\w+) fn_0x([0-9A-Fa-f]+)\(([^)]*)\)\s*;", sem_code):
            _typ, _addr_text, _params_text = _proto.groups()
            _entry = int(_addr_text, 16)
            lifted_widths[_entry] = {"void": 0, "uint8_t": 1, "uint16_t": 2,
                                     "uint32_t": 4}.get(_typ, 1)
            lifted_params[_entry] = [int(m) for m in re.findall(r"in_r(\d+)", _params_text)]
        isr_entries = {
            entry for entry, fn in program.functions.items()
            if getattr(fn, "is_isr", False)
        }
        def_code: Optional[str] = None
        if isr_entries:
            def_code = lift_program(lifted_program, semantic=False).code

        sem_prologue, sem_blocks = _split_liftoff(sem_code)
        def_blocks: dict[int, tuple[str, list[str]]] = {}
        if def_code is not None:
            _dp, def_blocks = _split_liftoff(def_code)

        # Имена хелперов по IR-имёнам (переименование fn_0xADDR).
        taken: set[str] = set(_RESERVED_FN) | {"setup", "loop"}
        names: dict[int, str] = {}
        for entry in sorted(program.functions):
            fn = program.functions[entry]
            if getattr(fn, "is_reset", False):
                continue
            names[entry] = _sketch_fn_name(str(getattr(fn, "name", "")), entry, taken)
            if str(getattr(fn, "name", "")).lower() == "setup":
                setup_fn_name = names[entry]

        def renamed(lines: list[str]) -> list[str]:
            out = list(lines)
            for entry, new_name in names.items():
                out = _rename_fn(out, entry, new_name)
            return out

        prologue = renamed(sem_prologue)
        # __native_push/pop нужны, только если тела их используют.
        joined_probe = "\n".join(
            line for kind_lines in list(sem_blocks.values()) + list(def_blocks.values())
            for line in kind_lines[1])
        if ("__native_push" in joined_probe or "__native_pop" in joined_probe) \
                and "__native_push" not in "\n".join(prologue):
            prologue = list(_STACK_HELPER) + [""] + prologue

        translit_ctx: dict[str, Any] = {
            "fn_names": names, "param_regs": dict(lifted_params),
            "widths": dict(lifted_widths), "defines": set(),
            "uses_stack": False, "idioms": idioms, "f_cpu": f_cpu,
        }
        for _entry in names:
            if _entry in isr_entries:
                continue
            _kind_entry = sem_blocks.get(_entry)
            if _kind_entry is None or _kind_entry[0] != "def":
                translit_ctx["param_regs"].setdefault(
                    _entry, _translit_params(_sequence(program, _entry)))
                translit_ctx["widths"].setdefault(_entry, 1)
        translit_prototypes: list[str] = []

        vector_by_handler = {
            int(v.handler): str(v.name) for v in getattr(program, "vectors", []) or []
            if getattr(v, "handler", None) is not None
        }
        attach_by_handler: dict[int, Mapping[str, Any]] = {}
        for call in bundle.api_calls:
            if call.get("api") == "attachInterrupt":
                try:
                    handler = int(str(call.get("handler")), 0)
                except (TypeError, ValueError):
                    continue
                attach_by_handler[handler] = call

        user_lifted: list[int] = []
        for entry in sorted(names):
            fn = program.functions[entry]
            orig_name = str(getattr(fn, "name", "") or f"sub_{entry:04X}")
            if entry in isr_entries:
                kind_lines = def_blocks.get(entry)
                if kind_lines is None:
                    block = _transliterate_function(
                        program, entry, names[entry], translit_ctx, void_sig=True,
                        reason=lift_reasons.get(entry, ""))
                    if block is None:
                        fallback_note.append(entry)
                        continue
                    block = _substitute_port_writes(block, pin_map, orig_name, entry, idioms)
                    translit_prototypes.append(block[1] + ";")
                    if entry in attach_by_handler:
                        body_sections.append("\n".join(block))
                    elif entry in vector_by_handler:
                        vect = f"{vector_by_handler[entry]}_vect"
                        body = block[3:-1] if len(block) > 3 else []
                        header = [f"// {orig_name} @ 0x{entry:04X} — ISR прошивки",
                                  f"ISR({vect})  // UNVERIFIED sem_isr"]
                        body_sections.append("\n".join(header + ["{"] + body + ["}"]))
                        idioms.append({"pattern_id": "sem_isr", "line": f"ISR({vect})",
                                       "function": orig_name, "address": f"0x{entry:04X}",
                                       "site": f"0x{entry:04X}"})
                    else:
                        body_sections.append("\n".join(block))
                    continue
                _kind, block = kind_lines
                block = renamed(block)
                if entry in attach_by_handler:
                    body_sections.append("\n".join(block))
                elif entry in vector_by_handler:
                    vect = f"{vector_by_handler[entry]}_vect"
                    body = block[3:-1] if len(block) > 3 else []
                    header = [f"// {orig_name} @ 0x{entry:04X} — ISR прошивки",
                              f"ISR({vect})  // UNVERIFIED sem_isr"]
                    body_sections.append("\n".join(header + ["{"] + body + ["}"]))
                    idioms.append({"pattern_id": "sem_isr", "line": f"ISR({vect})",
                                   "function": orig_name, "address": f"0x{entry:04X}",
                                   "site": f"0x{entry:04X}"})
                else:
                    body_sections.append("\n".join(block))
                continue
            kind_entry = sem_blocks.get(entry)
            if kind_entry is None or kind_entry[0] != "def":
                block = _transliterate_function(
                    program, entry, names[entry], translit_ctx,
                    reason=lift_reasons.get(entry, ""))
                if block is None:
                    fallback_note.append(entry)
                    continue
                block = _substitute_port_writes(block, pin_map, orig_name, entry, idioms)
                translit_prototypes.append(block[1] + ";")
                body_sections.append("\n".join(block))
                user_lifted.append(entry)
                continue
            _kind, block = kind_entry
            block = renamed(block)
            block = _substitute_port_writes(block, pin_map, orig_name, entry, idioms)
            block = _annotate_delays(block, program, entry, f_cpu, orig_name, idioms)
            body_sections.append("\n".join(block))
            user_lifted.append(entry)

        if translit_ctx["defines"]:
            prologue += sorted(translit_ctx["defines"])
        if translit_ctx["uses_stack"]:
            prologue += ["static uint8_t __sem_stack[256];",
                         "static uint8_t __sem_sp = 0;", ""]
        if translit_prototypes:
            prologue += translit_prototypes + [""]

        # attachInterrupt: вызовы в setup() по отпечаткам evidence.
        for handler, call in sorted(attach_by_handler.items()):
            if handler not in names:
                continue
            number = call.get("interrupt")
            mode = call.get("mode")
            mode_text = str(mode) if mode else "FALLING"
            guess = "" if mode else "  // UNVERIFIED: режим прерывания не доказан"
            setup_lines.append(
                f"  attachInterrupt(digitalPinToInterrupt({number}), {names[handler]}, "
                f"{mode_text});{guess}")
            idioms.append({"pattern_id": "sem_attach_interrupt",
                           "line": f"attachInterrupt(digitalPinToInterrupt({number}), "
                                   f"{names[handler]}, {mode_text});",
                           "function": "setup", "address": f"0x{handler:04X}",
                           "site": f"0x{handler:04X}"})
            used_api.append("attachInterrupt")

        if setup_fn_name is not None:
            setup_lines.append(f"  {setup_fn_name}();  // тело setup() прошивки")
            used_api.append("setup()")

        candidate = _loop_candidate(program, user_lifted)
        if candidate is not None:
            orig = str(getattr(program.functions[candidate], "name", "") or candidate)
            loop_lines.append(
                f"  {names[candidate]}();  // UNVERIFIED sem_loop: тело loop() — "
                f"функция {orig} @0x{candidate:04X}")
        elif user_lifted:
            for entry in user_lifted:
                loop_lines.append(
                    f"  {names[entry]}();  // UNVERIFIED: порядок вызовов — догадка генератора")
        else:
            loop_lines.append(
                "  // UNVERIFIED: пользовательских функций не перенесено; см. native.cpp")

    if not loop_lines:
        loop_lines.append("// UNVERIFIED: тело loop() не восстановлено (нет IR); "
                          "см. строгий скетч и native.cpp")

    lines = [
        "// Семантический скетч: setup() — доказанные вызовы evidence; тела функций —",
        "// §8-лифтер (semantic: вызовы с ABI-аргументами), ISR и библиотеки по отпечаткам.",
        SEMANTIC_MARKER,
        "// UNVERIFIED: это догадочная реконструкция, НЕ доказательство эквивалентности.",
        "// Места native_partial помечены TODO(native) внутри тел; функции, которым",
        "// отказал лифтер, перенесены регистровой транслитерацией IR (sem_transliteration).",
        "// Доказанный вариант — PARTIAL_SKETCH-скетч,",
        "// native.cpp и точный C++ рядом. Оценки sem_delay_loop — по циклам; вложенные",
        "// циклы занижены. Последовательности АЦП/TWI оставлены регистровыми (валидный",
        "// Arduino C++), замены sem_digital_write превращают PORT |=/&= в digitalWrite.",
        f"// MCU: {mcu}  F_CPU: {f_cpu}  Плата: {board or 'не определена'}  "
        f"FQBN: {resolved_fqbn or 'не выбран'}",
        f"// SHA оригинала: {bundle.firmware_sha256 or 'не зафиксирован'}",
        f"// Генератор: {SEMANTIC_GENERATOR} v{SEMANTIC_GENERATOR_VERSION}  "
        f"EvidenceBundle schema={bundle.schema}",
    ]
    if not core_present:
        lines.append("// ВНИМАНИЕ: Arduino Core в прошивке НЕ доказан; поведение исходного "
                     "main() не перенесено (setup() собран из evidence-вызовов).")
    if idioms:
        lines.append(f"// Догадок/замен: {len(idioms)} (см. пометки sem_* в коде)")
    lines.append("")
    lines.append("#include <Arduino.h>")
    lines.extend(includes)
    if lib_globals:
        lines.append("")
        lines.extend(lib_globals)
    if prologue:
        lines.append("")
        lines.extend(prologue)
    lines.append("")
    lines.append("void setup() {")
    lines.extend(setup_lines or ["  // доказанных инициализаций не найдено"])
    lines.append("}")
    for section in body_sections:
        lines.append("")
        lines.append(section)
    if fallback_note:
        lines.append("")
        lines.append("// UNVERIFIED: тела пустых функций не перенесены: "
                     + ", ".join(f"0x{a:04X}" for a in fallback_note)
                     + " — см. native.cpp и IR-скелет")
    lines.append("")
    lines.append("void loop() {")
    lines.extend(loop_lines)
    lines.append("}")
    lines.append("")

    return SemanticResult(
        ino_code="\n".join(lines), idioms=idioms, problems=problems, used_api=used_api)


def _substitute_port_writes(
    block: list[str], pin_map: dict[tuple[str, int], str], orig_name: str,
    entry: int, idioms: list[dict[str, Any]],
) -> list[str]:
    """PORTx |= / &= ~ одной строкой → digitalWrite при известном пине."""
    out: list[str] = []
    for line in block:
        replaced = None
        match = _PORT_SET_RE.match(line) or _PORT_CLEAR_RE.match(line)
        if match:
            indent, letter, bit_text = match.group(1), match.group(2), match.group(3)
            bit = int(bit_text)
            pin_arg = pin_map.get((letter, bit))
            if pin_arg is not None:
                level = "HIGH" if "|=" in line else "LOW"
                replaced = (f"{indent}digitalWrite({pin_arg}, {level});"
                            f"  // UNVERIFIED sem_digital_write")
                idioms.append({"pattern_id": "sem_digital_write", "line": replaced.strip(),
                               "function": orig_name, "address": f"0x{entry:04X}",
                               "site": f"0x{entry:04X}"})
        out.append(replaced if replaced is not None else line)
    return out


def _annotate_delays(
    block: list[str], program: Any, entry: int, f_cpu: int, orig_name: str,
    idioms: list[dict[str, Any]],
) -> list[str]:
    """Аннотации sem_delay_loop перед первой строкой с переменной головки цикла."""
    seq = _sequence(program, entry)
    delays = _find_delay_loops(seq, f_cpu)
    if not delays:
        return block
    annotated: set[int] = set()
    out: list[str] = []
    # Индекс заголовка цикла в seq: dec/subi — первая инструкция тела цикла.
    heads: dict[int, int] = {}
    for start, (_end, us) in delays.items():
        head_idx = start + 2 if start + 4 < len(seq) and seq[start + 1][1] == "ldi" else start + 1
        if head_idx < len(seq):
            heads[seq[head_idx][0]] = us
    # Сначала ищем присваивание переменной головки (не объявление): аннотация
    # встаёт непосредственно перед циклом; запасной путь — любое упоминание.
    assign_at: dict[int, int] = {}
    for n, line in enumerate(block):
        for head_addr in heads:
            if head_addr not in assign_at and re.search(
                    rf"^\s*v_0x{head_addr:04X}_r\d+\s*=", line):
                assign_at[head_addr] = n
    for n, line in enumerate(block):
        for head_addr, us in heads.items():
            if head_addr in annotated:
                continue
            if assign_at.get(head_addr) == n or (
                    head_addr not in assign_at
                    and re.search(rf"v_0x{head_addr:04X}_r\d+", line)):
                indent = line[:len(line) - len(line.lstrip())]
                out.append(
                    f"{indent}// UNVERIFIED sem_delay_loop: {_delay_text(us)} "
                    f"(подсчитанный цикл) @0x{head_addr:04X}")
                idioms.append({"pattern_id": "sem_delay_loop",
                               "line": f"// {_delay_text(us)} @0x{head_addr:04X}",
                               "function": orig_name, "address": f"0x{entry:04X}",
                               "site": f"0x{head_addr:04X}"})
                annotated.add(head_addr)
        out.append(line)
    return out
