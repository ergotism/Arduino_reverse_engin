# core/analysis/arduino_semantic.py
"""Регистровая транслитерация IR для эвристического трека плана v2.

Пофункционная транслитерация инструкций в C++-операторы (fallback для
функций, которые строгий лифтер не поднял доказуемо) плюс разбор вывода
лифтера на пролог и тела функций. Используется heuristic_cpp и pseudo-C;
каждая догадка помечается UNVERIFIED sem_*.
"""
from __future__ import annotations

import re
from typing import Any, Mapping, Optional

from core.analysis.dataflow import parse_imm, parse_reg


_MIN_DELAY_US = 50            # короче — не задержка, а служебный цикл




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


# --- Разбор вывода лифтера на пролог и тела функций ----------------------------

_DEF_COMMENT_RE = re.compile(
    r"^// fn_0x[0-9A-Fa-f]+ \(.*\) @ (0x[0-9A-Fa-f]+) — (native_ok|native_partial)$")
_FALLBACK_RE = re.compile(r"^/\* fn_0x[0-9A-Fa-f]+ \(.*\) @ (0x[0-9A-Fa-f]+): fallback_ir")
_HEADER_RE = re.compile(r"^static .*fn_0x[0-9A-Fa-f]+\(.*\)$")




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


_CLEAN_DECL_RE = re.compile(
    r"^\s*(?:static\s+)?(u?int8_t|u?int16_t|u?int32_t|int|unsigned|bool|char|long)"
    r"\s+([A-Za-z_]\w*)\s*(?:=\s*([^;]+))?;\s*$")
_CLEAN_ASSIGN_RE = re.compile(r"^\s*([A-Za-z_]\w*)\s*=\s*(.+);\s*$")
_CLEAN_LABEL_RE = re.compile(r"^\s*L_(?:0x[0-9A-Fa-f]+|end):\s*(?:/\*.*\*/)?\s*$")
_SEM_STACK_PUSH_RE = re.compile(r"^\s*__sem_stack\[__sem_sp\+\+\]\s*=.*;\s*$")
_SEM_STACK_POP_RE = re.compile(r"^\s*[A-Za-z_]\w*\s*=\s*__sem_stack\[--__sem_sp\];\s*$")
_POINTER_PLACEHOLDER_RE = re.compile(
    r"^(\s*)[A-Za-z_]\w* = 0;\s*(/\* UNVERIFIED sem_transliteration:.*)$")
_TEMP_VARS_CLEAN = ("_t", "_c", "_w")


def _subst_word_clean(line: str, var: str, expr: str) -> str:
    return re.sub(rf"\b{re.escape(var)}\b", lambda _m: expr, line)


def _mentions(expr: str, var: str) -> bool:
    return re.search(rf"\b{re.escape(var)}\b", expr) is not None


def cleanup_translit_lines(lines: list[str], *, drop_temp_decls: bool = True,
                           drop_sem_stack: bool = True) -> list[str]:
    """Снять регистрово-флаговую бухгалтерию транслитерации без изменения семантики.

    Транслитератор (`_translit_stmts`) эмитит на инструкцию каскад
    ``_t = ...; _C = ...; _Z = ...; d = _t;``. Здесь темпы и флаги
    подставляются в использующие строки, пока их выражения полностью
    разрешены (env сбрасывается на метках-целях перехода и
    инвалидируется при записи в операнды). При коммите байтового
    темпа (``d = _t``) выражения флагов переписываются через новое
    значение регистра (``_Z = (E == 0)`` становится ``(d == 0)``).

    borrow-цепочки (sub/sbc по байтам) честно требуют snapshot-флага:
    его выражение после записи в младший байт текстовой подстановкой
    не развернуть, поэтому такие присваивания остаются — анализ
    нужности (транзитивный, по переменным) выбрасывает только те
    присваивания темпов/флагов, на которые больше никто не ссылается.

    Push/pop через ``__sem_stack`` — моделирование стека AVR: для
    чтения не нужно (у ISR их сворачивает ``_fold_isr_frame`` в
    heuristic_cpp — туда они попадают как есть, drop_sem_stack=False).
    Фейковые ``rN = 0; /* UNVERIFIED ld/lpm … */`` превращаются в
    комментарий: значение регистра не выдумывается.
    """
    env: dict[str, str] = {}
    staged: list[str] = []
    # Метки-цели переходов — join-точки: env через них не течёт (значения
    # с разных предшественников разные). Обычные fallthrough-метки
    # транслитератора (перед каждой инструкцией) env не сбрасывают.
    goto_targets = set(re.findall(r"\bgoto\s+(L_\w+)\s*;", "\n".join(lines)))
    tracked = _TEMP_VARS_CLEAN + _FLAG_VARS

    def _invalidate(var: str, keep: set[str]) -> None:
        for name in list(env):
            if name not in keep and _mentions(env[name], var):
                del env[name]

    def _is_clean(expr: str) -> bool:
        # полностью разрешено: не содержит литеральных темпов/флагов
        return not any(_mentions(expr, v) for v in tracked)

    def _subst_clean(text: str, *, skip: str | None = None) -> str:
        for name, expr in list(env.items()):
            if name != skip and _is_clean(expr):
                text = _subst_word_clean(text, name, f"({expr})")
        return text

    for raw in lines:
        line = raw
        if drop_sem_stack and (_SEM_STACK_PUSH_RE.match(line) or _SEM_STACK_POP_RE.match(line)):
            continue
        pm = _POINTER_PLACEHOLDER_RE.match(line)
        if pm:
            staged.append(f"{pm.group(1)}; {pm.group(2)}")
            continue
        if _CLEAN_LABEL_RE.match(line):
            label = line.strip().split(":")[0].strip()
            if label in goto_targets:
                env.clear()
            staged.append(line)
            continue
        dm = _CLEAN_DECL_RE.match(line)
        if dm and dm.group(2) in tracked:
            if drop_temp_decls:
                continue
            staged.append(line)
            continue
        am = _CLEAN_ASSIGN_RE.match(line)
        if am and am.group(1) in tracked:
            var, expr = am.group(1), am.group(2).strip()
            # подставляем только разрешённые env-выражения; грязный
            # snapshot (литеральный _C в borrow-цепочке) остаётся как есть
            for tname, texpr in list(env.items()):
                if tname != var and _is_clean(texpr):
                    expr = _subst_word_clean(expr, tname, f"({texpr})" if var in _FLAG_VARS else texpr)
            env[var] = expr
            prefix = line[:line.index("=") + 1]
            staged.append(f"{prefix} {expr};")
            _invalidate(var, keep={var})
            continue
        # обычная строка: подставить только разрешённые env-выражения
        new_line = _subst_clean(line)
        new_line = re.sub(r"\(\(([^()]*(?:\([^()]*\))[^()]* )\) == 0\)", r"(\1) == 0", new_line)
        new_line = re.sub(r"\(\s*([A-Za-z_]\w*)\s*\^\s*\1\s*\)", "0", new_line)
        staged.append(new_line)
        if am:
            lhs = am.group(1).strip()
            rhs = am.group(2).strip()
            retargeted: set[str] = set()
            if rhs in ("_t", "_c") and rhs in env:
                # коммит байтового темпа в регистр: выражения, содержащие
                # текст темпа, теперь относятся к новому lhs
                texpr = env[rhs]
                for name in list(env):
                    if name != rhs and texpr and texpr in env[name]:
                        env[name] = env[name].replace(texpr, lhs)
                        retargeted.add(name)
            _invalidate(lhs, keep=retargeted)

    # нужны только присваивания темпов/флагов, на которые ссылаются
    # живые строки (транзитивно по правым частям)
    def var_of(ln: str) -> Optional[str]:
        m = re.match(r"^\s*([A-Za-z_]\w*)\s*=", ln)
        return m.group(1) if m and m.group(1) in tracked else None

    def is_temp_decl(ln: str) -> bool:
        dm = _CLEAN_DECL_RE.match(ln)
        return bool(dm and dm.group(2) in tracked)

    needed: set[str] = set()
    for ln in staged:
        if var_of(ln) is None and not is_temp_decl(ln):
            for var in tracked:
                if _mentions(ln, var):
                    needed.add(var)
    changed = True
    while changed:
        changed = False
        for ln in staged:
            fv = var_of(ln)
            if fv is not None and fv in needed:
                for var in tracked:
                    if var != fv and var not in needed and _mentions(ln, var):
                        needed.add(var)
                        changed = True
    return [ln for ln in staged
            if not (var_of(ln) is not None and var_of(ln) not in needed)]


_ABI_ORDER = (24, 25, 22, 23, 18, 19, 20, 21)  # порядок байт-аргументов AVR ABI




