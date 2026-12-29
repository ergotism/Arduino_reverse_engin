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
    if mn in ("lpm", "elpm"):
        # Чтение flash по Z (r31:r30) — настоящий pgm_read_byte, а не
        # фейковый ноль: иначе тела с таблицами читались как ассемблер.
        d = reg(0)
        target = rn(d) if d is not None else "r0"
        post_inc = len(ops) > 1 and "+" in ops[1]
        if mn == "elpm":
            addr_expr = "(((uint32_t)RAMPZ << 16) | ((uint16_t)r31 << 8) | r30)"
        else:
            addr_expr = "(((uint16_t)r31 << 8) | r30)"
        out = [f"{target} = pgm_read_byte((const void *)(uintptr_t){addr_expr});"]
        if post_inc:
            out += ["_t = (uint8_t)(r30 + 1);",
                    "_C = ((unsigned)r30 + 1 > 0xFF);",
                    "r31 = (uint8_t)(r31 + _C);",
                    "r30 = _t;"]
        return out
    if mn in _POINTER_OPS:
        d = reg(0)
        if mn in ("ld", "ldd", "xch") and d is not None:
            return [f"{rn(d)} = 0; /* UNVERIFIED sem_transliteration: доступ по указателю не перенесён */"]
        return ["; /* UNVERIFIED sem_transliteration: доступ по указателю не перенесён */"]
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
    return [f"; /* UNVERIFIED sem_transliteration: инструкция {mn} не перенесена */"]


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
            if rhs in ("_t", "_c"):
                # коммит байтового темпа в регистр: выражения, содержащие
                # текст темпа, теперь относятся к новому lhs. env[rhs] может
                # отсутствовать (снесён инвалидацией при записи snapshot-флага
                # цепочки) — литеральные упоминания темпа переписываем всё равно.
                texpr = env.get(rhs, "")
                for name in list(env):
                    if name != rhs and texpr and texpr in env[name]:
                        env[name] = env[name].replace(texpr, lhs)
                        retargeted.add(name)
                    elif name != rhs and _mentions(env[name], rhs):
                        # флаг-выражение ссылается на темп литерально
                        # ((_Z = (_t == 0))): после коммита темп — это lhs
                        env[name] = _subst_word_clean(env[name], rhs, lhs)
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


# --- Декомпиляторная чистка тел (общий проход heuristic/pseudo) ------------------
# Цель — вывод в стиле декомпилятора (Hex-Rays): структурированные циклы/if,
# локальные переменные вместо SSA-темпов лифтера и регистровых цепочек,
# `ticks += 1` вместо load/modify/merge-store. Все преобразования —
# текстовые и консервативные: идемпотентны, не трогают строки с вызовами
# там, где это меняет порядок побочных эффектов.

_GOTO_L_RE = re.compile(r"\bgoto\s+(L_[\w]+)\s*;")
_LABEL_ANY_RE = re.compile(r"^(\s*)(L_[\w]+):\s*(?:/\*.*\*/)?\s*$")
_LMS_LOAD_RE = re.compile(r"^(\s*)([A-Za-z_]\w*) = \(\(uint8_t\)\(?([A-Za-z_]\w*)\)?\);$")
_LMS_LOAD2_RE = re.compile(r"^(\s*)([A-Za-z_]\w*) = ([A-Za-z_]\w*);$")
_TEMP_NAME_RE = re.compile(
    r"^(?:v_0x[0-9A-Fa-f]+_\w+|j_0x[0-9A-Fa-f]+_r\d+|in_r\d+|r\d+|_t|_c)$")


def _drop_unreferenced_labels_dc(lines: list[str]) -> list[str]:
    targets: set[str] = set()
    for ln in lines:
        targets.update(_GOTO_L_RE.findall(ln))
    return [ln for ln in lines
            if not ((m := _LABEL_ANY_RE.match(ln)) and m.group(2) not in targets)]


def _fold_backward_goto_loops_dc(lines: list[str]) -> list[str]:
    """``L: ... if (c) goto L;`` -> ``do { ... } while (c);`` (простые случаи)."""
    for _round in range(20):
        changed = False
        label_at = {}
        for i, ln in enumerate(lines):
            m = _LABEL_ANY_RE.match(ln)
            if m:
                label_at[m.group(2)] = i
        for gi in range(len(lines) - 1, -1, -1):
            gm = re.search(r"\bif\s*\((.+)\)\s*goto\s+(L_[\w]+)\s*;\s*$",
                           lines[gi].strip())
            if not gm:
                continue
            cond, label = gm.group(1), gm.group(2)
            li = label_at.get(label)
            if li is None or li >= gi:
                continue
            segment = lines[li + 1:gi]
            if any(_GOTO_L_RE.search(s) for s in segment):
                continue
            body = [("  " + s if s.strip() else s) for s in segment]
            indent = lines[li][:len(lines[li]) - len(lines[li].lstrip())]
            lines[li:gi + 1] = [
                f"{indent}{label}:",
                f"{indent}do {{",
                *body,
                f"{indent}}} while ({cond});",
            ]
            changed = True
            break
        if not changed:
            break
    return lines


def _fold_byte_idioms_dc(lines: list[str]) -> list[str]:
    out: list[str] = []
    self_op_res = [
        re.compile(r"^(\s*)([A-Za-z_]\w*) = \(\(uint8_t\)\(\2 ([+-]) "
                   r"(0x[0-9A-Fa-f]+|\d+)\)\);$"),
        re.compile(r"^(\s*)([A-Za-z_]\w*) = \(uint8_t\)\(\2 ([+-]) "
                   r"(0x[0-9A-Fa-f]+|\d+)\);$"),
        re.compile(r"^(\s*)([A-Za-z_]\w*) = \(\2 ([+-]) "
                   r"(0x[0-9A-Fa-f]+|\d+)\);$"),
        re.compile(r"^(\s*)([A-Za-z_]\w*) = \2 ([+-]) "
                   r"(0x[0-9A-Fa-f]+|\d+);$"),
    ]
    for ln in lines:
        if "(uint8_t)" in ln:
            ln = re.sub(r"-\s*0xFF\b", "+ 1", ln)
        ln = ln.replace("((uint8_t)0)", "0")
        ln = re.sub(r"\(\(([A-Za-z_]\w*)\)\)", r"(\1)", ln)
        ln = re.sub(r"\(\(([A-Za-z_]\w*)\) ([+\-*/%&|^])", r"(\1 \2", ln)
        ln = re.sub(r"([+\-]) \(([A-Za-z_]\w*)\)\)", r"\1 \2)", ln)
        ln = re.sub(r"\(\((0x[0-9A-Fa-f]+)\)\)", r"\1", ln)
        ln = re.sub(r"^(\s*[A-Za-z_]\w* = )\((0x[0-9A-Fa-f]+)\);$", r"\1\2;", ln)
        ln = re.sub(r"!\(\(([A-Za-z_]\w*)\) == 0\)", r"(\1 != 0)", ln)
        ln = re.sub(r"!\(\s*([A-Za-z_]\w*) == 0\s*\)", r"(\1 != 0)", ln)
        ln = re.sub(r"!\(\(([A-Za-z_]\w*) == 0\)\)", r"(\1 != 0)", ln)
        done = False
        for rx in self_op_res:
            m = rx.match(ln)
            if m:
                indent, var, op, imm = m.groups()
                val = int(imm, 0)
                if op == "+" and val == 0xFF:
                    continue  # без каста это не +1 — не трогаем
                if op == "-" and val == 0xFF:
                    op, val = "+", 1
                if op == "+" and val == 1:
                    ln = f"{indent}++{var};"
                elif op == "-" and val == 1:
                    ln = f"{indent}--{var};"
                elif op == "+":
                    ln = f"{indent}{var} += {imm};"
                else:
                    ln = f"{indent}{var} -= {imm};"
                done = True
                break
        out.append(ln)
    return out


def _fold_load_modify_store_dc(lines: list[str]) -> list[str]:
    """``r = (uint8_t)G; r += 1; G = merge(G, r)`` -> ``G += 1;`` (младший байт)."""
    op_re = re.compile(r"^\s*([A-Za-z_]\w*) (\+=|-=) (0x[0-9A-Fa-f]+|\d+);$")
    inc_re = re.compile(r"^\s*(\+\+|--)([A-Za-z_]\w*);$")
    out: list[str] = []
    i = 0
    while i < len(lines):
        m = _LMS_LOAD_RE.match(lines[i]) or _LMS_LOAD2_RE.match(lines[i])
        folded = False
        if m and m.group(2) != m.group(3):
            indent, r, g = m.group(1), m.group(2), m.group(3)
            net = 0
            j = i + 1
            while j < len(lines):
                mo = op_re.match(lines[j])
                if mo and mo.group(1) == r:
                    net += int(mo.group(3), 0) * (1 if mo.group(2) == "+=" else -1)
                    j += 1
                    continue
                mi = inc_re.match(lines[j])
                if mi and mi.group(2) == r:
                    net += 1 if mi.group(1) == "++" else -1
                    j += 1
                    continue
                break
            if j > i + 1 and j < len(lines):
                store_re = re.compile(
                    rf"^\s*{re.escape(g)} = \(uint16_t\)\(\({re.escape(g)} & "
                    rf"0xFF00u\) \| \(uint8_t\)\({re.escape(r)}\)\);$")
                if store_re.match(lines[j]):
                    if net == 1:
                        out.append(f"{indent}++{g};")
                    elif net == -1:
                        out.append(f"{indent}--{g};")
                    elif net > 0:
                        out.append(f"{indent}{g} += {net};")
                    elif net < 0:
                        out.append(f"{indent}{g} -= {-net};")
                    i = j + 1
                    folded = True
        if not folded:
            out.append(lines[i])
            i += 1
    return out


def _drop_zero_register_dc(lines: list[str]) -> list[str]:
    # r1 — нулевой регистр по конвенции ABI этих лифтеров: `r1 = 0;` шум.
    out = []
    for ln in lines:
        m = re.match(r"^\s*r1\s*=\s*(.+);\s*$", ln)
        if m and m.group(1).strip() in ("0", "((uint8_t)0)", "(uint8_t)0"):
            continue
        out.append(ln)
    return out


def _inline_single_use_dc(lines: list[str]) -> list[str]:
    """Инлайн SSA-темпов лифтера, используемых ровно один раз после записи.

    Консервативно: между записью и использованием не должно быть меток,
    записей в переменные выражения и (для выражений с вызовами) вообще
    никаких исполняемых строк.
    """
    var_re = re.compile(r"(v_0x[0-9A-Fa-f]+_r\d+|j_0x[0-9A-Fa-f]+_r\d+|in_r\d+)")
    stripped = []
    for ln in lines:
        dm = re.match(r"^(\s*(?:static\s+)?[\w:]+\s+((?:v_0x[0-9A-Fa-f]+|"
                      r"j_0x[0-9A-Fa-f]+)_r\d+|in_r\d+))\s*=\s*0\s*;\s*$", ln)
        stripped.append(f"{dm.group(1)};" if dm else ln)
    lines = stripped
    for _round in range(80):
        changed = False
        for idx, line in enumerate(lines):
            m = re.match(r"^\s*(?:[\w:]+\s+)?(v_0x[0-9A-Fa-f]+_r\d+|"
                         r"j_0x[0-9A-Fa-f]+_r\d+|in_r\d+)\s*=\s*(.+);\s*$", line)
            if not m:
                continue
            var, expr = m.group(1), m.group(2).strip()
            if any(op in expr for op in ("++", "--")):
                continue
            uses = [j for j in range(idx + 1, len(lines))
                    if _mentions(lines[j], var)]
            assigns = [j for j, ln in enumerate(lines)
                       if re.match(rf"^\s*(?:[\w:]+\s+)?{re.escape(var)}\s*=", ln)]
            if len(uses) != 1 or len(assigns) != 1:
                continue
            use_idx = uses[0]
            expr_vars = set(re.findall(r"\b[A-Za-z_]\w*\b", expr))
            bad = False
            for k in range(idx + 1, use_idx):
                ln = lines[k]
                if _LABEL_ANY_RE.match(ln):
                    bad = True
                elif re.search(r"\w+\s*\(", expr) and ln.strip() \
                        and not ln.strip().startswith("//") \
                        and not ln.strip().startswith("/*"):
                    bad = True  # вызов в выражении не двигаем через операторы
                elif any(re.match(rf"^\s*(?:[\w:]+\s+)?{re.escape(v)}\s*"
                                  r"(?:\+=|-=|\[|=)", ln) for v in expr_vars):
                    bad = True
                if bad:
                    break
            if bad:
                continue
            lines[use_idx] = _subst_word_clean(lines[use_idx], var, f"({expr})")
            del lines[idx]
            changed = True
            break
        if not changed:
            break
    # декларации темпов, которые после инлайна не встречаются, — выкинуть
    out = []
    for idx, ln in enumerate(lines):
        dm = _CLEAN_DECL_RE.match(ln)
        if dm and var_re.fullmatch(dm.group(2)):
            var = dm.group(2)
            if not any(_mentions(other, var)
                       for j, other in enumerate(lines) if j != idx):
                continue
        out.append(ln)
    return out


def _drop_dead_temp_assigns_dc(lines: list[str]) -> list[str]:
    """Присваивания темпам/регистрам, значение которых больше нигде не читается.

    Использование в собственном объявлении не считается чтением.
    """
    out = []
    for idx, ln in enumerate(lines):
        m = _CLEAN_ASSIGN_RE.match(ln)
        if m and _TEMP_NAME_RE.match(m.group(1)):
            var, expr = m.group(1), m.group(2)

            def _is_read(other: str) -> bool:
                dm = _CLEAN_DECL_RE.match(other)
                return not (dm and dm.group(2) == var) and _mentions(other, var)

            if not re.search(r"\w+\s*\(", expr) and not any(
                    _is_read(other)
                    for j, other in enumerate(lines) if j != idx):
                continue
        out.append(ln)
    return out


def _drop_overwritten_assigns_dc(lines: list[str]) -> list[str]:
    """Побочно-свободные присваивания, перезаписанные до любого чтения.

    Типичный случай — seed ``r24 = arg;`` транслитерации/native: следом
    регистр перезаписывается реальной загрузкой, значение seed не читается.
    """
    out = []
    for idx, ln in enumerate(lines):
        m = _CLEAN_ASSIGN_RE.match(ln)
        drop = False
        if m and _TEMP_NAME_RE.match(m.group(1)):
            var, expr = m.group(1), m.group(2).strip()
            # RHS без побочных эффектов: нет вызовов и ++/-- (касты — не вызовы)
            if not re.search(r"[A-Za-z_]\w*\s*\(", expr) \
                    and "++" not in expr and "--" not in expr:
                for other in lines[idx + 1:]:
                    if _LABEL_ANY_RE.match(other):
                        break
                    if not _mentions(other, var):
                        continue
                    am = _CLEAN_ASSIGN_RE.match(other)
                    if am and am.group(1) == var \
                            and not _mentions(am.group(2), var):
                        drop = True
                    break
        if not drop:
            out.append(ln)
    return out


def rename_decompiled_vars(sig: str, lines: list[str]) -> tuple[str, list[str]]:
    """Переименовать параметры in_rN и SSA-темпы в читаемые имена (t0, i, j)."""
    mapping: dict[str, str] = {}

    def reg_of(var: str) -> Optional[str]:
        mm = re.search(r"_(r\d+)$", var)
        return mm.group(1) if mm else None

    for p in re.findall(r"\b(in_r\d+)\b", sig):
        reg = reg_of(p)
        mapping[p] = {"r24": "arg", "r25": "arg_hi"}.get(reg or "", f"arg_{reg}")
    phi_groups: dict[str, str] = {}
    phi_names = iter(["i", "j", "k", "m", "n"])
    t_counter = 0
    for line in lines:
        for var in re.findall(r"\b(v_0x[0-9A-Fa-f]+_r\d+|j_0x[0-9A-Fa-f]+_r\d+|in_r\d+)\b", line):
            if var in mapping:
                continue
            if var.startswith("j_"):
                reg = reg_of(var) or "?"
                if reg not in phi_groups:
                    phi_groups[reg] = next(phi_names, f"i_{len(phi_groups)}")
                mapping[var] = phi_groups[reg]
            elif var.startswith("in_r"):
                mapping[var] = "arg" if reg_of(var) == "r24" else f"arg_{reg_of(var)}"
            else:
                mapping[var] = f"t{t_counter}"
                t_counter += 1
    if not mapping:
        return sig, lines
    for old in sorted(mapping, key=len, reverse=True):
        sig = _subst_word_clean(sig, old, mapping[old])
        lines = [_subst_word_clean(ln, old, mapping[old]) for ln in lines]
    seen_decl: set[str] = set()
    out: list[str] = []
    for ln in lines:
        dm = _CLEAN_DECL_RE.match(ln)
        if dm and dm.group(2) in mapping.values():
            if dm.group(2) in seen_decl:
                continue
            seen_decl.add(dm.group(2))
        if re.match(r"^\s*([A-Za-z_]\w*)\s*=\s*\(?\s*\1\s*\)?\s*;\s*$", ln):
            continue
        out.append(ln)
    return sig, out


def _collapse_empty_loops_dc(lines: list[str]) -> list[str]:
    # комментарии «только флаги» — шум транслитерации
    lines = [ln for ln in lines
             if not (ln.strip().startswith("/*") and "только флаги" in ln)]
    out: list[str] = []
    i = 0
    while i < len(lines):
        if lines[i].strip() == "do {" and i + 1 < len(lines):
            m = re.match(r"^(\s*)\}\s*while\s*\((.+)\);\s*$", lines[i + 1])
            if m:
                out.append(f"{lines[i][:len(lines[i]) - len(lines[i].lstrip())]}"
                           f"do {{ }} while ({m.group(2)});")
                i += 2
                continue
        out.append(lines[i])
        i += 1
    return out


def _drop_dead_decls_dc(lines: list[str], sig: str) -> list[str]:
    for _round in range(3):
        changed = False
        out = []
        for idx, ln in enumerate(lines):
            dm = _CLEAN_DECL_RE.match(ln)
            if dm:
                var = dm.group(2)
                init = dm.group(3) or ""
                used = _mentions(sig, var) or any(
                    _mentions(other, var)
                    for j, other in enumerate(lines) if j != idx)
                if not used and not re.search(r"\w+\s*\(", init):
                    changed = True
                    continue
            out.append(ln)
        lines = out
        if not changed:
            break
    return lines


def _fold_zero_reg_seed_dc(lines: list[str], sig: str) -> list[str]:
    """Seed-объявление ``uint8_t in_r1 = 0;`` (нулевой регистр) -> литерал 0."""
    if re.search(r"\(\s*[^)]*\bin_r1\b", sig):
        return lines  # настоящий параметр лифтера — не трогаем
    out = []
    seeded = False
    for ln in lines:
        dm = _CLEAN_DECL_RE.match(ln)
        if dm and dm.group(2) == "in_r1" and (dm.group(3) or "").strip() in ("0", "((uint8_t)0)"):
            seeded = True
            continue
        out.append(ln)
    if not seeded:
        return lines
    return [_subst_word_clean(ln, "in_r1", "0") for ln in out]


def _drop_dead_multi_decls_dc(lines: list[str], sig: str) -> list[str]:
    """Мульти-объявления вида ``uint8_t _C = 0, _Z = 0, ...;``: выкинуть
    деклараторы, которые больше нигде не читаются."""
    decl_re = re.compile(r"^(\s*(?:static\s+)?[\w:]+)\s+(.+);$")
    out = []
    for idx, ln in enumerate(lines):
        m = decl_re.match(ln)
        if m and "," in m.group(2):
            parts = [p.strip() for p in m.group(2).split(",")]
            names = []
            ok = True
            for p in parts:
                nm = re.match(r"([A-Za-z_]\w*)", p)
                if not nm:
                    ok = False
                    break
                names.append(nm.group(1))
            if ok and len(names) > 1:
                others = "\n".join(x for j, x in enumerate(lines) if j != idx)
                keep = [p for p, n in zip(parts, names)
                        if _mentions(others, n) or _mentions(sig, n)]
                if not keep:
                    continue
                if len(keep) < len(parts):
                    out.append(f"{m.group(1)} {', '.join(keep)};")
                    continue
        out.append(ln)
    return out


def cleanup_decompiled_lines(lines: list[str], *, sig: str = "",
                             inline_temps: bool = True,
                             rename: bool = True) -> tuple[str, list[str]]:
    """Проход читаемости поверх тел heuristic/pseudo (см. шапку раздела).

    Возвращает (сигнатура, строки); сигнатура нужна переименованию
    параметров. Идемпотентен на уже чистых телах.
    """
    # fallthrough-метки транслитерации без goto мешают остальным проходам
    lines = _drop_unreferenced_labels_dc(lines)
    lines = _fold_byte_idioms_dc(lines)
    lines = _fold_load_modify_store_dc(lines)
    lines = _drop_zero_register_dc(lines)
    lines = _fold_zero_reg_seed_dc(lines, sig)
    if inline_temps:
        lines = _inline_single_use_dc(lines)
    lines = _fold_backward_goto_loops_dc(lines)
    lines = _drop_unreferenced_labels_dc(lines)
    lines = _drop_dead_temp_assigns_dc(lines)
    lines = _drop_overwritten_assigns_dc(lines)
    if rename:
        sig, lines = rename_decompiled_vars(sig, lines)
    # после инлайна/переименования появляются новые ``x = (x + 1)`` и ``((x))``
    lines = _fold_byte_idioms_dc(lines)
    lines = _collapse_empty_loops_dc(lines)
    lines = _drop_dead_multi_decls_dc(lines, sig)
    lines = _drop_dead_decls_dc(lines, sig)
    lines = _drop_unreferenced_labels_dc(lines)
    deduped: list[str] = []
    for ln in lines:
        if deduped and ln.strip().startswith("return") \
                and deduped[-1].strip() == ln.strip():
            continue
        deduped.append(ln)
    return sig, deduped


_ABI_ORDER = (24, 25, 22, 23, 18, 19, 20, 21)  # порядок байт-аргументов AVR ABI




