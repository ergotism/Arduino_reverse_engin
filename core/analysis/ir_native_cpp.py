# core/analysis/ir_native_cpp.py
"""Native C++ лифтер (план §8, PR-3): читаемый C++ без VM для функций, где это
доказуемо; остальное — документированный отказ. Не универсальный декомпилятор:
покрытие наращивается по фикстурам, а не обещается для произвольной прошивки.

Модель v1 (fail-closed):
- регистры r0..r31 → локальные `uint8_t rN` (dataflow-переменные — позже);
- поток управления — goto-блоки с метками по адресам (план §8.1 разрешает
  goto-блок вместо выдуманных структур; структурирование CFG — по фикстурам);
- условие ветвления доказывается только по непосредственному образцу
  cp/cpi/tst в том же базовом блоке (флаги не трогают не-флаговые инструкции,
  но перезапись операндов и метки входа в блок образец сбрасывают);
- прямые вызовы известных функций → `fn_0xADDR();`, callee в fallback → TODO;
- push/pop моделируются явным стеком (семантика сохранена буквально);
- статичная SRAM (lds/sts) → глобалы `__sram_0xAAAA`; именованные SFR
  (in/out/sbi/cbi) → присваивания по именам avr-libc.

Статусы (§8.4): native_ok | native_partial (TODO внутри) | fallback_ir
(тело не эмитится, только комментарий с причиной). Целиком отказываются:
ISR и reset-вектор, рекурсия, косвенные вызовы/переходы, доступ по указателю
(ld/st X/Y/Z), timed-регистры WDTCSR/CLKPR/SPMCSR, непокрытые инструкции.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any, Optional

from core.analysis.avr_hardware_defs import get_hardware_defs

STATUS_OK = "native_ok"
STATUS_PARTIAL = "native_partial"
STATUS_FALLBACK = "fallback_ir"

_TIMED_REG_NAMES = frozenset({"WDTCSR", "CLKPR", "SPMCSR"})
_POINTER_MNEMS = frozenset({"ld", "st", "ldd", "std", "xch", "las", "lac", "lat"})
_INDIRECT_MNEMS = frozenset({"icall", "eicall", "ijmp", "eijmp"})
_BRANCH_MNEMS = frozenset({
    "breq", "brne", "brzs", "brzc", "brlo", "brsh", "brcs", "brcc",
    "brmi", "brpl", "brlt", "brge", "brvs", "brvc", "brhs", "brhc",
    "brts", "brtc", "brbs", "brbc",
})
# Инструкции, не лифтящиеся в v1, но не валящие функцию целиком: TODO-строка.
_TODO_MNEMS = frozenset({
    "adc", "sbc", "sbci", "cpc", "rol", "ror", "fmul", "fmuls", "fmulsu",
    "sleep", "wdr", "break", "des", "lpm", "elpm", "spm", "reti",
    "sbic", "sbis", "sbrc", "sbrs",
    "sec", "sez", "sen", "sev", "seh", "set", "clc", "clz", "cln", "clv",
    "clh", "clt", "bset", "bclr", "bst", "bld",
})
# Все мнемоники, которые v1 хотя бы распознаёт (непознанная → fallback функции).
_KNOWN_MNEMS = _TODO_MNEMS | _POINTER_MNEMS | _INDIRECT_MNEMS | _BRANCH_MNEMS | frozenset({
    "add", "adiw", "and", "andi", "asr", "call", "cbi", "cbr", "cli", "clr",
    "com", "cp", "cpi", "dec", "eor", "eori", "in", "inc", "jmp", "ldi",
    "lds", "lsl", "lsr", "mov", "movw", "mul", "muls", "mulsu", "neg", "nop",
    "or", "ori", "out", "pop", "push", "rcall", "ret", "rjmp", "sbi", "sbiw",
    "sbr", "sei", "sts", "sub", "subi", "swap", "tst",
})
# Пишущие флаги SREG (сброс образца cp/cpi/tst; сами cp/cpi/tst ставят образец).
_FLAG_WRITERS = frozenset({
    "add", "adc", "sub", "sbc", "subi", "sbci", "cpi", "cp", "cpc", "inc",
    "dec", "neg", "clr", "and", "andi", "or", "ori", "eor", "eori", "tst",
    "lsl", "lsr", "asr", "rol", "ror", "mul", "muls", "mulsu", "fmul",
    "fmuls", "fmulsu", "adiw", "sbiw", "com",
})
_REG_RE = re.compile(r"r([0-9]|[12][0-9]|3[01])")


def _hex(address: int) -> str:
    return f"0x{address:04X}"


def _reg(token: Any) -> Optional[int]:
    match = _REG_RE.fullmatch(str(token).strip().lower())
    return int(match.group(1)) if match else None


def _num(token: Any) -> Optional[int]:
    try:
        return int(str(token).strip().lower().rstrip(","), 0)
    except ValueError:
        return None


def _imm8(value: int) -> str:
    return f"0x{value & 0xFF:02X}"


def _fn_name(entry: int) -> str:
    return f"fn_{_hex(entry)}"


@dataclass
class NativeLiftResult:
    code: str
    statuses: list[dict[str, Any]] = field(default_factory=list)


def _sfr_maps(mcu_type: str) -> tuple[dict[int, str], dict[int, str]]:
    """(data-адреса -> имя, io-адреса -> имя) как в волновом скане evidence."""
    try:
        defs = get_hardware_defs(mcu_type)
    except Exception:
        return {}, {}
    data_map = {int(a): info.name for a, info in defs.mem_regs.items()}
    io_map = {int(a): info.name for a, info in defs.io_regs.items()}
    if defs.io_mem_offset:
        for addr, name in io_map.items():
            data_map.setdefault(addr + defs.io_mem_offset, name)
    return data_map, io_map


def _insns_of(program: Any, entry: int) -> list[tuple[int, str, list[str]]]:
    function = program.functions.get(entry)
    if function is None:
        return []
    out: list[tuple[int, str, list[str]]] = []
    for address in function.addresses:
        record = program.records.get(address)
        if not record:
            continue
        mnemonic = str(record.get("mnemonic", "")).lower()
        ops = [str(op).strip() for op in record.get("operands", [])]
        if mnemonic:
            out.append((address, mnemonic, ops))
    return out


def _resolve_target(token: str, name_to_entry: dict[str, int]) -> Optional[int]:
    value = _num(token)
    if value is not None:
        return value
    return name_to_entry.get(token.strip())


def _call_graph(program: Any, insns_by_entry: dict[int, list],
                name_to_entry: dict[str, int]) -> dict[int, set[int]]:
    graph: dict[int, set[int]] = {}
    for entry, insns in insns_by_entry.items():
        targets: set[int] = set()
        for _addr, mnemonic, ops in insns:
            if mnemonic in ("call", "rcall", "jmp", "rjmp") and ops:
                target = _resolve_target(ops[0], name_to_entry)
                if target is not None and target in program.functions:
                    targets.add(target)
        graph[entry] = targets
    return graph


def _recursive_entries(graph: dict[int, set[int]]) -> set[int]:
    recursive: set[int] = set()
    for start in graph:
        stack = list(graph.get(start, ()))
        seen: set[int] = set()
        while stack:
            node = stack.pop()
            if node == start:
                recursive.add(start)
                break
            if node in seen:
                continue
            seen.add(node)
            stack.extend(graph.get(node, ()))
    return recursive


def _sfr_name(mnemonic: str, ops: list[str], data_map: dict[int, str],
              io_map: dict[int, str]) -> Optional[str]:
    """Имя SFR для инструкции доступа к памяти/портам (None — не SFR/не число)."""
    if mnemonic in ("in", "lds"):
        token = ops[1] if len(ops) > 1 else None
    elif mnemonic in ("out", "sts", "sbi", "cbi", "sbic", "sbis"):
        token = ops[0] if ops else None
    else:
        return None
    addr = _num(token) if token is not None else None
    if addr is None:
        return None
    if mnemonic in ("lds", "sts"):
        return data_map.get(addr)
    return io_map.get(addr) or data_map.get(addr)


def _classify(program: Any, entry: int, insns: list, data_map: dict[int, str],
              io_map: dict[int, str], recursive: set[int]) -> Optional[str]:
    """Причина fallback_ir или None, если функция лифтится (ok/partial)."""
    function = program.functions[entry]
    if getattr(function, "is_isr", False):
        return "ISR не лифтится в native v1"
    if getattr(function, "is_reset", False) or entry == getattr(program, "reset_address", None):
        return "reset-вектор — точка входа эмиттера, не лифтится"
    if entry in recursive:
        return "рекурсия"
    for _addr, mnemonic, ops in insns:
        if mnemonic in _INDIRECT_MNEMS:
            return f"косвенный вызов/переход ({mnemonic}) без доказанных целей"
        if mnemonic in _POINTER_MNEMS:
            return f"доступ по указателю ({mnemonic}) с вычисляемым адресом"
        if mnemonic not in _KNOWN_MNEMS:
            return f"непокрытая инструкция {mnemonic}"
        name = _sfr_name(mnemonic, ops, data_map, io_map)
        if name in _TIMED_REG_NAMES:
            return f"timed-регистр {name}"
    return None


# Образец флагов: (kind, lhs, rhs, regs) — kind "cmp" (cp/cpi) или "tst".
_Pattern = tuple[str, str, Optional[str], frozenset]


def _cond_expr(kind: str, lhs: str, rhs: Optional[str]) -> str:
    if kind == "eq":
        return f"{lhs} == {rhs}"
    if kind == "ne":
        return f"{lhs} != {rhs}"
    if kind == "lt_u":
        return f"{lhs} < {rhs}"
    if kind == "ge_u":
        return f"{lhs} >= {rhs}"
    if kind == "lt_s":
        return f"(int8_t){lhs} < (int8_t){rhs}"
    if kind == "ge_s":
        return f"(int8_t){lhs} >= (int8_t){rhs}"
    if kind == "diff_neg":
        return f"(int8_t)((uint8_t)({lhs} - {rhs})) < 0"
    if kind == "diff_nonneg":
        return f"(int8_t)((uint8_t)({lhs} - {rhs})) >= 0"
    if kind == "lhs_neg":
        return f"(int8_t){lhs} < 0"
    if kind == "lhs_nonneg":
        return f"(int8_t){lhs} >= 0"
    raise AssertionError(kind)


def _branch_condition(mnemonic: str, ops: list[str],
                      pattern: Optional[_Pattern]) -> tuple[str, Optional[str]]:
    """(режим, c-выражение): режим goto | always | never | todo."""
    if pattern is None:
        return "todo", None
    kind, lhs, rhs, _regs = pattern
    if mnemonic in ("brbs", "brbc"):
        bit = _num(ops[0]) if ops else None
        base = {
            0: {"cmp": ("lt_u", "ge_u")}.get(kind),
            1: ("eq", "ne"),
            2: {"cmp": ("diff_neg", "diff_nonneg"), "tst": ("lhs_neg", "lhs_nonneg")}.get(kind),
            3: {"tst": ("never", "always")}.get(kind),
        }.get(bit)
        if base is None:
            return "todo", None
        taken, skipped = base
        chosen = taken if mnemonic == "brbs" else skipped
        if chosen in ("always", "never"):
            return chosen, None
        return "goto", _cond_expr(chosen, lhs, rhs)
    table_cmp = {
        "breq": "eq", "brzs": "eq", "brne": "ne", "brzc": "ne",
        "brlo": "lt_u", "brcs": "lt_u", "brsh": "ge_u", "brcc": "ge_u",
        "brlt": "lt_s", "brge": "ge_s", "brmi": "diff_neg", "brpl": "diff_nonneg",
    }
    table_tst = {
        "breq": "eq", "brzs": "eq", "brne": "ne", "brzc": "ne",
        "brmi": "lhs_neg", "brpl": "lhs_nonneg", "brlt": "lhs_neg",
        "brge": "lhs_nonneg", "brvs": "never", "brvc": "always",
    }
    chosen_kind = (table_cmp if kind == "cmp" else table_tst).get(mnemonic)
    if chosen_kind is None:
        return "todo", None
    if chosen_kind in ("always", "never"):
        return chosen_kind, None
    return "goto", _cond_expr(chosen_kind, lhs, rhs)


def _dest_regs(mnemonic: str, ops: list[str]) -> set[int]:
    """Регистры, записываемые инструкцией (для сброса образца флагов)."""
    if mnemonic == "movw" and len(ops) == 2:
        regs = {_reg(ops[0]), _reg(ops[1])}
        return {r for r in regs if r is not None}
    if mnemonic in ("push", "out", "sts", "sbi", "cbi", "sbic", "sbis", "sbrc",
                    "sbrs", "bst", "bld", "call", "rcall", "jmp", "ret", "reti"):
        return set()
    reg = _reg(ops[0]) if ops else None
    return {reg} if reg is not None else set()


@dataclass
class _FnEmit:
    lines: list[str] = field(default_factory=list)
    partial: bool = False
    uses_stack: bool = False
    sram_addrs: set[int] = field(default_factory=set)


def _lift_function_body(program: Any, entry: int, insns: list,
                        statuses: dict[int, str], name_to_entry: dict[str, int],
                        data_map: dict[int, str], io_map: dict[int, str]) -> _FnEmit:
    emit = _FnEmit()
    internal_targets: set[int] = set()
    for _addr, mnemonic, ops in insns:
        if mnemonic in _BRANCH_MNEMS or mnemonic in ("rjmp", "jmp"):
            token = ops[-1] if mnemonic in ("brbs", "brbc") and len(ops) > 1 else (ops[0] if ops else None)
            target = _resolve_target(token, name_to_entry) if token else None
            if target is not None and target not in program.functions:
                internal_targets.add(target)

    def todo(site: str, mnemonic: str, ops: list[str], why: str = "") -> None:
        emit.partial = True
        suffix = f" — {why}" if why else ""
        emit.lines.append(
            f"    /* TODO(native): {mnemonic} {' '.join(ops)} @ {site}{suffix} */")

    pattern: Optional[_Pattern] = None
    for address, mnemonic, ops in insns:
        site = _hex(address)
        if address in internal_targets:
            emit.lines.append(f"  L_{site}:")
            pattern = None

        def set_pattern(new: Optional[_Pattern]) -> None:
            nonlocal pattern
            pattern = new

        if mnemonic == "ldi" and len(ops) == 2:
            reg, imm = _reg(ops[0]), _num(ops[1])
            if reg is not None and imm is not None:
                emit.lines.append(f"    r{reg} = {_imm8(imm)};")
            else:
                todo(site, mnemonic, ops)
        elif mnemonic == "mov" and len(ops) == 2:
            dst, src = _reg(ops[0]), _reg(ops[1])
            if dst is not None and src is not None:
                emit.lines.append(f"    r{dst} = r{src};")
            else:
                todo(site, mnemonic, ops)
        elif mnemonic == "movw" and len(ops) == 2:
            dst, src = _reg(ops[0]), _reg(ops[1])
            if dst is not None and src is not None:
                emit.lines.append(
                    f"    {{ uint16_t _w = (uint16_t)((r{src + 1} << 8) | r{src});"
                    f" r{dst + 1} = (uint8_t)(_w >> 8); r{dst} = (uint8_t)_w; }}")
            else:
                todo(site, mnemonic, ops)
        elif mnemonic in ("clr", "ser") and ops:
            reg = _reg(ops[0])
            if reg is not None:
                emit.lines.append(f"    r{reg} = {_imm8(0xFF if mnemonic == 'ser' else 0)};")
            else:
                todo(site, mnemonic, ops)
        elif mnemonic == "nop":
            pass
        elif mnemonic in ("cpi", "cp", "tst"):
            emit.lines.append(f"    /* {mnemonic} {' '.join(ops)} — только флаги */")
            if mnemonic == "cpi" and len(ops) == 2 and _reg(ops[0]) is not None and _num(ops[1]) is not None:
                reg = _reg(ops[0])
                set_pattern(("cmp", f"r{reg}", _imm8(_num(ops[1]) or 0), frozenset({reg})))
            elif mnemonic == "cp" and len(ops) == 2 and _reg(ops[0]) is not None and _reg(ops[1]) is not None:
                set_pattern(("cmp", f"r{_reg(ops[0])}", f"r{_reg(ops[1])}",
                             frozenset({_reg(ops[0]), _reg(ops[1])})))
            elif mnemonic == "tst" and ops and _reg(ops[0]) is not None:
                set_pattern(("tst", f"r{_reg(ops[0])}", "0x00", frozenset({_reg(ops[0])})))
            else:
                todo(site, mnemonic, ops)
                set_pattern(None)
            continue
        elif mnemonic in _BRANCH_MNEMS:
            mode, expr = _branch_condition(mnemonic, ops, pattern)
            token = ops[-1] if mnemonic in ("brbs", "brbc") and len(ops) > 1 else (ops[0] if ops else None)
            target = _resolve_target(token, name_to_entry) if token else None
            if target is None or target in program.functions:
                todo(site, mnemonic, ops, "цель вне функции")
            elif mode == "always":
                emit.lines.append(f"    goto L_{_hex(target)};  /* {mnemonic} — всегда (tst) */")
            elif mode == "never":
                emit.lines.append(f"    /* {mnemonic} не берётся после tst @ {site} */")
            elif mode == "goto":
                emit.lines.append(f"    if ({expr}) goto L_{_hex(target)};")
            else:
                todo(site, mnemonic, ops, "условие не доказано образцом cp/cpi/tst")
        elif mnemonic in ("call", "rcall", "jmp", "rjmp"):
            target = _resolve_target(ops[0], name_to_entry) if ops else None
            tail = mnemonic in ("jmp", "rjmp")
            if target is not None and target in program.functions:
                if statuses.get(target) == STATUS_FALLBACK:
                    todo(site, mnemonic, ops, f"callee {_fn_name(target)} в fallback_ir (IR-скелет)")
                else:
                    emit.lines.append(f"    {_fn_name(target)}();")
                if tail:
                    emit.lines.append("    return;")
            elif target is not None and tail:
                emit.lines.append(f"    goto L_{_hex(target)};")
            else:
                todo(site, mnemonic, ops, "цель вызова не разрешена")
            set_pattern(None)
            continue
        elif mnemonic == "ret":
            emit.lines.append("    return;")
            set_pattern(None)
            continue
        elif mnemonic == "push" and ops:
            reg = _reg(ops[0])
            if reg is not None:
                emit.uses_stack = True
                emit.lines.append(f"    __native_push(r{reg});")
            else:
                todo(site, mnemonic, ops)
        elif mnemonic == "pop" and ops:
            reg = _reg(ops[0])
            if reg is not None:
                emit.uses_stack = True
                emit.lines.append(f"    r{reg} = __native_pop();")
            else:
                todo(site, mnemonic, ops)
        elif mnemonic in ("in", "out", "lds", "sts", "sbi", "cbi"):
            _lift_memory_op(emit, site, mnemonic, ops, data_map, io_map, todo)
        elif mnemonic in ("add", "sub", "and", "or", "eor") and len(ops) == 2:
            dst, src = _reg(ops[0]), _reg(ops[1])
            if dst is not None and src is not None:
                op = {"add": "+", "sub": "-", "and": "&", "or": "|", "eor": "^"}[mnemonic]
                emit.lines.append(f"    r{dst} = (uint8_t)(r{dst} {op} r{src});")
            else:
                todo(site, mnemonic, ops)
        elif mnemonic in ("subi", "andi", "ori", "eori") and len(ops) == 2:
            dst, imm = _reg(ops[0]), _num(ops[1])
            if dst is not None and imm is not None:
                op = {"subi": "-", "andi": "&", "ori": "|", "eori": "^"}[mnemonic]
                emit.lines.append(f"    r{dst} = (uint8_t)(r{dst} {op} {_imm8(imm)});")
            else:
                todo(site, mnemonic, ops)
        elif mnemonic == "sbr" and len(ops) == 2:
            dst, imm = _reg(ops[0]), _num(ops[1])
            if dst is not None and imm is not None:
                emit.lines.append(f"    r{dst} = (uint8_t)(r{dst} | {_imm8(imm)});")
            else:
                todo(site, mnemonic, ops)
        elif mnemonic == "cbr" and len(ops) == 2:
            dst, imm = _reg(ops[0]), _num(ops[1])
            if dst is not None and imm is not None:
                emit.lines.append(f"    r{dst} = (uint8_t)(r{dst} & ~{_imm8(imm)});")
            else:
                todo(site, mnemonic, ops)
        elif mnemonic in ("inc", "dec", "neg", "com", "swap") and ops:
            reg = _reg(ops[0])
            if reg is None:
                todo(site, mnemonic, ops)
            elif mnemonic == "inc":
                emit.lines.append(f"    r{reg} = (uint8_t)(r{reg} + 1);")
            elif mnemonic == "dec":
                emit.lines.append(f"    r{reg} = (uint8_t)(r{reg} - 1);")
            elif mnemonic == "neg":
                emit.lines.append(f"    r{reg} = (uint8_t)(0 - r{reg});")
            elif mnemonic == "com":
                emit.lines.append(f"    r{reg} = (uint8_t)~r{reg};")
            else:
                emit.lines.append(
                    f"    r{reg} = (uint8_t)(((r{reg} & 0x0F) << 4) | ((r{reg} & 0xF0) >> 4));")
        elif mnemonic in ("lsl", "lsr", "asr") and ops:
            reg = _reg(ops[0])
            if reg is None:
                todo(site, mnemonic, ops)
            elif mnemonic == "lsl":
                emit.lines.append(f"    r{reg} = (uint8_t)(r{reg} << 1);")
            elif mnemonic == "lsr":
                emit.lines.append(f"    r{reg} = (uint8_t)(r{reg} >> 1);")
            else:
                emit.lines.append(f"    r{reg} = (uint8_t)((int8_t)r{reg} >> 1);")
        elif mnemonic in ("adiw", "sbiw") and len(ops) == 2:
            reg, imm = _reg(ops[0]), _num(ops[1])
            if reg is not None and imm is not None and reg in (24, 26, 28, 30):
                op = "+" if mnemonic == "adiw" else "-"
                emit.lines.append(
                    f"    {{ uint16_t _w = (uint16_t)((r{reg + 1} << 8) | r{reg});"
                    f" _w = (uint16_t)(_w {op} {imm});"
                    f" r{reg + 1} = (uint8_t)(_w >> 8); r{reg} = (uint8_t)_w; }}")
            else:
                todo(site, mnemonic, ops)
        elif mnemonic in ("mul", "muls", "mulsu") and len(ops) == 2:
            dst, src = _reg(ops[0]), _reg(ops[1])
            if dst is not None and src is not None:
                if mnemonic == "mul":
                    expr = f"(uint16_t)r{dst} * (uint16_t)r{src}"
                elif mnemonic == "muls":
                    expr = f"(uint16_t)(int16_t)((int8_t)r{dst} * (int8_t)r{src})"
                else:
                    expr = f"(uint16_t)(int16_t)((int8_t)r{dst} * (int16_t)r{src})"
                emit.lines.append(
                    f"    {{ uint16_t _p = {expr};"
                    f" r1 = (uint8_t)(_p >> 8); r0 = (uint8_t)_p; }}")
            else:
                todo(site, mnemonic, ops)
        elif mnemonic == "sei":
            emit.lines.append("    sei();")
        elif mnemonic == "cli":
            emit.lines.append("    cli();")
        elif mnemonic in _TODO_MNEMS or mnemonic in _POINTER_MNEMS or mnemonic in _INDIRECT_MNEMS:
            todo(site, mnemonic, ops)  # указатели/косвенные — сюда не попадают (gate)
        else:
            todo(site, mnemonic, ops, "не лифтится в v1")

        if mnemonic in _FLAG_WRITERS and mnemonic not in ("cpi", "cp", "tst"):
            set_pattern(None)
        elif pattern is not None and _dest_regs(mnemonic, ops) & pattern[3]:
            set_pattern(None)
    return emit


def _lift_memory_op(emit: _FnEmit, site: str, mnemonic: str, ops: list[str],
                    data_map: dict[int, str], io_map: dict[int, str], todo: Any) -> None:
    name = _sfr_name(mnemonic, ops, data_map, io_map)
    if mnemonic == "in" and len(ops) == 2 and _reg(ops[0]) is not None:
        if name:
            emit.lines.append(f"    r{_reg(ops[0])} = {name};")
        else:
            todo(site, mnemonic, ops, "безымянный адрес ввода")
        return
    if mnemonic == "out" and len(ops) == 2 and _reg(ops[1]) is not None:
        if name:
            emit.lines.append(f"    {name} = r{_reg(ops[1])};")
        else:
            todo(site, mnemonic, ops, "безымянный адрес вывода")
        return
    if mnemonic in ("sbi", "cbi") and len(ops) == 2 and _num(ops[1]) is not None:
        bit = _num(ops[1])
        if name and bit is not None:
            if mnemonic == "sbi":
                emit.lines.append(f"    {name} |= (1 << {bit});")
            else:
                emit.lines.append(f"    {name} &= ~(1 << {bit});")
        else:
            todo(site, mnemonic, ops, "безымянный адрес бита")
        return
    if mnemonic == "lds" and len(ops) == 2 and _reg(ops[0]) is not None:
        if name:
            emit.lines.append(f"    r{_reg(ops[0])} = {name};")
            return
        addr = _num(ops[1])
        if addr is not None:
            emit.sram_addrs.add(addr)
            emit.lines.append(f"    r{_reg(ops[0])} = __sram_{_hex(addr)};")
            return
        todo(site, mnemonic, ops, "адрес не число")
        return
    if mnemonic == "sts" and len(ops) == 2 and _reg(ops[1]) is not None:
        if name:
            emit.lines.append(f"    {name} = r{_reg(ops[1])};")
            return
        addr = _num(ops[0])
        if addr is not None:
            emit.sram_addrs.add(addr)
            emit.lines.append(f"    __sram_{_hex(addr)} = r{_reg(ops[1])};")
            return
        todo(site, mnemonic, ops, "адрес не число")
        return
    todo(site, mnemonic, ops, "формат не распознан")


_STACK_HELPER = [
    "static uint8_t __native_stack[512];",
    "static unsigned __native_sp = 0;",
    "static void __native_push(uint8_t v) { __native_stack[__native_sp++ & 511u] = v; }",
    "static uint8_t __native_pop(void) { return __native_stack[--__native_sp & 511u]; }",
]


def lift_program(program: Any) -> NativeLiftResult:
    """Весь набор функций IRProgram -> (код, статусы). Детерминированно."""
    if program is None or not getattr(program, "functions", None):
        return NativeLiftResult(
            "// Native C++ lifter (§8 v1): функций нет — лифтить нечего.\n", [])
    data_map, io_map = _sfr_maps(str(getattr(program, "mcu_type", "") or ""))
    name_to_entry = {str(fn.name): entry for entry, fn in program.functions.items()
                     if getattr(fn, "name", "")}
    insns_by_entry = {entry: _insns_of(program, entry) for entry in sorted(program.functions)}
    recursive = _recursive_entries(_call_graph(program, insns_by_entry, name_to_entry))

    reasons: dict[int, Optional[str]] = {}
    for entry, insns in insns_by_entry.items():
        reasons[entry] = _classify(program, entry, insns, data_map, io_map, recursive)
    statuses_by_entry = {
        entry: (STATUS_FALLBACK if reason else STATUS_OK) for entry, reason in reasons.items()
    }

    emitted: dict[int, _FnEmit] = {}
    sram_addrs: set[int] = set()
    uses_stack = False
    for entry, insns in insns_by_entry.items():
        if reasons[entry] is not None:
            continue
        result = _lift_function_body(program, entry, insns, statuses_by_entry,
                                      name_to_entry, data_map, io_map)
        emitted[entry] = result
        statuses_by_entry[entry] = STATUS_PARTIAL if result.partial else STATUS_OK
        sram_addrs |= result.sram_addrs
        uses_stack = uses_stack or result.uses_stack

    counts = {STATUS_OK: 0, STATUS_PARTIAL: 0, STATUS_FALLBACK: 0}
    for status in statuses_by_entry.values():
        counts[status] += 1

    lines: list[str] = [
        "// Сгенерировано native C++ lifter (план §8, ir_native_cpp v1).",
        f"// native_ok={counts[STATUS_OK]} native_partial={counts[STATUS_PARTIAL]} "
        f"fallback_ir={counts[STATUS_FALLBACK]} — тела fallback_ir остаются в IR-скелете.",
        "#include <stdint.h>",
        "",
    ]
    if uses_stack:
        lines += _STACK_HELPER + [""]
    for addr in sorted(sram_addrs):
        lines.append(f"static uint8_t __sram_{_hex(addr)};  /* статичная SRAM */")
    if sram_addrs:
        lines.append("")
    statuses: list[dict[str, Any]] = []
    for entry in sorted(insns_by_entry):
        status = statuses_by_entry[entry]
        fn = program.functions[entry]
        statuses.append({"entry": _hex(entry), "name": str(getattr(fn, "name", "") or ""),
                         "status": status, "reason": reasons[entry]})
    for entry in sorted(emitted):
        lines.append(f"static void {_fn_name(entry)}(void);")
    if emitted:
        lines.append("")
    for entry in sorted(insns_by_entry):
        fn = program.functions[entry]
        original = str(getattr(fn, "name", "") or "")
        reason = reasons[entry]
        if reason is not None:
            lines.append(
                f"/* {_fn_name(entry)} ({original}) @ {_hex(entry)}: "
                f"{STATUS_FALLBACK} — {reason}; тело — в IR-скелете */")
            continue
        status = statuses_by_entry[entry]
        lines.append("")
        lines.append(f"// {_fn_name(entry)} ({original}) @ {_hex(entry)} — {status}")
        lines.append(f"static void {_fn_name(entry)}(void)")
        lines.append("{")
        for reg in range(32):
            lines.append(f"  uint8_t r{reg} = 0;")
        lines += emitted[entry].lines
        lines.append("}")
    code = "\n".join(lines) + "\n"
    return NativeLiftResult(code=code, statuses=statuses)
