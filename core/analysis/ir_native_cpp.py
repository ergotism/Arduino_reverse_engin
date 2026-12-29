# core/analysis/ir_native_cpp.py
"""Native C++ лифтер (план §8, PR-3): читаемый C++ без VM для функций, где это
доказуемо; остальное — документированный отказ. Не универсальный декомпилятор:
покрытие наращивается по фикстурам, а не обещается для произвольной прошивки.

Модель (fail-closed):
- регистры лифтятся в именованные живые интервалы (SSA-подобно): версия от
  инструкции-определения — `v_0xADDR_rN`, ABI-вход — `in_rN` (r18..r25, r1),
  на стыке блоков с разными входящими версиями — join-переменная
  `j_0xADDR_rN` с копиями на концах предшественников (только для регистров,
  живых на входе блока; в конструкциях копии ставятся на путях,
  реализующих поглощённые рёбра, — конец тела цикла, рукава if, после
  конструкции на пути выхода). Флаг переноса C — та же версионируемая
  псевдо-переменная с суфиксом `_C`: adc/sbc/sbci/cpc/rol/ror лифтятся, C
  на входе не определён, вызов и mul-семейство его убивают. Чтения
  доказываются must-defined анализом (ABI-входные r18..r25 на входе заданы,
  caller-saved после вызова — нет, r1 — нулевой регистр ABI), недоказанное
  чтение — TODO `native_partial`;
- возвращаемые значения по AVR ABI (r24 / r24:r25 / r24,r25,r22,r23) — при
  доказанной записи на всех `ret` (must-defined без входного множества);
- поток управления: структурирование одно-входных регионов с одним обратным
  ребром (do-while / while / if-else / if-skip / for(;;)) — только при строгих
  проверках замкнутости региона (нет входов извне и выходов наружу, кроме
  собственных рёбер конструкции); всё остальное — goto-блоки с метками по
  адресам (план §8.1 прямо разрешает goto вместо выдуманных структур);
- условие ветвления доказывается только по непосредственному образцу
  cp/cpi/tst в том же базовом блоке (флаги не трогают не-флаговые инструкции,
  но перезапись операндов и метки входа в блок образец сбрасывают);
- прямые вызовы известных функций → `fn_0xADDR();`, callee в fallback → TODO;
- push/pop моделируются явным стеком (семантика сохранена буквально);
- статичная SRAM (lds/sts) → глобалы `__sram_0xAAAA`; именованные SFR
  (in/out/sbi/cbi) → присваивания по именам avr-libc.

Статусы (§8.4): native_ok | native_partial (TODO внутри) | fallback_ir
(тело не эмитится, только комментарий с причиной). Целиком отказываются:
ISR и reset-вектор, рекурсия, косвенные вызовы/переходы (исключение —
покрытые таблицей переходов ijmp/eijmp: тела ветвей лифтятся,
inline-таблицы и jmp в __tablejump2__-хелпер при доказанной границе
cpi+brsh/brlo, неизменённом индексе, whitelist-арифметике Z и строгой
форме тела хелпера диспетчеризируются switch'ом по порядку записей
таблицы), доступ по указателю (ld/st X/Y/Z), timed-регистры
WDTCSR/CLKPR/SPMCSR, непокрытые инструкции.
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
    "fmul", "fmuls", "fmulsu",
    "sleep", "wdr", "break", "des", "elpm", "spm", "reti",
    "sbic", "sbis", "sbrc", "sbrs",
    "sez", "sen", "sev", "seh", "set", "clz", "cln", "clv",
    "clh", "clt", "bst", "bld",
})
# Флаг переноса C моделируется версионируемой псевдо-переменной (регистр 32
# в def/use и переименовании). Инструкции, чьё влияние на C не моделируется
# (mul-семейство, des, прямые записи SREG-битов), версию C убивают: чтение
# C после них — TODO по must-defined, как недоказанное чтение регистра.
_CARRY_REG = 32
_C_KILL_MNEMS = frozenset({
    "mul", "muls", "mulsu", "fmul", "fmuls", "fmulsu", "des",
})
# Все мнемоники, которые лифтер хотя бы распознаёт (непознанная → fallback).
_KNOWN_MNEMS = _TODO_MNEMS | _POINTER_MNEMS | _INDIRECT_MNEMS | _BRANCH_MNEMS | frozenset({
    "add", "adc", "adiw", "and", "andi", "asr", "bclr", "bset", "call", "cbi", "cbr", "cli", "clc", "clr",
    "com", "cp", "cpc", "cpi", "dec", "eor", "eori", "in", "inc", "jmp", "ldi",
    "lds", "lpm", "lsl", "lsr", "mov", "movw", "mul", "muls", "mulsu", "neg", "nop",
    "or", "ori", "out", "pop", "push", "rcall", "ret", "rjmp", "rol", "ror",
    "sbc", "sbci", "sbi", "sbiw", "sec",
    "sbr", "sei", "ser", "sts", "sub", "subi", "swap", "tst",
})
# Пишущие флаги SREG (сброс образца cp/cpi/tst; сами cp/cpi/tst ставят образец).
_FLAG_WRITERS = frozenset({
    "add", "adc", "sub", "sbc", "subi", "sbci", "cpi", "cp", "cpc", "inc",
    "dec", "neg", "clr", "and", "andi", "or", "ori", "eor", "eori", "tst",
    "lsl", "lsr", "asr", "rol", "ror", "mul", "muls", "mulsu", "fmul",
    "fmuls", "fmulsu", "adiw", "sbiw", "com",
    "sec", "sez", "sen", "sev", "seh", "set", "clc", "clz", "cln", "clv",
    "clh", "clt", "bset", "bclr",
})
_REG_RE = re.compile(r"r([0-9]|[12][0-9]|3[01])")

# AVR ABI: аргументы приходят в парах r24/r22/r20/r18 (старты), поэтому
# r18..r25 на входе функции считаются определёнными вызывающим.
_ENTRY_DEFINED_REGS = frozenset(range(18, 26))
# Caller-saved регистры GCC AVR (r1 — нулевой регистр, не трогаем).
_CALLER_SAVED_REGS = frozenset({0} | set(range(18, 28)) | {30, 31})
_TYPE_BY_WIDTH = {0: "void", 1: "uint8_t", 2: "uint16_t", 4: "uint32_t"}
_ABI_ARG_ORDER = (24, 25, 22, 23, 18, 19, 20, 21)  # порядок байт-аргументов AVR ABI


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
    # Сайдкар для SMT-проверки (S3): entry -> записи инструкций в порядке
    # лифтинга с ровно теми строками C++, что породил emit_one. Побочный
    # продукт: код при этом не меняется.
    sidecar: dict[int, list[dict[str, Any]]] = field(default_factory=dict)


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
        # Цель перехода/вызова из листинга — символическая метка (loc_XXXX,
        # sub_XXXX): внутренние метки в карте функций отсутствуют, и без
        # record["target"] CFG лифтера терял все внутрифункциональные ветви
        # (циклы превращались в линейный fallthrough с TODO). Подставляем
        # числовой байтовый адрес цели; для стабов без target — без изменений.
        raw_target = record.get("target")
        if raw_target is not None and ops:
            try:
                target = int(str(raw_target), 16) if isinstance(raw_target, str) else int(raw_target)
            except ValueError:
                target = None
            if target is not None:
                idx = -1 if mnemonic in ("brbs", "brbc") and len(ops) > 1 else 0
                ops[idx] = f"0x{target:04X}"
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
                # jmp/rjmp на собственную точку входа — цикл, а не рекурсия
                if mnemonic in ("jmp", "rjmp") and target == entry:
                    continue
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
              io_map: dict[int, str], recursive: set[int],
              covered_jumps: frozenset = frozenset()) -> Optional[str]:
    """Причина fallback_ir или None, если функция лифтится (ok/partial)."""
    function = program.functions[entry]
    if getattr(function, "is_isr", False):
        return "ISR не лифтится в native v1"
    if getattr(function, "is_reset", False) or entry == getattr(program, "reset_address", None):
        return "reset-вектор — точка входа эмиттера, не лифтится"
    if entry in recursive:
        return "рекурсия"
    for _addr, mnemonic, ops in insns:
        if mnemonic in ("ijmp", "eijmp") and _addr in covered_jumps:
            continue  # switch-таблица с известными ветвями: диспетчер — TODO при эмиссии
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


# Образец флагов: (kind, dst, rhs, regs) — kind "cmp" (cp/cpi) или "tst";
# rhs = ("reg", n) | ("imm", value); имена операндов резолвятся при печати
# (имя резолвится при печати — см. _branch_condition).
_Pattern = tuple[str, int, tuple[str, int], frozenset]


# Арифметика/огика с результатом в регистре: флаги Z/N берутся из результата
# (breq/brne/brmi/brpl после add/adc/sub/... доказуемы без cp/cpi/tst).
_RES_MNEMS = frozenset({
    "add", "adc", "sub", "sbc", "subi", "sbci", "and", "andi", "or", "ori",
    "eor", "eori", "clr", "ser", "com", "neg", "inc", "dec",
    "lsl", "lsr", "asr", "rol", "ror",
})


def _result_pattern(mnemonic: str, ops: list[str]) -> Optional[_Pattern]:
    """Образец ``res``: Z/N — от результата в dst (rhs не используется)."""
    if mnemonic in _RES_MNEMS and ops:
        dst = _reg(ops[0])
        if dst is not None:
            return ("res", dst, ("imm", 0), frozenset({dst}))
    return None


def _pattern_of(mnemonic: str, ops: list[str]) -> Optional[_Pattern]:
    """Образец, который ставит инструкция cp/cpi/tst (None — не ставит)."""
    if mnemonic == "cpi" and len(ops) == 2:
        reg, imm = _reg(ops[0]), _num(ops[1])
        if reg is not None and imm is not None:
            return ("cmp", reg, ("imm", imm), frozenset({reg}))
    if mnemonic == "cp" and len(ops) == 2:
        dst, src = _reg(ops[0]), _reg(ops[1])
        if dst is not None and src is not None:
            return ("cmp", dst, ("reg", src), frozenset({dst, src}))
    if mnemonic == "tst" and ops:
        reg = _reg(ops[0])
        if reg is not None:
            return ("tst", reg, ("imm", 0), frozenset({reg}))
    return None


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


def _branch_condition(mnemonic: str, ops: list[str], pattern: Optional[_Pattern],
                      resolve: Any = None) -> tuple[str, Optional[str]]:
    """(режим, c-выражение): режим goto | always | never | todo.

    resolve(reg) -> имя переменной (по умолчанию `rN`)."""
    if pattern is None:
        return "todo", None
    if resolve is None:
        resolve = lambda r: f"r{r}"  # noqa: E731
    kind, dst, (rhs_kind, rhs_val), _regs = pattern
    if kind == "res":
        # Z = (результат == 0), N = знак результата; C/V/S из результата
        # не выводятся — те ветвления остаются недоказанными.
        lhs = resolve(dst)
        if mnemonic in ("brbs", "brbc"):
            bit = _num(ops[0]) if ops else None
            base = {1: ("eq", "ne"), 2: ("lhs_neg", "lhs_nonneg")}.get(bit)
            if base is None:
                return "todo", None
            chosen = base[0] if mnemonic == "brbs" else base[1]
            return "goto", _cond_expr(chosen, lhs, "0")
        chosen = {
            "breq": "eq", "brzs": "eq", "brne": "ne", "brzc": "ne",
            "brmi": "lhs_neg", "brpl": "lhs_nonneg",
        }.get(mnemonic)
        if chosen is None:
            return "todo", None
        return "goto", _cond_expr(chosen, lhs, "0")
    lhs = resolve(dst)
    rhs = _imm8(rhs_val) if rhs_kind == "imm" else resolve(rhs_val)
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


def _lpm_parts(ops: list[str]) -> Optional[tuple[int, bool]]:
    """(регистр-результат, Z+) для форм lpm: rD, Z | rD, Z+ | Z | Z+ | (пусто=r0,Z)."""
    if not ops:
        return 0, False
    dst = _reg(ops[0])
    if dst is None:
        return 0, "z+" in ops[0].lower()
    post = len(ops) > 1 and "z+" in ops[1].lower()
    return dst, post


def _dest_regs(mnemonic: str, ops: list[str]) -> set[int]:
    """Регистры, записываемые инструкцией (для сброса образца флагов)."""
    if mnemonic == "lpm":
        parts = _lpm_parts(ops)
        if parts is None:
            return set()
        dst, post = parts
        return {dst, 30, 31} if post else {dst}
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
    partial: bool = False
    uses_stack: bool = False
    uses_lpm: bool = False
    sram_addrs: set[int] = field(default_factory=set)
    decls: list[str] = field(default_factory=list)  # строки объявлений переменных тела
    sidecar: list[dict[str, Any]] = field(default_factory=list)  # см. NativeLiftResult.sidecar


def _def_use(mnemonic: str, ops: list[str]) -> tuple[set[int], set[int]]:
    """(записи, чтения) регистров для поддерживаемых инструкций."""
    def _regs(tokens: list[str]) -> set[int]:
        return {r for r in (_reg(t) for t in tokens) if r is not None}

    def _pair(token: str) -> set[int]:
        reg = _reg(token)
        return {reg, reg + 1} if reg is not None else set()

    if mnemonic == "ldi" or mnemonic in ("in", "lds", "pop"):
        return _regs(ops[:1]), set()
    if mnemonic == "mov":
        return _regs(ops[:1]), _regs(ops[1:2])
    if mnemonic == "movw" and len(ops) == 2:
        return _pair(ops[0]), _pair(ops[1])
    if mnemonic == "clr":
        return _regs(ops[:1]), set()  # clr (eor rd,rd): C не изменяется
    if mnemonic == "ser":
        return _regs(ops[:1]), set()  # ser флаги не трогает
    if mnemonic in ("inc", "dec", "swap"):
        regs = _regs(ops[:1])
        return regs, regs  # C не трогают
    if mnemonic == "com":
        regs = _regs(ops[:1])
        return regs | {_CARRY_REG}, regs  # com устанавливает C=1
    if mnemonic in ("neg", "lsl", "lsr", "asr"):
        regs = _regs(ops[:1])
        return regs | {_CARRY_REG}, regs
    if mnemonic in ("rol", "ror"):
        regs = _regs(ops[:1])
        return regs | {_CARRY_REG}, regs | {_CARRY_REG}
    if mnemonic == "tst":
        return set(), _regs(ops[:1])  # C не трогает
    if mnemonic in ("add", "sub"):
        return _regs(ops[:1]) | {_CARRY_REG}, _regs(ops[:2])
    if mnemonic in ("and", "or", "eor"):
        return _regs(ops[:1]), _regs(ops[:2])  # логические C не трогают
    if mnemonic in ("adc", "sbc"):
        return _regs(ops[:1]) | {_CARRY_REG}, _regs(ops[:2]) | {_CARRY_REG}
    if mnemonic == "cpc":
        return {_CARRY_REG}, _regs(ops[:2]) | {_CARRY_REG}
    if mnemonic == "subi":
        return _regs(ops[:1]) | {_CARRY_REG}, _regs(ops[:1])
    if mnemonic in ("andi", "ori", "eori", "sbr", "cbr"):
        return _regs(ops[:1]), _regs(ops[:1])  # C не трогают
    if mnemonic == "sbci":
        return _regs(ops[:1]) | {_CARRY_REG}, _regs(ops[:1]) | {_CARRY_REG}
    if mnemonic == "cpi":
        return {_CARRY_REG}, _regs(ops[:1])
    if mnemonic == "cp":
        return {_CARRY_REG}, _regs(ops[:2])
    if mnemonic in ("out", "sts", "push"):
        return set(), _regs(ops[1:2])
    if mnemonic in ("mul", "muls", "mulsu", "fmul", "fmuls", "fmulsu"):
        return {0, 1}, _regs(ops[:2])
    if mnemonic in ("adiw", "sbiw") and ops:
        return _pair(ops[0]), _pair(ops[0])
    if mnemonic in ("sec", "clc"):
        return {_CARRY_REG}, set()
    if mnemonic in ("bset", "bclr"):
        # только бит 0 (C) моделируется; прочие биты C не трогают
        return ({_CARRY_REG} if ops and _num(ops[0]) == 0 else set()), set()
    if mnemonic == "lpm":
        parts = _lpm_parts(ops)
        if parts is None:
            return set(), {30, 31}
        dst, post = parts
        defs = {dst, 30, 31} if post else {dst}
        return defs, {30, 31}
    if mnemonic == "elpm":
        return _regs(ops[:1]), set()
    return set(), set()


def _function_edges(insns: list, name_to_entry: dict[str, int],
                    program: Any) -> tuple[dict[int, int], set[int]]:
    """(внутренние рёбра индекс->индекс, индексы вызовов/хвостовых переходов
    в другие функции — они клабрят caller-saved и не имеют преемника)."""
    addr_to_idx = {addr: i for i, (addr, _m, _o) in enumerate(insns)}
    self_addr = insns[0][0] if insns else None
    edges: dict[int, int] = {}
    call_like: set[int] = set()
    for i, (_addr, mnemonic, ops) in enumerate(insns):
        if mnemonic in ("call", "rcall"):
            call_like.add(i)
            continue
        if mnemonic in _BRANCH_MNEMS or mnemonic in ("rjmp", "jmp"):
            token = ops[-1] if mnemonic in ("brbs", "brbc") and len(ops) > 1 else (ops[0] if ops else None)
            target = _resolve_target(token, name_to_entry) if token else None
            if target is not None and target == self_addr:
                edges[i] = addr_to_idx[target]  # петля на вход — внутренний переход
                continue
            if target is not None and target in program.functions:
                if mnemonic in ("jmp", "rjmp"):
                    call_like.add(i)
                continue
            if target is not None and target in addr_to_idx:
                edges[i] = addr_to_idx[target]
    return edges, call_like


def _cfg_blocks(insns: list, edges: dict[int, int], call_like: set[int]):
    """Базовые блоки CFG функции: (blocks, block_of, succs, preds, reachable).

    blocks — список (start, end) индексов инструкций; succs/preds — по номерам
    блоков; reachable — достижимые с входа (блок 0). Общий для must-defined
    анализа и переименования живых интервалов: преемники блока определяются
    последней инструкцией (ребро ветвления + fallthrough для условных,
    call_like/rjmp/jmp/ret наружу функцию не продолжают)."""
    n = len(insns)
    leaders = {0}
    for src, tgt in edges.items():
        leaders.add(tgt)
        if src + 1 < n:
            leaders.add(src + 1)
    for i, (_a, mnemonic, _o) in enumerate(insns):
        if mnemonic in _BRANCH_MNEMS or mnemonic in ("rjmp", "jmp", "ret"):
            if i + 1 < n:
                leaders.add(i + 1)
    starts = sorted(leaders)
    blocks = [(s, starts[k + 1] if k + 1 < len(starts) else n)
              for k, s in enumerate(starts)]
    block_of = {}
    for bi, (s, e) in enumerate(blocks):
        for i in range(s, e):
            block_of[i] = bi

    def successors(bi: int) -> list[int]:
        s, e = blocks[bi]
        last = e - 1
        mnemonic = insns[last][1]
        out: list[int] = []
        if last in edges:
            out.append(block_of[edges[last]])
        if mnemonic in _BRANCH_MNEMS and e < n:
            out.append(block_of[e])
        elif mnemonic not in ("rjmp", "jmp", "ret") and last not in call_like and e < n:
            out.append(block_of[e])
        return out

    succs = [successors(bi) for bi in range(len(blocks))]
    preds: list[list[int]] = [[] for _ in blocks]
    for bi in range(len(blocks)):
        for succ in succs[bi]:
            preds[succ].append(bi)

    reachable = {0} if blocks else set()
    stack = [0] if blocks else []
    while stack:
        node = stack.pop()
        for succ in succs[node]:
            if succ not in reachable:
                reachable.add(succ)
                stack.append(succ)
    return blocks, block_of, succs, preds, reachable


def _must_defined(insns: list, edges: dict[int, int], call_like: set[int],
                  entry_defined: frozenset,
                  call_captures: Optional[dict[int, set[int]]] = None) -> list[set[int]]:
    """Must-defined анализ по базовым блокам: для каждой инструкции множество
    регистров, определённых на ВСЕХ путях к ней. Вызовы сносят caller-saved;
    ``call_captures`` — return-регистры доказанного callee (захват результата
    вызова определяет их, как в переименовании), индекс -> множество регистров."""
    n = len(insns)
    if n == 0:
        return []
    blocks, block_of, succs, preds, reachable = _cfg_blocks(insns, edges, call_like)

    all_regs = set(range(33))  # 0..31 регистры + 32 (флаг C)
    in_sets = [set(all_regs) for _ in blocks]
    out_sets = [set(all_regs) for _ in blocks]

    def transfer(bi: int, defined: set[int]) -> set[int]:
        s, e = blocks[bi]
        defined = set(defined)
        for i in range(s, e):
            if i in call_like:
                defined -= _CALLER_SAVED_REGS
                defined.discard(_CARRY_REG)  # флаги вызывающим не сохраняются
                if call_captures:
                    defined |= call_captures.get(i, set())
                continue
            defs, _uses = _def_use(insns[i][1], insns[i][2])
            if insns[i][1] in _TODO_MNEMS:
                defined -= defs  # значение не лифтится — локальная не получает его
            else:
                defined |= defs
            if insns[i][1] in _C_KILL_MNEMS:
                defined.discard(_CARRY_REG)
        return defined

    changed = True
    while changed:
        changed = False
        for bi in range(len(blocks)):
            if bi not in reachable:
                new_in = set()  # недостижимый блок: ничего не доказано
            elif bi == 0:
                new_in = set(entry_defined)
                for p in preds[bi]:
                    if p in reachable:
                        new_in &= out_sets[p]
            elif preds[bi]:
                reach_preds = [p for p in preds[bi] if p in reachable]
                new_in = (set.intersection(*(out_sets[p] for p in reach_preds))
                          if reach_preds else set())
            else:
                new_in = set(all_regs)
            new_out = transfer(bi, new_in)
            if new_in != in_sets[bi] or new_out != out_sets[bi]:
                in_sets[bi], out_sets[bi] = new_in, new_out
                changed = True

    defined_before: list[set[int]] = [set() for _ in range(n)]
    for bi, (s, e) in enumerate(blocks):
        defined = set(in_sets[bi])
        for i in range(s, e):
            defined_before[i] = set(defined)
            if i in call_like:
                defined -= _CALLER_SAVED_REGS
                defined.discard(_CARRY_REG)
                if call_captures:
                    defined |= call_captures.get(i, set())
                continue
            defs, _uses = _def_use(insns[i][1], insns[i][2])
            if insns[i][1] in _TODO_MNEMS:
                defined -= defs
            else:
                defined |= defs
            if insns[i][1] in _C_KILL_MNEMS:
                defined.discard(_CARRY_REG)
    return defined_before


def _return_width(insns: list, edges: dict[int, int], call_like: set[int]) -> int:
    """Ширина возвращаемого значения (0/1/2/4 байта) по доказанной записи
    return-регистров на всех ret (must-defined без входного множества)."""
    ret_idxs = [i for i, (_a, m, _o) in enumerate(insns) if m == "ret"]
    if not ret_idxs:
        return 0
    written = _must_defined(insns, edges, call_like, frozenset())

    def _at_ret(i: int) -> set[int]:
        defined = set(written[i])
        defs, _uses = _def_use(insns[i][1], insns[i][2])
        return defined | defs

    if all({24, 25, 22, 23} <= _at_ret(i) for i in ret_idxs):
        return 4
    if all({24, 25} <= _at_ret(i) for i in ret_idxs):
        return 2
    if all(24 in _at_ret(i) for i in ret_idxs):
        return 1
    return 0


@dataclass
class _Renamer:
    """SSA-подобное переименование регистров в именованные живые интервалы.

    Версия регистра: ('in', reg) — ABI-вход (r18..r25, r1); ('def', idx, reg) —
    определение инструкцией idx; ('join', block_start, reg) — join-переменная
    блока, куда сходятся разные версии предшественников (копии ставятся на
    концах предшественников). Регистр 32 — флаг переноса C (имя с суфиксом
    _C). before[i][reg] — версия, действующая перед инструкцией i; None —
    значение не определено (чтение будет TODO по must-defined анализу и имя
    не используется). read_vids — версии, реально читаемые инструкциями или
    копиями (гейт эмиссии присваиваний C: мёртвые C-версии не эмитятся)."""

    before: list = field(default_factory=list)
    names: dict = field(default_factory=dict)
    taken_copies: dict = field(default_factory=dict)   # (src_idx, tgt_idx) -> [строки]
    fall_copies: dict = field(default_factory=dict)    # src_idx -> [строки]
    entry_copies: list = field(default_factory=list)
    read_vids: set = field(default_factory=set)

    def name_of(self, vid: tuple, insns: list) -> str:
        name = self.names.get(vid)
        if name is None:
            kind = vid[0]
            suffix = "_C" if vid[-1] == _CARRY_REG else f"_r{vid[-1]}"
            if kind == "in":
                name = f"in{suffix}"
            elif kind == "def":
                name = f"v_{_hex(insns[vid[1]][0])}{suffix}"
            else:  # join
                name = f"j_{_hex(insns[vid[1]][0])}{suffix}"
            self.names[vid] = name
        return name


def _build_renamer(insns: list, edges: dict[int, int], call_like: set[int],
                   cfg: tuple, statuses: dict[int, str], widths: dict[int, int],
                   resolve_target: Any, function_addrs: Any,
                   own_width: int = 0) -> _Renamer:
    """Живые интервалы по CFG: версии определений + join на стыках блоков.

    Семантика def/use та же, что в must-defined: TODO-инструкции свои
    определения не создают (убивают версию), вызовы сносят caller-saved,
    захват результата (capture) пишет r24/r25/r22/r23 по ширине callee.
    Switch-рёбра (ijmp/eijmp) в анализ не входят — как и в
    must-defined: тела ветвей читают fallthrough-версии, диспетчер остаётся
    TODO (см. docs/native_lifter.md)."""
    blocks, block_of, succs, preds, reachable = cfg
    renamer = _Renamer(before=[{r: None for r in range(33)} for _ in insns])
    if not blocks:
        return renamer
    n = len(insns)

    defs_at: list[set[int]] = []
    kills_at: list[set[int]] = []
    for _addr, mnemonic, ops in insns:
        defs, _uses = _def_use(mnemonic, ops)
        if mnemonic in _TODO_MNEMS:
            defs_at.append(set())
            kills_at.append(defs)
        else:
            defs_at.append(defs)
            kills_at.append(set())

    capture_at: list[set[int]] = [set() for _ in range(n)]
    for i in call_like:
        mnemonic = insns[i][1]
        if mnemonic in ("jmp", "rjmp"):
            continue
        target = resolve_target(i)
        if (target is None or target not in function_addrs
                or statuses.get(target) == STATUS_FALLBACK):
            continue
        capture_at[i] = {1: {24}, 2: {24, 25}, 4: {22, 23, 24, 25}}.get(widths.get(target, 0), set())

    def entry_vid(reg: int) -> Optional[tuple]:
        return ("in", reg) if reg == 1 or 18 <= reg <= 25 else None

    # Живость регистров (назад по CFG): join-переменная нужна только там,
    # где регистр реально читается до перезаписи; иначе in-версия произвольна
    # и копий/объявлений не рождается.
    ret_uses = {0: set(), 1: {24}, 2: {24, 25}, 4: {22, 23, 24, 25}}[own_width]
    uses_at: list[set[int]] = []
    for _addr, mnemonic, ops in insns:
        _defs, uses = _def_use(mnemonic, ops)
        if mnemonic == "ret":
            uses = uses | ret_uses
        uses_at.append(uses)
    up_use: list[set[int]] = []
    block_defs: list[set[int]] = []
    for s, e in blocks:
        defined: set[int] = set()
        up: set[int] = set()
        for i in range(s, e):
            for r in uses_at[i]:
                if r not in defined:
                    up.add(r)
            if i in call_like:
                defined |= capture_at[i] | _CALLER_SAVED_REGS | {_CARRY_REG}
            else:
                defined |= defs_at[i] | kills_at[i]
        up_use.append(up)
        block_defs.append(defined)
    live_in: list[set[int]] = [set() for _ in blocks]
    changed_live = True
    while changed_live:
        changed_live = False
        for bi in range(len(blocks) - 1, -1, -1):
            live_out: set[int] = set()
            for sb in succs[bi]:
                live_out |= live_in[sb]
            new_in = up_use[bi] | (live_out - block_defs[bi])
            if new_in != live_in[bi]:
                live_in[bi] = new_in
                changed_live = True

    def walk(bi: int, inv: dict, record: Optional[list] = None) -> dict:
        cur = dict(inv)
        s, e = blocks[bi]
        for i in range(s, e):
            if record is not None:
                record[i] = dict(cur)
            if i in call_like:
                for r in _CALLER_SAVED_REGS:
                    cur[r] = None
                cur[_CARRY_REG] = None
                for r in capture_at[i]:
                    cur[r] = ("def", i, r)
            else:
                for r in kills_at[i]:
                    cur[r] = None
                for r in defs_at[i]:
                    cur[r] = ("def", i, r)
                if insns[i][1] in _C_KILL_MNEMS:
                    cur[_CARRY_REG] = None
        return cur

    none_dict = {r: None for r in range(33)}
    in_ver: list[dict] = []
    for bi in range(len(blocks)):
        if bi == 0:
            in_ver.append({r: entry_vid(r) for r in range(33)})
        else:
            in_ver.append(dict(none_dict))
    out_ver: list[Optional[dict]] = [None] * len(blocks)
    sticky_joins: set[tuple[int, int]] = set()

    def combine(bi: int) -> dict:
        result = {}
        for r in range(33):
            cands: list[Optional[tuple]] = []
            if bi == 0:
                cands.append(entry_vid(r))
            for p in preds[bi]:
                if p in reachable:
                    cands.append((out_ver[p] or none_dict)[r])
            if r not in live_in[bi]:
                result[r] = next((c for c in cands if c is not None), None)
                continue
            distinct = set(cands)
            if (bi, r) in sticky_joins:
                result[r] = ("join", blocks[bi][0], r)
            elif len(distinct) == 1:
                result[r] = cands[0] if cands else None
            elif distinct == {None} or not cands:
                result[r] = None
            else:
                sticky_joins.add((bi, r))
                result[r] = ("join", blocks[bi][0], r)
        return result

    for _ in range(8 * len(blocks) + 16):
        changed = False
        for bi in sorted(reachable):
            new_out = walk(bi, in_ver[bi])
            if new_out != out_ver[bi]:
                out_ver[bi] = new_out
                changed = True
        for bi in sorted(reachable):
            new_in = combine(bi)
            if new_in != in_ver[bi]:
                in_ver[bi] = new_in
                changed = True
        if not changed:
            break

    # Прунинг транзиентных join: join создаётся итеративно, когда версии
    # предшественников ещё не сошлись; если по сходимости все входящие
    # версии одинаковы, join не нужен — заменяем её этой версией и пересчитываем.
    pruned = True
    while pruned:
        pruned = False
        for bi in sorted(reachable):
            for r in range(33):
                if in_ver[bi][r] != ("join", blocks[bi][0], r):
                    continue
                cands: list[Optional[tuple]] = []
                if bi == 0:
                    cands.append(entry_vid(r))
                for p in preds[bi]:
                    if p in reachable:
                        cands.append((out_ver[p] or none_dict)[r])
                if len(set(cands)) == 1:
                    in_ver[bi][r] = cands[0] if cands else None
                    sticky_joins.discard((bi, r))
                    pruned = True
        if pruned:
            for bi in sorted(reachable):
                out_ver[bi] = walk(bi, in_ver[bi])

    # before[] заполняем и для недостижимых блоков: внутри блока версии идут
    # от определений (как must-defined intra-block walk), иначе чтения после
    # локальных определений получили бы None вместо версии.
    for bi in range(len(blocks)):
        walk(bi, in_ver[bi], record=renamer.before)

    # Версии, реально читаемые инструкциями (гейтит эмиссию присваиваний C).
    for i in range(n):
        for r in uses_at[i]:
            vid = renamer.before[i].get(r)
            if vid is not None:
                renamer.read_vids.add(vid)

    for bi in range(len(blocks)):
        _s, e = blocks[bi]
        end = e - 1
        for sb in succs[bi]:
            lines: list[str] = []
            if sb in reachable:
                for r in range(33):
                    iv = in_ver[sb][r]
                    # Копия нужна только в join-переменную, принадлежащую sb
                    # (чужая join-версия, протекая сквозь sb, копий не рождает).
                    if iv != ("join", blocks[sb][0], r):
                        continue
                    pv = (out_ver[bi] or none_dict)[r] if bi in reachable else None
                    if pv is not None and pv != iv:
                        renamer.read_vids.add(pv)  # копия — тоже чтение версии
                        lines.append(f"{renamer.name_of(iv, insns)} = {renamer.name_of(pv, insns)};")
            if not lines:
                continue
            if end in edges and block_of[edges[end]] == sb:
                renamer.taken_copies[(end, edges[end])] = lines
            else:
                renamer.fall_copies[end] = lines

    if 0 in reachable:
        for r in range(33):
            iv = in_ver[0][r]
            ev = entry_vid(r)
            if iv == ("join", blocks[0][0], r) and ev is not None:
                renamer.entry_copies.append(
                    f"{renamer.name_of(iv, insns)} = {renamer.name_of(ev, insns)};")
    return renamer


def _lift_function_body(program: Any, entry: int, insns: list,
                        statuses: dict[int, str], name_to_entry: dict[str, int],
                        data_map: dict[int, str], io_map: dict[int, str],
                        widths: dict[int, int],
                        switch_cases: dict[int, list[int]],
                        renamed: bool = False,
                        switch_ordered: Optional[dict[int, list[int]]] = None,
                        semantic: bool = False,
                        param_regs: Optional[dict] = None,
                        own_params: Optional[list] = None) -> tuple[_FnEmit, list[str]]:
    emit = _FnEmit()
    addr_to_idx = {addr: i for i, (addr, _m, _o) in enumerate(insns)}

    def resolved_target(i: int) -> Optional[int]:
        _addr, mnemonic, ops = insns[i]
        token = ops[-1] if mnemonic in ("brbs", "brbc") and len(ops) > 1 else (ops[0] if ops else None)
        return _resolve_target(token, name_to_entry) if token else None

    def target_idx(i: int) -> Optional[int]:
        target = resolved_target(i)
        return addr_to_idx.get(target) if target is not None else None

    # Внутренние рёбра графа потока управления (индекс -> индекс).
    edges, call_like = _function_edges(insns, name_to_entry, program)
    internal_target_addrs = {insns[ti][0] for ti in edges.values()}
    # Ветви switch-таблиц: метки тел + рёбра для проверок замкнутости.
    extra_edges: list[tuple[int, int]] = []
    for i, (address, mnemonic, _ops) in enumerate(insns):
        if mnemonic in ("ijmp", "eijmp"):
            for target in switch_cases.get(address, []):
                ti = addr_to_idx.get(target)
                if ti is not None:
                    extra_edges.append((i, ti))
                    internal_target_addrs.add(target)

    # Образец флагов на каждой инструкции (линейная симуляция в адресном
    # порядке): сброс на метках и вызовах, перезапись операндов гасит образец.
    pattern_at: list[tuple[Optional[_Pattern], int]] = []
    pattern: Optional[_Pattern] = None
    setter_idx = -1
    for i, (address, mnemonic, ops) in enumerate(insns):
        if address in internal_target_addrs:
            pattern, setter_idx = None, -1
        pattern_at.append((pattern, setter_idx))
        if mnemonic in ("cpi", "cp", "tst"):
            new_pattern = _pattern_of(mnemonic, ops)
            pattern = new_pattern
            setter_idx = i if new_pattern is not None else -1
        elif mnemonic in _RES_MNEMS:
            new_pattern = _result_pattern(mnemonic, ops)
            pattern = new_pattern
            setter_idx = i if new_pattern is not None else -1
        elif mnemonic in _FLAG_WRITERS:
            pattern, setter_idx = None, -1
        elif mnemonic in ("call", "rcall") or (
                mnemonic in ("jmp", "rjmp")
                and (resolved := resolved_target(i)) is not None
                and resolved in program.functions):
            pattern, setter_idx = None, -1
        elif pattern is not None and (_dest_regs(mnemonic, ops) & pattern[3]):
            pattern, setter_idx = None, -1

    # Чтения недоказанно определённых регистров (must-defined с ABI-входом):
    # caller-saved после вызова и никогда-не-писанные — TODO вместо чтения
    # проинициализированной нулём локальной переменной. Захват результата
    # вызова (return-регистры по доказанной ширине callee, как в renamer)
    # определяет эти регистры после вызова.
    call_captures: dict[int, set[int]] = {}
    for ci in call_like:
        if insns[ci][1] in ("jmp", "rjmp"):
            continue
        ct = resolved_target(ci)
        if (ct is None or ct not in program.functions
                or statuses.get(ct) == STATUS_FALLBACK):
            continue
        regs = {1: {24}, 2: {24, 25}, 4: {22, 23, 24, 25}}.get(widths.get(ct, 0), set())
        if regs:
            call_captures[ci] = set(regs)
    defined_before = _must_defined(insns, edges, call_like, _ENTRY_DEFINED_REGS,
                                   call_captures=call_captures)
    bad_reads: set[int] = set()
    for i, (_addr, mnemonic, ops) in enumerate(insns):
        _defs, uses = _def_use(mnemonic, ops)
        if any(u != 1 and u not in defined_before[i] for u in uses):
            bad_reads.add(i)
        elif mnemonic in _BRANCH_MNEMS:
            pat = pattern_at[i][0]
            if pat is not None and any(
                    r != 1 and r not in defined_before[i] for r in pat[3]):
                bad_reads.add(i)
    own_width = widths.get(entry, 0)

    # Именованные живые интервалы: версии вместо rN; rn — имя
    # версии, действующей перед инструкцией i, dn — создаваемой инструкцией i.
    renamer: Optional[_Renamer] = None
    if renamed and insns:
        renamer = _build_renamer(
            insns, edges, call_like, _cfg_blocks(insns, edges, call_like),
            statuses, widths, resolved_target, set(program.functions), own_width)

    def rn(i: int, reg: int) -> str:
        if renamer is None:
            return "carry" if reg == _CARRY_REG else f"r{reg}"
        vid = renamer.before[i].get(reg)
        if vid is None:
            emit.partial = True  # не должно случаться вне bad_reads — страхуемся
            return "0x00"
        return renamer.name_of(vid, insns)

    def dn(i: int, reg: int) -> str:
        if renamer is None:
            return "carry" if reg == _CARRY_REG else f"r{reg}"
        return renamer.name_of(("def", i, reg), insns)

    def _call_args(i: int, target: Optional[int]) -> str:
        # Semantic-режим: аргументы вызова — версии ABI-регистров перед вызовом.
        if not semantic or target is None or not param_regs:
            return "()"
        regs = param_regs.get(target) or []
        if not regs:
            return "()"
        return "(" + ", ".join(rn(i, r) for r in regs) + ")"

    # Доказанная диспетчеризация switch: перед ijmp/eijmp (inline-таблица)
    # или jmp в __tablejump2__-хелпер в том же потоке стоит граница
    # cpi+brsh/brlo (образец не сброшен), индекс дальше не перезаписывается
    # (кроме lsl), Z считается только арифметикой/копиями, число записей
    # таблицы равно границе. Тогда дискриминант — версия индекса у границы,
    # ветви — по порядку записей таблицы; иначе остаётся TODO.
    switch_dispatch: dict[int, tuple[str, list[int], int]] = {}
    force_label_addrs: set[int] = set()
    if switch_ordered:
        def _range_path_ok(lo: int, i: int, dst: int,
                           allow_edge: tuple[int, int] = (-1, -1)) -> bool:
            for j in range(lo, i):
                if j in call_like or j in edges:
                    return False
                if insns[j][1] in ("jmp", "rjmp", "ret"):
                    return False
                defs_j, _u = _def_use(insns[j][1], insns[j][2])
                if dst in defs_j and not (
                        insns[j][1] == "lsl" and _reg(insns[j][2][0]) == dst):
                    return False
                if defs_j & {30, 31}:
                    # Z между границей и переходом — только вычисление индекса
                    m_j = insns[j][1]
                    d_j = _reg(insns[j][2][0]) if insns[j][2] else None
                    if m_j == "movw":
                        if d_j != 30:
                            return False
                    elif m_j in ("mov", "add", "adc", "sub", "sbc", "lsl", "rol",
                                 "subi", "sbci", "clr", "eor"):
                        if d_j not in (30, 31):
                            return False
                    else:
                        return False
            for src, tgt in edges.items():
                if (src, tgt) == allow_edge:
                    continue
                if lo <= tgt <= i and not (lo <= src < i):
                    return False
            return True

        def _helper_dispatch_ok(target: int) -> bool:
            """Тело __tablejump2__: только удвоение Z / elpm-загрузка слова,
            в конце единственный ijmp/eijmp; всё прочее — не доказуемо."""
            fns = getattr(program, "functions", None) or {}
            fn = fns.get(target)
            records = getattr(program, "records", None)
            if fn is None or records is None:
                return False
            addrs = sorted(getattr(fn, "addresses", ()) or ())
            if not addrs or addrs[0] != target or target == entry:
                return False
            seq = []
            for a in addrs:
                rec = records.get(a)
                if rec is None:
                    return False
                seq.append((rec.get("mnemonic"), rec.get("operands") or []))
            if seq[-1][0] not in ("ijmp", "eijmp"):
                return False
            for m, ops in seq[:-1]:
                if m in ("ijmp", "eijmp"):
                    return False
                regs = [_reg(o) for o in ops]
                if m in ("add", "adc"):
                    if len(regs) != 2 or regs[0] != regs[1] \
                            or regs[0] not in (24, 30, 31):
                        return False
                elif m in ("lsl", "rol"):
                    if not regs or regs[0] not in (30, 31):
                        return False
                elif m == "elpm":
                    continue
                elif m == "mov":
                    if len(regs) != 2 or regs[0] not in (30, 31) \
                            or regs[1] not in (0, 30, 31):
                        return False
                elif m in ("clr", "eor"):
                    if len(regs) != 2 or regs[0] != regs[1] \
                            or regs[0] not in (30, 31):
                        return False
                elif m == "out":
                    if len(ops) != 2 or regs[1] != 24:
                        return False
                    try:
                        if int(ops[0], 0) != 0x3B:  # только EIND
                            return False
                    except (TypeError, ValueError):
                        return False
                else:
                    return False
            return True

        for i, (address, mnemonic, _ops) in enumerate(insns):
            if mnemonic not in ("ijmp", "eijmp", "jmp", "rjmp"):
                continue
            ordered_cases = switch_ordered.get(address)
            if not ordered_cases:
                continue
            if mnemonic in ("jmp", "rjmp"):
                helper_target = resolved_target(i)
                if helper_target is None or not _helper_dispatch_ok(helper_target):
                    continue
            for b in range(i - 1, -1, -1):
                pat = pattern_at[b][0]
                if pat is None or b in bad_reads:
                    continue
                kind, dst, (rhs_kind, bound), _regs = pat
                if kind != "cmp" or rhs_kind != "imm" or bound != len(ordered_cases):
                    continue
                b_mnemonic = insns[b][1]
                if b_mnemonic in ("brsh", "brcc") and b in edges:
                    lo = b + 1
                    if not _range_path_ok(lo, i, dst):
                        continue
                    default_addr = insns[edges[b]][0]
                elif b_mnemonic in ("brlo", "brcs") and b in edges \
                        and b + 1 < edges[b] <= i:
                    lo = edges[b]
                    # default-блок между ветвлением и целью не должен проваливаться в расчёт
                    if insns[lo - 1][1] not in ("jmp", "rjmp", "ret") \
                            and not (lo - 1 in edges and not (b < edges[lo - 1] < lo)):
                        continue
                    if not _range_path_ok(lo, i, dst, allow_edge=(b, lo)):
                        continue
                    default_addr = insns[b + 1][0]
                else:
                    continue
                switch_dispatch[i] = (rn(b, dst), list(ordered_cases), default_addr)
                force_label_addrs.update(ordered_cases)
                force_label_addrs.add(default_addr)
                break
        internal_target_addrs |= force_label_addrs

    def external_entries(lo: int, hi: int, allow_srcs: frozenset = frozenset()) -> bool:
        """Есть ли переходы снаружи [lo,hi) внутрь [lo,hi) (кроме разрешённых)."""
        for src, tgt in (*edges.items(), *extra_edges):
            if lo <= src < hi or src in allow_srcs:
                continue
            if lo <= tgt < hi:
                return True
        return False

    def external_exits(lo: int, hi: int) -> bool:
        """Есть ли переходы из [lo,hi) наружу (ret не в счёт — выход из функции)."""
        for src, tgt in (*edges.items(), *extra_edges):
            if lo <= src < hi and not (lo <= tgt < hi):
                return True
        return False

    def region_closed(lo: int, hi: int, allow_srcs: frozenset = frozenset()) -> bool:
        return not external_entries(lo, hi, allow_srcs) and not external_exits(lo, hi)

    def cond_at(i: int) -> tuple[str, Optional[str]]:
        # Образец не пересекает перезапись операндов и метки входа, поэтому
        # версия операндов образца перед ветвлением i равна версии у setter'а.
        return _branch_condition(insns[i][1], insns[i][2], pattern_at[i][0],
                                 lambda r: rn(i, r))

    def _switch_lines(i: int) -> list[str]:
        disc_name, ordered_cases, default_addr = switch_dispatch[i]
        lines = [f"switch ({disc_name}) {{"]
        for case_no, tgt in enumerate(ordered_cases):
            lines.append(f"case {case_no}: goto L_{_hex(tgt)};")
        lines.append(f"default: goto L_{_hex(default_addr)};")
        lines.append("}")
        return lines

    # --- одиночная инструкция: сырые строки без отступа ---
    def emit_one(i: int) -> list[str]:
        address, mnemonic, ops = insns[i]
        site = _hex(address)
        out: list[str] = []

        def todo(why: str = "") -> None:
            emit.partial = True
            suffix = f" — {why}" if why else ""
            out.append(f"/* TODO(native): {mnemonic} {', '.join(ops)} @ {site}{suffix} */")

        def carry_line(expr: str) -> None:
            # Присваивание флага C — только если версия C этой инструкции
            # читается дальше (иначе мёртвая строка); rN-режим — всегда.
            if renamer is None or ("def", i, _CARRY_REG) in renamer.read_vids:
                out.append(f"{dn(i, _CARRY_REG)} = {expr};")

        if i in bad_reads:
            todo("чтение недоказанно определённого регистра (must-defined)")
            return out
        if mnemonic == "ldi" and len(ops) == 2:
            reg, imm = _reg(ops[0]), _num(ops[1])
            if reg is not None and imm is not None:
                out.append(f"{dn(i, reg)} = {_imm8(imm)};")
            else:
                todo()
        elif mnemonic == "mov" and len(ops) == 2:
            dst, src = _reg(ops[0]), _reg(ops[1])
            if dst is not None and src is not None:
                out.append(f"{dn(i, dst)} = {rn(i, src)};")
            else:
                todo()
        elif mnemonic == "movw" and len(ops) == 2:
            dst, src = _reg(ops[0]), _reg(ops[1])
            if dst is not None and src is not None:
                out.append(
                    f"{{ uint16_t _w = (uint16_t)(({rn(i, src + 1)} << 8) | {rn(i, src)});"
                    f" {dn(i, dst + 1)} = (uint8_t)(_w >> 8); {dn(i, dst)} = (uint8_t)_w; }}")
            else:
                todo()
        elif mnemonic in ("clr", "ser") and ops:
            reg = _reg(ops[0])
            if reg is not None:
                out.append(f"{dn(i, reg)} = {_imm8(0xFF if mnemonic == 'ser' else 0)};")
                # clr (eor rd,rd) и ser флаг C не изменяют
            else:
                todo()
        elif mnemonic == "nop":
            pass
        elif mnemonic in ("cpi", "cp", "cpc", "tst"):
            out.append(f"/* {mnemonic} {' '.join(ops)} — только флаги */")
            if _pattern_of(mnemonic, ops) is None and mnemonic != "cpc":
                todo("формат не распознан")
            elif mnemonic == "cp" and len(ops) == 2:
                dst, src = _reg(ops[0]), _reg(ops[1])
                if dst is not None and src is not None:
                    carry_line(f"(uint8_t)({rn(i, dst)} < {rn(i, src)})")
            elif mnemonic == "cpi" and len(ops) == 2:
                dst, imm = _reg(ops[0]), _num(ops[1])
                if dst is not None and imm is not None:
                    carry_line(f"(uint8_t)({rn(i, dst)} < {_imm8(imm)})")
            elif mnemonic == "cpc":
                dst, src = (_reg(ops[0]), _reg(ops[1])) if len(ops) == 2 else (None, None)
                if dst is not None and src is not None:
                    carry_line(
                        f"(uint8_t)(((uint16_t){rn(i, src)} + {rn(i, _CARRY_REG)})"
                        f" > {rn(i, dst)})")
                else:
                    todo("формат не распознан")
        elif mnemonic in _BRANCH_MNEMS:
            mode, expr = cond_at(i)
            target = resolved_target(i)
            taken = (renamer.taken_copies.get((i, target_idx(i)))
                     if renamer is not None and mode in ("always", "goto") else None)
            if target is None or (target in program.functions and target != entry):
                todo("цель вне функции")
            elif mode == "always":
                if taken:
                    out += taken
                out.append(f"goto L_{_hex(target)};  /* {mnemonic} — всегда (tst) */")
            elif mode == "never":
                out.append(f"/* {mnemonic} не берётся после tst @ {site} */")
            elif mode == "goto":
                if taken:
                    out.append(f"if ({expr}) {{")
                    out += taken
                    out.append(f"goto L_{_hex(target)};")
                    out.append("}")
                else:
                    out.append(f"if ({expr}) goto L_{_hex(target)};")
            else:
                todo("условие не доказано образцом cp/cpi/tst")
        elif mnemonic in ("call", "rcall", "jmp", "rjmp"):
            if i in switch_dispatch:
                out += _switch_lines(i)
                return out
            target = resolved_target(i)
            tail = mnemonic in ("jmp", "rjmp")
            if target is not None and target in program.functions and not (
                    tail and target == entry and target_idx(i) is not None):
                callee_width = widths.get(target, 0)
                if statuses.get(target) == STATUS_FALLBACK:
                    todo(f"callee {_fn_name(target)} в fallback_ir (IR-скелет)")
                    if tail:
                        out.append("return;")
                elif tail:
                    if own_width == 0:
                        out.append(f"(void){_fn_name(target)}{_call_args(i, target)};")
                        out.append("return;")
                    elif callee_width == 0:
                        todo("хвостовой вызов void-функции при возврате вызывающей")
                        out.append(f"{_fn_name(target)}{_call_args(i, target)};")
                        out.append("return;")
                    elif callee_width < own_width:
                        todo("хвостовой вызов более узкой функции: расширение не доказано")
                        out.append(f"{_fn_name(target)}{_call_args(i, target)};")
                        out.append("return;")
                    else:
                        out.append(
                            f"return ({_TYPE_BY_WIDTH[own_width]}){_fn_name(target)}{_call_args(i, target)};")
                elif callee_width == 0:
                    out.append(f"{_fn_name(target)}{_call_args(i, target)};")
                elif callee_width == 1:
                    out.append(f"{dn(i, 24)} = {_fn_name(target)}{_call_args(i, target)};")
                elif callee_width == 2:
                    out.append(
                        f"{{ uint16_t _t = {_fn_name(target)}{_call_args(i, target)};"
                        f" {dn(i, 25)} = (uint8_t)(_t >> 8); {dn(i, 24)} = (uint8_t)_t; }}")
                else:
                    out.append(
                        f"{{ uint32_t _t = {_fn_name(target)}{_call_args(i, target)}; {dn(i, 24)} = (uint8_t)_t;"
                        f" {dn(i, 25)} = (uint8_t)(_t >> 8); {dn(i, 22)} = (uint8_t)(_t >> 16);"
                        f" {dn(i, 23)} = (uint8_t)(_t >> 24); }}")
            elif target is not None and tail:
                if renamer is not None:
                    out += renamer.taken_copies.get((i, target_idx(i)), [])
                out.append(f"goto L_{_hex(target)};")
            else:
                todo("цель вызова не разрешена")
        elif mnemonic == "ret":
            if own_width == 1:
                out.append(f"return {rn(i, 24)};")
            elif own_width == 2:
                out.append(f"return (uint16_t)(({rn(i, 25)} << 8) | {rn(i, 24)});")
            elif own_width == 4:
                out.append(
                    f"return (uint32_t){rn(i, 24)} | ((uint32_t){rn(i, 25)} << 8)"
                    f" | ((uint32_t){rn(i, 22)} << 16) | ((uint32_t){rn(i, 23)} << 24);")
            else:
                out.append("return;")
        elif mnemonic == "push" and ops:
            reg = _reg(ops[0])
            if reg is not None:
                emit.uses_stack = True
                out.append(f"__native_push({rn(i, reg)});")
            else:
                todo()
        elif mnemonic == "pop" and ops:
            reg = _reg(ops[0])
            if reg is not None:
                emit.uses_stack = True
                out.append(f"{dn(i, reg)} = __native_pop();")
            else:
                todo()
        elif mnemonic in ("in", "out", "lds", "sts", "sbi", "cbi"):
            _lift_memory_op(emit, site, mnemonic, ops, data_map, io_map, out, todo,
                            lambda r: rn(i, r), lambda r: dn(i, r))
        elif mnemonic in ("add", "sub", "and", "or", "eor") and len(ops) == 2:
            dst, src = _reg(ops[0]), _reg(ops[1])
            if dst is not None and src is not None:
                op = {"add": "+", "sub": "-", "and": "&", "or": "|", "eor": "^"}[mnemonic]
                out.append(f"{dn(i, dst)} = (uint8_t)({rn(i, dst)} {op} {rn(i, src)});")
                if mnemonic == "add":
                    carry_line(f"(uint8_t)(((uint16_t){rn(i, dst)} + {rn(i, src)}) > 0xFF)")
                elif mnemonic == "sub":
                    carry_line(f"(uint8_t)({rn(i, dst)} < {rn(i, src)})")
                # логические C не трогают (avr_semantics: flags пишут S/V/N/Z)
            else:
                todo()
        elif mnemonic in ("adc", "sbc") and len(ops) == 2:
            dst, src = _reg(ops[0]), _reg(ops[1])
            if dst is not None and src is not None:
                op = "+" if mnemonic == "adc" else "-"
                out.append(
                    f"{dn(i, dst)} = (uint8_t)({rn(i, dst)} {op} {rn(i, src)}"
                    f" {'+' if mnemonic == 'adc' else '-'} {rn(i, _CARRY_REG)});")
                if mnemonic == "adc":
                    carry_line(
                        f"(uint8_t)(((uint16_t){rn(i, dst)} + {rn(i, src)}"
                        f" + {rn(i, _CARRY_REG)}) > 0xFF)")
                else:
                    carry_line(
                        f"(uint8_t)(((uint16_t){rn(i, src)} + {rn(i, _CARRY_REG)})"
                        f" > {rn(i, dst)})")
            else:
                todo()
        elif mnemonic in ("subi", "andi", "ori", "eori") and len(ops) == 2:
            dst, imm = _reg(ops[0]), _num(ops[1])
            if dst is not None and imm is not None:
                op = {"subi": "-", "andi": "&", "ori": "|", "eori": "^"}[mnemonic]
                out.append(f"{dn(i, dst)} = (uint8_t)({rn(i, dst)} {op} {_imm8(imm)});")
                if mnemonic == "subi":
                    carry_line(f"(uint8_t)({rn(i, dst)} < {_imm8(imm)})")
                # andi/ori/eori C не трогают
            else:
                todo()
        elif mnemonic == "sbci" and len(ops) == 2:
            dst, imm = _reg(ops[0]), _num(ops[1])
            if dst is not None and imm is not None:
                out.append(
                    f"{dn(i, dst)} = (uint8_t)({rn(i, dst)} - {_imm8(imm)}"
                    f" - {rn(i, _CARRY_REG)});")
                carry_line(
                    f"(uint8_t)(((uint16_t){_imm8(imm)} + {rn(i, _CARRY_REG)})"
                    f" > {rn(i, dst)})")
            else:
                todo()
        elif mnemonic == "sbr" and len(ops) == 2:
            dst, imm = _reg(ops[0]), _num(ops[1])
            if dst is not None and imm is not None:
                out.append(f"{dn(i, dst)} = (uint8_t)({rn(i, dst)} | {_imm8(imm)});")
                # sbr (ori) C не трогает
            else:
                todo()
        elif mnemonic == "cbr" and len(ops) == 2:
            dst, imm = _reg(ops[0]), _num(ops[1])
            if dst is not None and imm is not None:
                out.append(f"{dn(i, dst)} = (uint8_t)({rn(i, dst)} & ~{_imm8(imm)});")
                # cbr (andi ~K) C не трогает
            else:
                todo()
        elif mnemonic in ("inc", "dec", "neg", "com", "swap") and ops:
            reg = _reg(ops[0])
            if reg is None:
                todo()
            elif mnemonic == "inc":
                out.append(f"{dn(i, reg)} = (uint8_t)({rn(i, reg)} + 1);")
            elif mnemonic == "dec":
                out.append(f"{dn(i, reg)} = (uint8_t)({rn(i, reg)} - 1);")
            elif mnemonic == "neg":
                out.append(f"{dn(i, reg)} = (uint8_t)(0 - {rn(i, reg)});")
                carry_line(f"(uint8_t)({rn(i, reg)} != 0)")
            elif mnemonic == "com":
                out.append(f"{dn(i, reg)} = (uint8_t)~{rn(i, reg)};")
                carry_line("1")  # com устанавливает C=1
            else:
                out.append(
                    f"{dn(i, reg)} = (uint8_t)((({rn(i, reg)} & 0x0F) << 4)"
                    f" | (({rn(i, reg)} & 0xF0) >> 4));")
        elif mnemonic in ("lsl", "lsr", "asr") and ops:
            reg = _reg(ops[0])
            if reg is None:
                todo()
            elif mnemonic == "lsl":
                out.append(f"{dn(i, reg)} = (uint8_t)({rn(i, reg)} << 1);")
                carry_line(f"(uint8_t)({rn(i, reg)} >> 7)")
            elif mnemonic == "lsr":
                out.append(f"{dn(i, reg)} = (uint8_t)({rn(i, reg)} >> 1);")
                carry_line(f"(uint8_t)({rn(i, reg)} & 0x01)")
            else:
                out.append(f"{dn(i, reg)} = (uint8_t)((int8_t){rn(i, reg)} >> 1);")
                carry_line(f"(uint8_t)({rn(i, reg)} & 0x01)")
        elif mnemonic in ("rol", "ror") and ops:
            reg = _reg(ops[0])
            if reg is None:
                todo()
            elif mnemonic == "rol":
                out.append(
                    f"{dn(i, reg)} = (uint8_t)(({rn(i, reg)} << 1) | {rn(i, _CARRY_REG)});")
                carry_line(f"(uint8_t)({rn(i, reg)} >> 7)")
            else:
                out.append(
                    f"{dn(i, reg)} = (uint8_t)(({rn(i, reg)} >> 1)"
                    f" | ({rn(i, _CARRY_REG)} << 7));")
                carry_line(f"(uint8_t)({rn(i, reg)} & 0x01)")
        elif mnemonic in ("adiw", "sbiw") and len(ops) == 2:
            reg, imm = _reg(ops[0]), _num(ops[1])
            if reg is not None and imm is not None and reg in (24, 26, 28, 30):
                op = "+" if mnemonic == "adiw" else "-"
                out.append(
                    f"{{ uint16_t _w = (uint16_t)(({rn(i, reg + 1)} << 8) | {rn(i, reg)});"
                    f" _w = (uint16_t)(_w {op} {imm});"
                    f" {dn(i, reg + 1)} = (uint8_t)(_w >> 8); {dn(i, reg)} = (uint8_t)_w; }}")
            else:
                todo()
        elif mnemonic in ("mul", "muls", "mulsu") and len(ops) == 2:
            dst, src = _reg(ops[0]), _reg(ops[1])
            if dst is not None and src is not None:
                if mnemonic == "mul":
                    expr = f"(uint16_t){rn(i, dst)} * (uint16_t){rn(i, src)}"
                elif mnemonic == "muls":
                    expr = f"(uint16_t)(int16_t)((int8_t){rn(i, dst)} * (int8_t){rn(i, src)})"
                else:
                    expr = f"(uint16_t)(int16_t)((int8_t){rn(i, dst)} * (int16_t){rn(i, src)})"
                out.append(
                    f"{{ uint16_t _p = {expr}; {dn(i, 1)} = (uint8_t)(_p >> 8);"
                    f" {dn(i, 0)} = (uint8_t)_p; }}")
            else:
                todo()
        elif mnemonic == "sec":
            carry_line("1")
        elif mnemonic == "clc":
            carry_line("0")
        elif mnemonic in ("bset", "bclr"):
            out.append(f"/* {mnemonic} {' '.join(ops)} — только флаги */")
            if ops and _num(ops[0]) == 0:
                carry_line("1" if mnemonic == "bset" else "0")
        elif mnemonic == "sei":
            out.append("sei();")
        elif mnemonic == "cli":
            out.append("cli();")
        elif mnemonic in ("ijmp", "eijmp"):
            proof = switch_dispatch.get(i)
            if proof is not None:
                out += _switch_lines(i)
            else:
                cases = switch_cases.get(address) or []
                labels = ", ".join(f"L_{_hex(t)}" for t in cases)
                todo(f"switch по таблице переходов: {len(cases)} ветвей"
                     f" ({labels}); дискриминант не доказан, диспетчеризация не смоделирована")
        elif mnemonic == "lpm":
            # Чтение байта flash по Z (classic AVR, <=64 КБ): Z восстанавливается
            # из пары r31:r30 версий, действующих перед инструкцией.
            parts = _lpm_parts(ops)
            if parts is None:
                todo("формат lpm не распознан")
            else:
                dst, post = parts
                emit.uses_lpm = True
                z_expr = f"((uint16_t)({rn(i, 31)} << 8) | {rn(i, 30)})"
                out.append(f"{dn(i, dst)} = pgm_read_byte((const void *)(uintptr_t){z_expr});")
                if post:
                    out.append(f"{dn(i, 31)} = (uint8_t)(({z_expr} + 1) >> 8);")
                    out.append(f"{dn(i, 30)} = (uint8_t)({z_expr} + 1);")
        elif mnemonic in _TODO_MNEMS or mnemonic in _POINTER_MNEMS or mnemonic in _INDIRECT_MNEMS:
            todo()  # указатели/косвенные — сюда не попадают (gate)
        else:
            todo("не лифтится в v1")
        return out

    # --- структурирование регионов (строго замкнутые) ---
    def pad(indent: int) -> str:
        return " " * indent

    def label_line(i: int, indent: int) -> list[str]:
        addr = insns[i][0]
        if addr in internal_target_addrs:
            return [f"{pad(max(indent - 2, 0))}L_{_hex(addr)}:"]
        return []

    # Копии join-переменных для рёбер, поглощённых конструкциями: ставятся
    # на путях, реализующих эти рёбра (конец тела цикла, рукава if, после
    # конструкции на пути выхода). Рёбра emit_one-инструкций обслуживаются
    # хуками в emit_one/emit_range.
    def taken_at(src: int, tgt: int, indent: int) -> list[str]:
        if renamer is None:
            return []
        return [pad(indent) + stmt
                for stmt in renamer.taken_copies.get((src, tgt), [])]

    def fall_at(src: int, indent: int) -> list[str]:
        if renamer is None:
            return []
        return [pad(indent) + stmt
                for stmt in renamer.fall_copies.get(src, [])]

    def match_loop(s: int, hi: int, indent: int) -> Optional[tuple[list[str], int]]:
        # do-while: обратное условное ветвление на s изнутри замкнутого тела
        for k in range(s, hi):
            if insns[k][1] in _BRANCH_MNEMS and edges.get(k) == s:
                mode, expr = cond_at(k)
                if mode != "goto" or k in bad_reads:
                    continue
                if region_closed(s, k + 1):
                    body = emit_range(s, k, indent + 4, lo_labeled=True)
                    body += taken_at(k, s, indent + 4)  # обратное ребро — конец тела
                    lines = [pad(indent) + "do {"] + body + [pad(indent) + f"}} while ({expr});"]
                    lines += fall_at(k, indent)  # выход из цикла — после конструкции
                    return lines, k + 1
        # while: образец и условный выход в первых инструкциях, безусловный
        # обратный переход на s в конце тела; образец должен ставиться внутри цикла
        for b in range(s, min(s + 4, hi)):
            if insns[b][1] not in _BRANCH_MNEMS:
                continue
            exit_idx = edges.get(b)
            if exit_idx is None or exit_idx <= b or exit_idx > hi:
                continue
            mode, expr = cond_at(b)
            if mode != "goto" or pattern_at[b][1] < s or b in bad_reads:
                continue
            for m1 in range(b + 1, exit_idx):
                if insns[m1][1] in ("rjmp", "jmp") and edges.get(m1) == s:
                    exits_ok = all(
                        (s <= tgt <= m1) or (src == b and tgt == exit_idx)
                        for src, tgt in edges.items() if s <= src <= m1)
                    if not external_entries(s, m1 + 1) and exits_ok:
                        # тело = преамбула с образцом [s,b) + тело после ветвления;
                        # само ветвление поглощено условием while
                        body = (emit_range(s, b, indent + 4, lo_labeled=True)
                                + fall_at(b, indent + 4)  # fallthrough ветвления — внутрь тела
                                + emit_range(b + 1, m1, indent + 4))
                        body += taken_at(m1, s, indent + 4)  # обратное ребро — конец тела
                        lines = [pad(indent) + f"while (!({expr})) {{"] + body + [pad(indent) + "}"]
                        lines += taken_at(b, exit_idx, indent)  # выход — после цикла
                        return lines, exit_idx
                    break
        # бесконечный цикл: безусловный обратный переход, выходов кроме ret нет
        for k in range(s + 1, hi):
            if insns[k][1] in ("rjmp", "jmp") and edges.get(k) == s:
                if not external_entries(s, k + 1) and not external_exits(s, k + 1):
                    body = emit_range(s, k, indent + 4, lo_labeled=True)
                    body += taken_at(k, s, indent + 4)  # обратное ребро — конец тела
                    lines = [pad(indent) + "for (;;) {"] + body + [pad(indent) + "}"]
                    return lines, k + 1
                break
        return None

    def match_if(i: int, hi: int, indent: int) -> Optional[tuple[list[str], int]]:
        if insns[i][1] not in _BRANCH_MNEMS:
            return None
        t_idx = edges.get(i)
        if t_idx is None or t_idx <= i or t_idx > hi:
            return None
        mode, expr = cond_at(i)
        if mode != "goto" or i in bad_reads:
            return None
        # if-else: fallthrough-рукав заканчивается безусловным переходом на join
        for k in range(i + 1, t_idx):
            if insns[k][1] in ("rjmp", "jmp") and edges.get(k) is not None:
                j_idx = edges[k]
                if j_idx is None or not (t_idx < j_idx <= hi):
                    break
                if (region_closed(i + 1, k)
                        and region_closed(t_idx, j_idx, allow_srcs=frozenset({i}))):
                    # взятый рукав начинается taken-копиями, fallthrough-рукав —
                    # своими; переход в конце fallthrough-рукава — его taken-копии
                    then_lines = (taken_at(i, t_idx, indent + 4)
                                  + emit_range(t_idx, j_idx, indent + 4, lo_labeled=True))
                    else_lines = (fall_at(i, indent + 4)
                                  + emit_range(i + 1, k, indent + 4)
                                  + taken_at(k, j_idx, indent + 4))
                    lines = ([pad(indent) + f"if ({expr}) {{" ] + then_lines
                             + [pad(indent) + "} else {"] + else_lines + [pad(indent) + "}"])
                    return lines, j_idx
                break
        # if-skip: ветвление прыгает на join через тело
        if region_closed(i + 1, t_idx):
            body = fall_at(i, indent + 4) + emit_range(i + 1, t_idx, indent + 4)
            lines = [pad(indent) + f"if (!({expr})) {{"] + body
            taken = taken_at(i, t_idx, indent + 4)
            if taken:
                # taken-путь минует тело: его копии — в else-рукаве
                lines += [pad(indent) + "} else {"] + taken
            lines += [pad(indent) + "}"]
            return lines, t_idx
        return None

    def emit_range(lo: int, hi: int, indent: int, lo_labeled: bool = False) -> list[str]:
        out: list[str] = []
        i = lo
        while i < hi:
            labeled = lo_labeled and i == lo
            # Тела доказанного switch ссылаются goto-метками: не подавлять
            # метку даже на старте конструкции.
            force_label = insns[i][0] in force_label_addrs
            matched = match_loop(i, hi, indent)
            if matched is None:
                matched = match_if(i, hi, indent)
            if matched is not None:
                lines, nxt = matched
                if not labeled or force_label:
                    out += label_line(i, indent)
                out += lines
                i = nxt
                continue
            if not labeled or force_label:
                out += label_line(i, indent)
            _stmts = emit_one(i)
            emit.sidecar.append({
                "address": insns[i][0], "mnemonic": insns[i][1],
                "operands": list(insns[i][2]), "cpp": list(_stmts),
            })
            out += [pad(indent) + stmt for stmt in _stmts]
            if renamer is not None:
                # Копии на fallthrough-ребре в join-блок: выполняются только
                # когда поток действительно проваливается сюда.
                out += [pad(indent) + stmt
                        for stmt in renamer.fall_copies.get(i, [])]
            i += 1
        return out

    lines = emit_range(0, len(insns), 4)
    if renamer is not None:
        if renamer.entry_copies:
            lines = [pad(4) + stmt for stmt in renamer.entry_copies] + lines
        # Объявляются только те версии, что реально встретились в теле
        # (детерминированно: входные, затем по адресу определения, затем join).
        body_text = "\n".join(lines)
        rank = {"in": 0, "def": 1, "join": 2}
        decls = []
        for vid in sorted(renamer.names,
                          key=lambda v: (rank[v[0]], v[1] if v[0] != "in" else 0,
                                         v[1] if v[0] == "in" else v[2])):
            name = renamer.names[vid]
            if re.search(rf"\b{re.escape(name)}\b", body_text):
                decls.append(f"  uint8_t {name} = 0;")
        if semantic and own_params:
            # В semantic-режиме ABI-входы — параметры сигнатуры, не локалы.
            drop = {f"in_r{r}" for r in own_params}
            decls = [d for d in decls
                     if not any(re.fullmatch(rf"\s*uint8_t {name} = 0;", d) for name in drop)]
        emit.decls = decls
    else:
        emit.decls = [f"  uint8_t r{reg} = 0;" for reg in range(32)]
        emit.decls.append("  uint8_t carry = 0;")
    return emit, lines


def _lift_memory_op(emit: _FnEmit, site: str, mnemonic: str, ops: list[str],
                    data_map: dict[int, str], io_map: dict[int, str],
                    out: list[str], todo: Any,
                    before_name: Any = None, def_name: Any = None) -> None:
    if before_name is None:
        before_name = lambda r: f"r{r}"  # noqa: E731
    if def_name is None:
        def_name = lambda r: f"r{r}"  # noqa: E731
    name = _sfr_name(mnemonic, ops, data_map, io_map)
    if mnemonic == "in" and len(ops) == 2 and _reg(ops[0]) is not None:
        if name:
            out.append(f"{def_name(_reg(ops[0]))} = {name};")
        else:
            todo("безымянный адрес ввода")
        return
    if mnemonic == "out" and len(ops) == 2 and _reg(ops[1]) is not None:
        if name:
            out.append(f"{name} = {before_name(_reg(ops[1]))};")
        else:
            todo("безымянный адрес вывода")
        return
    if mnemonic in ("sbi", "cbi") and len(ops) == 2 and _num(ops[1]) is not None:
        bit = _num(ops[1])
        if name and bit is not None:
            if mnemonic == "sbi":
                out.append(f"{name} |= (1 << {bit});")
            else:
                out.append(f"{name} &= ~(1 << {bit});")
        else:
            todo("безымянный адрес бита")
        return
    if mnemonic == "lds" and len(ops) == 2 and _reg(ops[0]) is not None:
        if name:
            out.append(f"{def_name(_reg(ops[0]))} = {name};")
            return
        addr = _num(ops[1])
        if addr is not None:
            emit.sram_addrs.add(addr)
            out.append(f"{def_name(_reg(ops[0]))} = __sram_{_hex(addr)};")
            return
        todo("адрес не число")
        return
    if mnemonic == "sts" and len(ops) == 2 and _reg(ops[1]) is not None:
        if name:
            out.append(f"{name} = {before_name(_reg(ops[1]))};")
            return
        addr = _num(ops[0])
        if addr is not None:
            emit.sram_addrs.add(addr)
            out.append(f"__sram_{_hex(addr)} = {before_name(_reg(ops[1]))};")
            return
        todo("адрес не число")
        return
    todo("формат не распознан")


_STACK_HELPER = [
    "static uint8_t __native_stack[512];",
    "static unsigned __native_sp = 0;",
    "static void __native_push(uint8_t v) { __native_stack[__native_sp++ & 511u] = v; }",
    "static uint8_t __native_pop(void) { return __native_stack[--__native_sp & 511u]; }",
]


def lift_program(program: Any, semantic: bool = False) -> NativeLiftResult:
    """Весь набор функций IRProgram -> (код, статусы). Детерминированно."""
    if program is None or not getattr(program, "functions", None):
        return NativeLiftResult(
            "// Native C++ lifter (§8 v1): функций нет — лифтить нечего.\n", [])
    data_map, io_map = _sfr_maps(str(getattr(program, "mcu_type", "") or ""))
    name_to_entry = {str(fn.name): entry for entry, fn in program.functions.items()
                     if getattr(fn, "name", "")}
    insns_by_entry = {entry: _insns_of(program, entry) for entry in sorted(program.functions)}
    recursive = _recursive_entries(_call_graph(program, insns_by_entry, name_to_entry))

    tables = getattr(program, "tables", None)
    covered_jumps: frozenset = frozenset()
    switch_cases: dict[int, list[int]] = {}
    switch_ordered: dict[int, list[int]] = {}
    if tables is not None:
        switch_ordered = {int(k): [int(x) for x in v]
                          for k, v in getattr(tables, "ordered", {}).items()}
        if hasattr(tables, "covered_jumps"):
            covered_jumps = frozenset(tables.covered_jumps())
        for _site, (jump, cases) in getattr(tables, "sites", {}).items():
            switch_cases.setdefault(jump, []).extend(cases)
        entries_map = getattr(tables, "entries", {})
        for _site, (table_start, targets) in getattr(tables, "calls", {}).items():
            jump = entries_map.get(table_start)
            if jump is not None:
                switch_cases.setdefault(jump, []).extend(targets)

    reasons: dict[int, Optional[str]] = {}
    for entry, insns in insns_by_entry.items():
        reasons[entry] = _classify(program, entry, insns, data_map, io_map, recursive,
                                   covered_jumps)
    statuses_by_entry = {
        entry: (STATUS_FALLBACK if reason else STATUS_OK) for entry, reason in reasons.items()
    }

    widths: dict[int, int] = {}
    for entry, insns in insns_by_entry.items():
        if reasons[entry] is not None:
            widths[entry] = 0
            continue
        f_edges, f_call_like = _function_edges(insns, name_to_entry, program)
        widths[entry] = _return_width(insns, f_edges, f_call_like)

    # Semantic-режим: ABI-параметры каждой функции из её renamer (live-in
    # версии ("in", reg) r18..r25) — нужны на местах вызовов до эмиссии тел.
    param_regs: dict[int, list[int]] = {}
    if semantic:
        for entry, insns in insns_by_entry.items():
            if reasons[entry] is not None or not insns:
                continue
            f_edges, f_call_like = _function_edges(insns, name_to_entry, program)

            def _resolve(i, _insns=insns):
                _addr, mn, ops = _insns[i]
                token = ops[-1] if mn in ("brbs", "brbc") and len(ops) > 1 else (ops[0] if ops else None)
                return _resolve_target(token, name_to_entry) if token else None

            ren = _build_renamer(
                insns, f_edges, f_call_like, _cfg_blocks(insns, f_edges, f_call_like),
                statuses_by_entry, widths, _resolve, set(program.functions),
                widths.get(entry, 0))
            # read_vids — только реально читаемые версии (before[] загрязнён
            # пропагандой entry-версий по всем блокам).
            live_in = {vid[1] for vid in ren.read_vids
                       if vid[0] == "in" and 18 <= vid[1] <= 25}
            param_regs[entry] = [r for r in _ABI_ARG_ORDER if r in live_in]

    def _signature(entry: int) -> str:
        params = "void"
        if semantic and param_regs.get(entry):
            params = ", ".join(f"uint8_t in_r{r}" for r in param_regs[entry])
        return f"static {_TYPE_BY_WIDTH[widths[entry]]} {_fn_name(entry)}({params})"

    emitted: dict[int, tuple[_FnEmit, list[str]]] = {}
    sram_addrs: set[int] = set()
    uses_stack = False
    uses_lpm = False
    for entry, insns in insns_by_entry.items():
        if reasons[entry] is not None:
            continue
        # Именованные живые интервалы — всегда: структурирование с копиями
        # join-переменных на путях конструкций либо линейный goto-режим.
        fn_emit, fn_lines = _lift_function_body(
            program, entry, insns, statuses_by_entry, name_to_entry, data_map, io_map,
            widths, switch_cases, renamed=True, switch_ordered=switch_ordered,
            semantic=semantic, param_regs=param_regs,
            own_params=param_regs.get(entry) if semantic else None)
        emitted[entry] = (fn_emit, fn_lines)
        statuses_by_entry[entry] = STATUS_PARTIAL if fn_emit.partial else STATUS_OK
        sram_addrs |= fn_emit.sram_addrs
        uses_stack = uses_stack or fn_emit.uses_stack
        uses_lpm = uses_lpm or fn_emit.uses_lpm

    counts = {STATUS_OK: 0, STATUS_PARTIAL: 0, STATUS_FALLBACK: 0}
    for status in statuses_by_entry.values():
        counts[status] += 1

    lines: list[str] = [
        "// Сгенерировано native C++ lifter (план §8, ir_native_cpp v1)"
        + (" [semantic: ABI-аргументы в вызовах]." if semantic else "."),
        f"// native_ok={counts[STATUS_OK]} native_partial={counts[STATUS_PARTIAL]} "
        f"fallback_ir={counts[STATUS_FALLBACK]} — тела fallback_ir остаются в IR-скелете.",
        "#include <stdint.h>",
        "",
    ]
    if uses_lpm:
        lines += ["#include <avr/pgmspace.h>", ""]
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
                         "status": status, "reason": reasons[entry],
                         "return_width": widths.get(entry, 0)})
    for entry in sorted(emitted):
        lines.append(f"{_signature(entry)};")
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
        lines.append(_signature(entry))
        lines.append("{")
        lines += emitted[entry][0].decls
        lines += emitted[entry][1]
        lines.append("}")
    code = "\n".join(lines) + "\n"
    sidecar = {entry: list(emitted[entry][0].sidecar) for entry in sorted(emitted)}
    return NativeLiftResult(code=code, statuses=statuses, sidecar=sidecar)
