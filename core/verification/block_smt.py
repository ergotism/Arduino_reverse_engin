# core/verification/block_smt.py
"""S3 (план v2): SMT-эквивалентность базовых блоков (антициркулярность).

Схема пилота: ASM-сторона блока кодируется в Z3 *здесь*, из ISA-таблиц
(независимо от кодогенератора лифтера; кросс-проверка с
`core.analysis.avr_semantics` — в тестах). Кандидатная сторона — не
переизобретение семантики, а разбор ровно тех строк C++, что породил
лифтер (сайдкар `NativeLiftResult.sidecar`): присваивания над версионными
переменными интерпретируются символьно. Совпадение выходов (регистры +
флаг C) для всех символьных входов — PROVEN; контрпример — REFUTED с
моделью входов; таймаут/неподдержанная форма/нет Z3 — UNKNOWN (никогда PASS).

Проверяются только выходы: записываемые регистры и флаг C (остальные
флаги лифтер не моделирует — честно указано в preconditions отчёта).
CBMC-сторона: C-харнессы блоков генерируются всегда (кандидат — те же
строки сайдкара, ожидание — независимая C-модель ASM), запускаются при
наличии бинаря `cbmc`; без бинаря статус UNKNOWN с причиной, никогда PASS.
"""
from __future__ import annotations

import re
import shutil
from dataclasses import dataclass, field
from typing import Any, Optional

try:  # z3 — опциональная зависимость: нет пакета -> всё UNKNOWN
    import z3
except Exception:  # pragma: no cover - зависит от окружения
    z3 = None  # type: ignore[assignment]

_CARRY_REG = 32

STATUS_PROVEN = "SMT_PROVEN"
STATUS_REFUTED = "SMT_REFUTED"
STATUS_UNKNOWN = "UNKNOWN"

#: Мнемоники пилота: регистровые ALU/перемещения без памяти и вызовов.
_SUPPORTED = frozenset({
    "ldi", "mov", "clr", "ser", "nop",
    "add", "adc", "sub", "sbc", "and", "or", "eor",
    "andi", "ori", "eori", "subi", "sbci", "sbr", "cbr",
    "inc", "dec", "neg", "com", "swap",
    "lsl", "lsr", "asr", "rol", "ror",
    "cp", "cpi", "cpc", "tst", "sec", "clc",
})

_ASSIGN_RE = re.compile(r"^([A-Za-z_]\w*)\s*=\s*(.+);$")
_REG_TOKEN_RE = re.compile(r"^r([0-9]|[12][0-9]|3[01])$")
_VAR_REG_RE = re.compile(r"^(?:v_0x[0-9A-Fa-f]+|j_0x[0-9A-Fa-f]+|in)_r(\d+)$")
_VAR_CARRY_RE = re.compile(r"^(?:v_0x[0-9A-Fa-f]+|j_0x[0-9A-Fa-f]+|in)_C$")


@dataclass
class BlockResult:
    entry: int
    start: int
    end: int
    instructions: list[str]
    status: str = STATUS_UNKNOWN
    reason: str = ""
    outputs_checked: list[str] = field(default_factory=list)
    preconditions: list[str] = field(default_factory=list)
    counterexample: dict[str, int] = field(default_factory=dict)

    def as_dict(self) -> dict[str, Any]:
        return {
            "entry": f"0x{self.entry:04X}", "start": f"0x{self.start:04X}",
            "end": f"0x{self.end:04X}", "instructions": list(self.instructions),
            "status": self.status, "reason": self.reason,
            "outputs_checked": list(self.outputs_checked),
            "preconditions": list(self.preconditions),
            "counterexample": dict(self.counterexample),
        }


@dataclass
class BlockEquivalenceReport:
    blocks: list[BlockResult] = field(default_factory=list)
    z3_available: bool = False
    cbmc: dict[str, Any] = field(default_factory=dict)

    @property
    def counts(self) -> dict[str, int]:
        out = {STATUS_PROVEN: 0, STATUS_REFUTED: 0, STATUS_UNKNOWN: 0}
        for b in self.blocks:
            out[b.status] = out.get(b.status, 0) + 1
        return out

    def as_dict(self) -> dict[str, Any]:
        return {"z3_available": self.z3_available, "cbmc": dict(self.cbmc),
                "counts": self.counts, "blocks": [b.as_dict() for b in self.blocks]}


def smt_available() -> bool:
    return z3 is not None


def cbmc_status() -> dict[str, Any]:
    """Зонд CBMC: бинарь может отсутствовать, харнессы блоков генерируются
    всегда (см. generate_cbmc_harness), запускаются — только при наличии."""
    path = shutil.which("cbmc")
    if path is None:
        return {"available": False, "status": "UNKNOWN",
                "reason": "cbmc не найден в PATH; харнессы генерируются, проверка не запускается"}
    return {"available": True, "status": "UNKNOWN",
            "reason": "cbmc найден; проверка блоков — run_cbmc_blocks"}


# --- ASM-сторона: кодирование из ISA (независимо от лифтера) -----------------

def _reg(token: str) -> Optional[int]:
    m = _REG_TOKEN_RE.match(str(token or "").strip())
    return int(m.group(1)) if m else None


def _imm(token: str) -> Optional[int]:
    try:
        return int(str(token).strip(), 0)
    except (TypeError, ValueError):
        return None


def _u8(z3mod: Any, value: int) -> Any:
    return z3mod.BitVecVal(value & 0xFF, 8)


def _asm_step(mnemonic: str, ops: list[str], regs: dict[int, Any],
              carry: Any, z3mod: Any) -> tuple[dict[int, Any], Any]:
    """Один шаг ASM в Z3: (новые значения записанных регистров, новый C)."""
    BV = z3mod.BitVecVal
    def reg_of(i: int) -> Any:
        r = _reg(ops[i]) if len(ops) > i else None
        return regs.get(r) if r is not None else None

    def reg_no(i: int) -> Optional[int]:
        return _reg(ops[i]) if len(ops) > i else None

    mn = mnemonic
    if mn == "nop":
        return {}, carry
    if mn == "ldi":
        d, k = reg_no(0), _imm(ops[1]) if len(ops) > 1 else None
        return ({d: _u8(z3mod, k)}, carry) if d is not None and k is not None else ({}, carry)
    if mn == "mov":
        d, s = reg_no(0), reg_of(1)
        return ({d: s}, carry) if d is not None and s is not None else ({}, carry)
    if mn in ("clr", "ser"):
        d = reg_no(0)
        return ({d: _u8(z3mod, 0xFF if mn == "ser" else 0)}, carry) if d is not None else ({}, carry)
    if mn == "sec":
        return {}, BV(1, 8)
    if mn == "clc":
        return {}, BV(0, 8)
    if mn in ("inc", "dec", "neg", "com", "swap"):
        d, v = reg_no(0), reg_of(0)
        if d is None or v is None:
            return {}, carry
        if mn == "inc":
            return {d: v + 1}, carry
        if mn == "dec":
            return {d: v - 1}, carry
        if mn == "neg":
            return {d: -v}, z3mod.If(v == 0, BV(1, 8), BV(0, 8))
        if mn == "com":
            return {d: ~v}, BV(1, 8)
        return {d: z3mod.Concat(z3mod.Extract(3, 0, v), z3mod.Extract(7, 4, v))}, carry
    if mn in ("lsl", "lsr", "asr", "rol", "ror"):
        d, v = reg_no(0), reg_of(0)
        if d is None or v is None:
            return {}, carry
        one = BV(1, 8)
        if mn == "lsl":
            return {d: v << one}, z3mod.Extract(7, 7, v)
        if mn == "lsr":
            return {d: z3mod.LShR(v, one)}, z3mod.Extract(0, 0, v)
        if mn == "asr":
            return {d: v >> one}, z3mod.Extract(0, 0, v)  # z3 >> на BitVec — арифметический
        if mn == "rol":
            return {d: (v << one) | carry}, z3mod.Extract(7, 7, v)
        return {d: z3mod.LShR(v, one) | (carry << BV(7, 8))}, z3mod.Extract(0, 0, v)
    if mn in ("tst", "cp", "cpi", "cpc"):
        d = reg_of(0)
        if d is None:
            return {}, carry
        if mn == "tst":
            return {}, carry
        if mn == "cpi":
            k = _imm(ops[1]) if len(ops) > 1 else None
            if k is None:
                return {}, carry
            return {}, z3mod.If(z3mod.ULT(d, _u8(z3mod, k)), BV(1, 8), BV(0, 8))
        s = reg_of(1)
        if s is None:
            return {}, carry
        if mn == "cp":
            return {}, z3mod.If(z3mod.ULT(d, s), BV(1, 8), BV(0, 8))
        # cpc: borrow = (s + C) > d в бесконечной точности (не по модулю 256)
        wide = z3mod.ZeroExt(8, s) + z3mod.ZeroExt(8, carry)
        return {}, z3mod.If(z3mod.ULT(z3mod.ZeroExt(8, d), wide), BV(1, 8), BV(0, 8))
    # бинарные регистровые/непосредственные
    d_no = reg_no(0)
    d = reg_of(0)
    if d is None or d_no is None:
        return {}, carry
    if mn in ("add", "adc", "sub", "sbc", "and", "or", "eor"):
        s = reg_of(1)
        if s is None:
            return {}, carry
    elif mn in ("andi", "ori", "eori", "subi", "sbci", "sbr", "cbr"):
        k = _imm(ops[1]) if len(ops) > 1 else None
        if k is None:
            return {}, carry
        s = _u8(z3mod, (~k & 0xFF) if mn == "cbr" else k)
    else:
        return {}, carry
    zero, one = BV(0, 8), BV(1, 8)
    if mn in ("add", "adc"):
        cin = carry if mn == "adc" else zero
        wide = z3mod.ZeroExt(8, d) + z3mod.ZeroExt(8, s) + z3mod.ZeroExt(8, cin)
        return {d_no: z3mod.Extract(7, 0, wide)}, z3mod.If(z3mod.UGT(wide, BV(0xFF, 16)), one, zero)
    if mn in ("sub", "sbc", "subi", "sbci"):
        cin = carry if mn in ("sbc", "sbci") else zero
        wide = z3mod.ZeroExt(8, s) + z3mod.ZeroExt(8, cin)
        borrow = z3mod.If(z3mod.ULT(z3mod.ZeroExt(8, d), wide), one, zero)
        return {d_no: d - s - cin}, borrow
    if mn in ("and", "andi", "sbr", "cbr"):
        return {d_no: d & s}, carry
    if mn == "or" or mn == "ori":
        return {d_no: d | s}, carry
    return {d_no: d ^ s}, carry  # eor/eori


# --- Кандидатная сторона: символьный разбор строк C++ ------------------------

_TOKEN_RE = re.compile(
    r"\s*(?:(0[xX][0-9A-Fa-f]+|\d+)|([A-Za-z_]\w*)|(<<|>>|<=|>=|==|!=|&&|\|\||[+\-*/%<>&|^~!(),;]))")
_CAST_TYPES = {"uint8_t": ("u", 8), "int8_t": ("s", 8), "uint16_t": ("u", 16),
               "int16_t": ("s", 16), "unsigned": ("u", 16), "unsignedint": ("u", 16)}


class _ParseError(Exception):
    pass


def _tokenize(expr: str) -> list[tuple[str, str]]:
    expr = expr.strip()
    tokens: list[tuple[str, str]] = []
    pos = 0
    while pos < len(expr):
        m = _TOKEN_RE.match(expr, pos)
        if not m or m.end() == pos:
            raise _ParseError(f"токен не распознан около {expr[pos:pos + 12]!r}")
        pos = m.end()
        num, ident, op = m.groups()
        if num is not None:
            tokens.append(("num", num))
        elif ident is not None:
            tokens.append(("id", ident))
        else:
            tokens.append(("op", op))
    tokens.append(("end", ""))
    return tokens


class _ExprParser:
    """Рекурсивный спуск по C-приоритетам; все значения — BitVec(16)."""

    def __init__(self, tokens, env, z3mod, make_input):
        self.tokens = tokens
        self.pos = 0
        self.env = env
        self.z3 = z3mod
        self.make_input = make_input

    def peek(self, ahead: int = 0) -> tuple[str, str]:
        idx = min(self.pos + ahead, len(self.tokens) - 1)
        return self.tokens[idx]

    def next(self) -> tuple[str, str]:
        tok = self.tokens[self.pos]
        self.pos += 1
        return tok

    def expect(self, value: str) -> None:
        kind, text = self.next()
        if text != value:
            raise _ParseError(f"ожидалось {value!r}, получено {text!r}")

    def parse(self) -> Any:
        value = self.parse_or()
        if self.peek()[0] != "end":
            raise _ParseError(f"лишний токен {self.peek()[1]!r}")
        return value

    def _level(self, sub, ops):
        value = sub()
        while self.peek()[1] in ops:
            op = self.next()[1]
            rhs = sub()
            value = self._apply(op, value, rhs)
        return value

    def parse_or(self):
        return self._level(self.parse_and, {"||"})

    def parse_and(self):
        return self._level(self.parse_bitor, {"&&"})

    def parse_bitor(self):
        return self._level(self.parse_bitxor, {"|"})

    def parse_bitxor(self):
        return self._level(self.parse_bitand, {"^"})

    def parse_bitand(self):
        return self._level(self.parse_eq, {"&"})

    def parse_eq(self):
        return self._level(self.parse_rel, {"==", "!="})

    def parse_rel(self):
        return self._level(self.parse_shift, {"<", ">", "<=", ">="})

    def parse_shift(self):
        return self._level(self.parse_add, {"<<", ">>"})

    def parse_add(self):
        return self._level(self.parse_mul, {"+", "-"})

    def parse_mul(self):
        return self._level(self.parse_unary, {"*", "/", "%"})

    def parse_unary(self) -> Any:
        kind, text = self.peek()
        if text in ("~", "!", "-", "+") and kind == "op":
            # каст вида (uint8_t) — не путать с унарным минусом в скобках
            self.next()
            operand = self.parse_unary()
            if text == "~":
                return ~operand
            if text == "-":
                return -operand
            if text == "+":
                return operand
            return self.z3.If(operand == 0, self.z3.BitVecVal(1, 16),
                              self.z3.BitVecVal(0, 16))
        if text == "(" and self.peek(1)[1] in _CAST_TYPES and self.peek(2)[1] == ")":
            self.next()
            type_name = self.next()[1]
            self.next()
            operand = self.parse_unary()
            sign, width = _CAST_TYPES[type_name]
            if width == 16:
                return operand
            low = self.z3.Extract(7, 0, operand)
            return self.z3.SignExt(8, low) if sign == "s" else self.z3.ZeroExt(8, low)
        return self.parse_primary()

    def parse_primary(self) -> Any:
        kind, text = self.next()
        if kind == "num":
            return self.z3.BitVecVal(int(text, 0) & 0xFFFF, 16)
        if kind == "id":
            if text not in self.env:
                self.env[text] = self.make_input(text)
            return self.env[text]
        if text == "(":
            value = self.parse_or()
            self.expect(")")
            return value
        raise _ParseError(f"неожиданный токен {text!r}")

    def _apply(self, op: str, a: Any, b: Any) -> Any:
        z = self.z3
        zero, one = z.BitVecVal(0, 16), z.BitVecVal(1, 16)
        if op == "+":
            return a + b
        if op == "-":
            return a - b
        if op == "*":
            return a * b
        if op == "/":
            return z.UDiv(a, b)
        if op == "%":
            return z.URem(a, b)
        if op == "<<":
            return a << b
        if op == ">>":
            return z.LShR(a, b)
        if op == "&":
            return a & b
        if op == "|":
            return a | b
        if op == "^":
            return a ^ b
        if op == "<":
            return z.If(z.ULT(a, b), one, zero)
        if op == ">":
            return z.If(z.UGT(a, b), one, zero)
        if op == "<=":
            return z.If(z.ULE(a, b), one, zero)
        if op == ">=":
            return z.If(z.UGE(a, b), one, zero)
        if op == "==":
            return z.If(a == b, one, zero)
        if op == "!=":
            return z.If(a != b, one, zero)
        if op == "&&":
            return z.If(z.And(a != 0, b != 0), one, zero)
        if op == "||":
            return z.If(z.Or(a != 0, b != 0), one, zero)
        raise _ParseError(f"оператор {op!r} не поддержан")


def _var_to_asm_input(name: str) -> Optional[tuple[str, int]]:
    """Имя версионной переменной -> ('reg', N) / ('carry', 32) / None."""
    m = _VAR_REG_RE.match(name)
    if m:
        return ("reg", int(m.group(1)))
    if _VAR_CARRY_RE.match(name):
        return ("carry", _CARRY_REG)
    m = re.match(r"^r(\d+)$", name)
    if m:
        return ("reg", int(m.group(1)))
    if name == "carry":
        return ("carry", _CARRY_REG)
    return None


def _def_use(mnemonic: str, ops: list[str]) -> tuple[set[int], set[int]]:
    """Локальная def/use таблица пилота (регистры + 32 = флаг C)."""
    def regs(tokens):
        return {r for r in (_reg(t) for t in tokens) if r is not None}

    mn = mnemonic
    if mn in ("ldi", "ser"):
        return regs(ops[:1]), set()
    if mn == "clr":
        return regs(ops[:1]), set()  # clr = eor rd,rd: C не трогает
    if mn in ("inc", "dec", "swap"):
        return regs(ops[:1]), regs(ops[:1])  # C не трогают
    if mn in ("neg", "com", "lsl", "lsr", "asr"):
        return regs(ops[:1]) | {_CARRY_REG}, regs(ops[:1])
    if mn in ("rol", "ror"):
        return regs(ops[:1]) | {_CARRY_REG}, regs(ops[:1]) | {_CARRY_REG}
    if mn == "mov":
        return regs(ops[:1]), regs(ops[1:2])
    if mn in ("and", "or", "eor", "andi", "ori", "eori", "sbr", "cbr"):
        return regs(ops[:1]), regs(ops[:2])
    if mn in ("add", "sub", "subi"):
        return regs(ops[:1]) | {_CARRY_REG}, regs(ops[:2])
    if mn in ("adc", "sbc", "sbci", "cpc"):
        return regs(ops[:1]) | {_CARRY_REG}, regs(ops[:2]) | {_CARRY_REG}
    if mn == "cp":
        return {_CARRY_REG}, regs(ops[:2])
    if mn == "cpi":
        return {_CARRY_REG}, regs(ops[:1])
    if mn == "tst":
        return set(), regs(ops[:1])
    if mn in ("sec", "clc"):
        return {_CARRY_REG}, set()
    if mn == "movw":
        pair = regs(ops[:2])
        first = sorted(pair)[:1]
        dst = {first[0], first[0] + 1} if first else set()
        return dst, pair
    return set(), set()


def _operands_of(rec: dict[str, Any]) -> list[str]:
    return [str(o) for o in rec.get("operands", []) or []]


def _block_qualifies(rec: dict[str, Any]) -> bool:
    if str(rec.get("mnemonic", "")).lower() not in _SUPPORTED:
        return False
    for line in rec.get("cpp", []) or []:
        text = str(line).strip()
        if not text or text.startswith("/*"):
            continue
        if "TODO" in text or "{" in text or "}" in text:
            return False
        if not _ASSIGN_RE.match(text):
            return False
    return True


_TARGET_TOKEN_RE = re.compile(r"(?:loc_|L_|0x)([0-9A-Fa-f]+)")
_BRANCHY = frozenset({
    "rjmp", "jmp", "rcall", "call", "ret", "reti", "ijmp", "eijmp", "icall", "eicall",
    "breq", "brne", "brzs", "brzc", "brlo", "brsh", "brcs", "brcc", "brmi", "brpl",
    "brvs", "brvc", "brlt", "brge", "brhs", "brhc", "brts", "brtc", "brbs", "brbc",
})


def _internal_targets(records: list[dict[str, Any]], program: Any = None,
                      entry: Optional[int] = None) -> set[int]:
    """Адреса-метки внутри функции (цели ветвлений из её же инструкций).

    Из сайдкара цели видны частично (структурирующие ветви поглощены
    конструкциями и в emit_one не попадают), поэтому при наличии программы
    цели берутся из её records.target."""
    addrs = {int(r.get("address", 0)) for r in records}
    targets: set[int] = set()
    if program is not None and entry is not None:
        fn = (getattr(program, "functions", None) or {}).get(entry)
        prog_records = getattr(program, "records", None) or {}
        for address in getattr(fn, "addresses", ()) or ():
            rec = prog_records.get(address) or {}
            raw = rec.get("target")
            if raw is None:
                continue
            try:
                value = int(str(raw), 0)
            except (TypeError, ValueError):
                continue
            if value in addrs:
                targets.add(value)
    for rec in records:
        if str(rec.get("mnemonic", "")).lower() not in _BRANCHY:
            continue
        for op in _operands_of(rec):
            m = _TARGET_TOKEN_RE.search(str(op))
            if m:
                try:
                    value = int(m.group(1), 16)
                except ValueError:
                    continue
                if value in addrs:
                    targets.add(value)
    return targets


_JOIN_READ_RE = re.compile(r"\bj_0x[0-9A-Fa-f]+_(?:r\d+|C)\b")


def _reads_join_var(rec: dict[str, Any]) -> bool:
    """Читает ли инструкция join-переменную (копии на рёбрах в сайдкаре нет)."""
    for line in rec.get("cpp", []) or []:
        text = str(line)
        m = _ASSIGN_RE.match(text.strip())
        expr = m.group(2) if m else text
        if _JOIN_READ_RE.search(expr):
            return True
    return False


def _segment_blocks(sidecar: dict[int, list[dict[str, Any]]],
                    program: Any = None) -> list[tuple[int, list[dict[str, Any]]]]:
    blocks: list[tuple[int, list[dict[str, Any]]]] = []
    for entry in sorted(sidecar or {}):
        ordered = sorted(sidecar.get(entry) or [], key=lambda r: int(r.get("address", 0)))
        targets = _internal_targets(ordered, program, entry)
        current: list[dict[str, Any]] = []
        for rec in ordered:
            # Метка = стык рёбер: renamer-копии на рёбрах в emit_one не входят,
            # поэтому блок через метку не эквивалентен по одним строкам — режем.
            # Чтение join-переменной — тоже старт нового блока (её значение
            # задают копии предшественников, отсутствующие в сайдкаре).
            if current and (int(rec.get("address", 0)) in targets or _reads_join_var(rec)):
                blocks.append((entry, current))
                current = []
            if _block_qualifies(rec):
                current.append(rec)
            else:
                if current:
                    blocks.append((entry, current))
                    current = []
        if current:
            blocks.append((entry, current))
    return blocks


def _check_block(entry: int, records: list[dict[str, Any]], timeout_ms: int) -> BlockResult:
    start = int(records[0]["address"])
    end = int(records[-1]["address"])
    names = [f"{r['mnemonic']} {' '.join(_operands_of(r))}".strip() for r in records]
    result = BlockResult(entry=entry, start=start, end=end, instructions=names)
    if z3 is None:
        result.reason = "z3 не установлен (опциональная зависимость)"
        return result

    # --- символьные входы ASM
    written: set[int] = set()
    live_in_regs: set[int] = set()
    carry_read = False
    last_def: dict[int, int] = {}
    last_carry_def: Optional[int] = None
    for rec in records:
        mn = str(rec["mnemonic"]).lower()
        ops = _operands_of(rec)
        defs, uses = _def_use(mn, ops)
        # rol/ror читают C, neg/com/lsl/lsr/asr его пишут — уже в таблице выше
        for u in uses:
            if u == _CARRY_REG:
                if _CARRY_REG not in written:
                    carry_read = True
            elif u not in written:
                live_in_regs.add(u)
        for d in defs:
            written.add(d)
            if d == _CARRY_REG:
                last_carry_def = int(rec["address"])
            else:
                last_def[d] = int(rec["address"])

    solver = z3.Solver()
    solver.set("timeout", int(timeout_ms))
    asm_inputs: dict[int, Any] = {r: z3.BitVec(f"r{r}", 8) for r in sorted(live_in_regs)}
    carry_in = z3.BitVec("C_in", 8)
    if carry_read:
        solver.add(z3.ULT(carry_in, 2))  # флаг переноса — бит, не байт
    preconditions = [f"r{r} — символьный вход блока" for r in sorted(live_in_regs)]
    if carry_read:
        preconditions.append("C_in — символьный вход блока (флаг переноса на входе)")

    # --- ASM прогон
    asm_regs: dict[int, Any] = dict(asm_inputs)
    asm_carry = carry_in
    for rec in records:
        mn = str(rec["mnemonic"]).lower()
        ops = _operands_of(rec)
        for r in _def_use(mn, ops)[1]:
            if r != _CARRY_REG and r not in asm_regs:
                asm_regs[r] = z3.BitVec(f"r{r}", 8)
        updates, asm_carry = _asm_step(mn, ops, asm_regs, asm_carry, z3)
        asm_regs.update(updates)

    # --- кандидатный прогон по строкам сайдкара
    env: dict[str, Any] = {}
    created_inputs: dict[str, Any] = {}

    def make_input(var_name: str) -> Any:
        mapped = _var_to_asm_input(var_name)
        if mapped is None:
            raise _ParseError(f"переменная {var_name!r} не отображается на вход ASM")
        kind, number = mapped
        if kind == "carry":
            solver.add(z3.ULT(carry_in, 2))
            return z3.ZeroExt(8, carry_in)
        if number not in asm_inputs:
            asm_inputs[number] = z3.BitVec(f"r{number}", 8)
            preconditions.append(f"r{number} — символьный вход блока (кандидат)")
        return z3.ZeroExt(8, asm_inputs[number])

    try:
        for rec in records:
            for line in rec.get("cpp", []) or []:
                text = str(line).strip()
                if not text or text.startswith("/*"):
                    continue
                m = _ASSIGN_RE.match(text)
                if not m:
                    raise _ParseError(f"строка не присваивание: {text!r}")
                lhs, expr = m.group(1), m.group(2)
                parser = _ExprParser(_tokenize(expr), env, z3, make_input)
                env[lhs] = parser.parse()
    except _ParseError as exc:
        result.reason = f"кандидат не разобран: {exc}"
        result.preconditions = preconditions
        return result

    # --- выходы
    diffs = []
    checked: list[str] = []
    for reg_no, def_addr in sorted(last_def.items()):
        if reg_no not in asm_regs:
            continue
        cand_name = f"v_0x{def_addr:04X}_r{reg_no}"
        if cand_name not in env:
            plain = f"r{reg_no}"
            if plain in env:
                cand_name = plain
            else:
                result.reason = (f"нет кандидатного определения r{reg_no} "
                                 f"от 0x{def_addr:04X}")
                result.preconditions = preconditions
                return result
        checked.append(f"r{reg_no}")
        diffs.append(z3.Extract(7, 0, env[cand_name]) != asm_regs[reg_no])
    if last_carry_def is not None:
        cand_name = f"v_0x{last_carry_def:04X}_C"
        if cand_name in env:
            checked.append("C")
            diffs.append(env[cand_name] != z3.ZeroExt(8, asm_carry))
        else:
            preconditions.append(
                "C не сверялся: присваивание флага мёртвое/отсутствует в кандидате")
    result.outputs_checked = checked
    result.preconditions = preconditions + [
        "флаги, кроме C, лифтером не моделируются и не сверяются"]
    if not diffs:
        result.reason = ("нет проверяемых выходов (флаг C мёртв в кандидате: "
                         "присваивание подавлено, ветвление идёт по образцу)")
        return result

    solver.add(z3.Or(diffs) if len(diffs) > 1 else diffs[0])
    verdict = solver.check()
    if verdict == z3.sat:
        model = solver.model()
        cex: dict[str, int] = {}
        for r, var in sorted(asm_inputs.items()):
            val = model.eval(var, model_completion=True)
            try:
                cex[f"r{r}"] = val.as_long()
            except Exception:
                cex[f"r{r}"] = -1
        if carry_read:
            val = model.eval(carry_in, model_completion=True)
            try:
                cex["C"] = val.as_long()
            except Exception:
                cex["C"] = -1
        result.status = STATUS_REFUTED
        result.counterexample = cex
        result.reason = "найден вход, где кандидат расходится с ASM"
    elif verdict == z3.unsat:
        result.status = STATUS_PROVEN
        result.reason = "выходы совпадают для всех символьных входов"
    else:
        result.reason = f"солвер не решил за {timeout_ms} мс (unknown)"
    return result


# --- CBMC: харнессы блоков и запуск при наличии бинаря -------------------------

def _c_asm_statements(records: list[dict[str, Any]]) -> list[str]:
    """C-модель ASM-блока (переменные a_rN/a_C, временные _w/_c/_sw)."""
    out: list[str] = []

    def reg_name(i, ops):
        r = _reg(ops[i]) if len(ops) > i else None
        if r is None:
            raise _ParseError(f"нет регистра в операнде {i}")
        return f"a_r{r}"

    def imm_of(i, ops):
        v = _imm(ops[i]) if len(ops) > i else None
        if v is None:
            raise _ParseError(f"нет непосредственного операнда {i}")
        return v & 0xFF

    for rec in records:
        mn = str(rec["mnemonic"]).lower()
        ops = _operands_of(rec)
        if mn == "nop":
            continue
        if mn == "ldi":
            out.append(f"a_r{_reg(ops[0])} = 0x{imm_of(1, ops):02X}u;")
        elif mn == "mov":
            out.append(f"{reg_name(0, ops)} = {reg_name(1, ops)};")
        elif mn == "clr":
            out.append(f"{reg_name(0, ops)} = 0u;")
        elif mn == "ser":
            out.append(f"{reg_name(0, ops)} = 0xFFu;")
        elif mn == "sec":
            out.append("a_C = 1u;")
        elif mn == "clc":
            out.append("a_C = 0u;")
        elif mn in ("inc", "dec"):
            sign = "+" if mn == "inc" else "-"
            out.append(f"{reg_name(0, ops)} = (uint8_t)({reg_name(0, ops)} {sign} 1u);")
        elif mn == "neg":
            d = reg_name(0, ops)
            out += [f"_w = {d};", f"{d} = (uint8_t)(0u - _w);", f"a_C = (_w != 0u);"]
        elif mn == "com":
            d = reg_name(0, ops)
            out += [f"{d} = (uint8_t)~{d};", "a_C = 1u;"]
        elif mn == "swap":
            d = reg_name(0, ops)
            out.append(f"_w = {d};")
            out.append(f"{d} = (uint8_t)((_w << 4) | (_w >> 4));")
        elif mn in ("lsl", "lsr", "asr", "rol", "ror"):
            d = reg_name(0, ops)
            if mn == "lsl":
                out += [f"_w = {d};", "a_C = ((_w >> 7) & 1u);", f"{d} = (uint8_t)(_w << 1);"]
            elif mn == "lsr":
                out += [f"_w = {d};", "a_C = (_w & 1u);", f"{d} = (uint8_t)(_w >> 1);"]
            elif mn == "asr":
                out += [f"_sw = (int8_t){d};", "a_C = ((unsigned)_sw & 1u);",
                        f"{d} = (uint8_t)(_sw >> 1);"]
            elif mn == "rol":
                out += [f"_w = {d};", "_c = a_C;", "a_C = ((_w >> 7) & 1u);",
                        f"{d} = (uint8_t)((_w << 1) | _c);"]
            else:
                out += [f"_w = {d};", "_c = a_C;", "a_C = (_w & 1u);",
                        f"{d} = (uint8_t)((_w >> 1) | (_c << 7));"]
        elif mn == "tst":
            continue
        elif mn == "cp":
            out.append(f"a_C = ({reg_name(0, ops)} < {reg_name(1, ops)});")
        elif mn == "cpi":
            out.append(f"a_C = ({reg_name(0, ops)} < 0x{imm_of(1, ops):02X}u);")
        elif mn == "cpc":
            out.append(f"_w = (unsigned){reg_name(1, ops)} + a_C;")
            out.append(f"a_C = ((unsigned){reg_name(0, ops)} < _w);")
        elif mn in ("add", "adc", "sub", "sbc", "and", "or", "eor",
                    "andi", "ori", "eori", "subi", "sbci", "sbr", "cbr"):
            d = reg_name(0, ops)
            chained = mn in ("adc", "sbc", "sbci")
            out.append("_c = a_C;" if chained else "_c = 0u;")
            if mn in ("add", "adc", "sub", "sbc", "and", "or", "eor"):
                s = reg_name(1, ops)
            else:
                k = imm_of(1, ops)
                if mn == "cbr":
                    k = (~k) & 0xFF
                s = f"0x{k:02X}u"
            if mn in ("add", "adc"):
                out.append(f"_w = (unsigned){d} + (unsigned)({s}) + _c;")
                out.append(f"{d} = (uint8_t)_w;")
                out.append("a_C = (_w > 0xFFu);")
            elif mn in ("sub", "sbc", "subi", "sbci"):
                out.append(f"_w = (unsigned)({s}) + _c;")
                out.append(f"a_C = ((unsigned){d} < _w);")
                out.append(f"{d} = (uint8_t)({d} - ({s}) - _c);")
            elif mn in ("and", "andi", "sbr", "cbr"):
                out.append(f"{d} = (uint8_t)({d} & ({s}));")
            elif mn in ("or", "ori"):
                out.append(f"{d} = (uint8_t)({d} | ({s}));")
            else:
                out.append(f"{d} = (uint8_t)({d} ^ ({s}));")
        else:
            raise _ParseError(f"CBMC-модель не поддерживает {mn}")
    return out


def _block_io_maps(records: list[dict[str, Any]]):
    """(live-in регистры, читается ли C, последние определения, посл. определение C)."""
    written: set[int] = set()
    live_in: set[int] = set()
    carry_read = False
    last_def: dict[int, int] = {}
    last_carry: Optional[int] = None
    for rec in records:
        mn = str(rec["mnemonic"]).lower()
        defs, uses = _def_use(mn, _operands_of(rec))
        for u in uses:
            if u == _CARRY_REG:
                if _CARRY_REG not in written:
                    carry_read = True
            elif u not in written:
                live_in.add(u)
        for d in defs:
            written.add(d)
            if d == _CARRY_REG:
                last_carry = int(rec["address"])
            else:
                last_def[d] = int(rec["address"])
    return live_in, carry_read, last_def, last_carry


def generate_cbmc_harness(entry: int, records: list[dict[str, Any]]) -> str:
    """C-харнесс блока: кандидатные строки сайдкара + C-модель ASM + assert'ы."""
    live_in, carry_read, last_def, last_carry = _block_io_maps(records)
    lhs_names: list[str] = []
    defined: set[str] = set()
    input_vars: list[str] = []
    cand_lines: list[str] = []
    ident_re = re.compile(r"[A-Za-z_]\w*")
    casts = set(_CAST_TYPES)
    for rec in records:
        for line in rec.get("cpp", []) or []:
            text = str(line).strip()
            if not text or text.startswith("/*"):
                continue
            m = _ASSIGN_RE.match(text)
            if not m:
                raise _ParseError(f"строка кандидата не присваивание: {text!r}")
            lhs, expr = m.group(1), m.group(2)
            expr_no_lits = re.sub(
                r"(?<![A-Za-z_0-9])0[xX][0-9A-Fa-f]+|(?<![A-Za-z_0-9])\d+\b", " ", expr)
            for name in ident_re.findall(expr_no_lits):
                if name not in casts and name not in defined and name not in input_vars:
                    input_vars.append(name)
            if lhs not in lhs_names:
                lhs_names.append(lhs)
            if lhs not in input_vars:
                defined.add(lhs)
            cand_lines.append(text)
    lines = [
        "/* CBMC-харнесс блока (S3): кандидат = строки сайдкара лифтера,",
        "   ожидание = C-модель ASM из ISA. Входы — nondet. */",
        "#include <stdint.h>",
        "extern uint8_t nondet_u8(void);",
        "int main(void) {",
        "  unsigned _w = 0u; unsigned _c = 0u; int _sw = 0;",
    ]
    for r in sorted(live_in):
        lines.append(f"  uint8_t a_r{r} = nondet_u8();")
    lines.append("  uint8_t a_C = (uint8_t)(nondet_u8() & 1u);")
    all_vars = list(dict.fromkeys(lhs_names + input_vars))
    for name in all_vars:
        if name not in ("_w", "_c", "_sw"):
            lines.append(f"  uint8_t {name} = 0u;")
    for name in input_vars:
        mapped = _var_to_asm_input(name)
        if mapped is None:
            raise _ParseError(f"переменная кандидата {name!r} не отображается на вход ASM")
        kind, number = mapped
        init = "a_C" if kind == "carry" else f"a_r{number}"
        if f"a_r{number}" not in "\n".join(lines) and kind == "reg" and number not in live_in:
            lines.append(f"  uint8_t a_r{number} = nondet_u8();")
        lines.append(f"  {name} = {init};")
    lines += [f"  {ln}" for ln in cand_lines]
    lines += [f"  {ln}" for ln in _c_asm_statements(records)]
    for reg_no, def_addr in sorted(last_def.items()):
        cand = f"v_0x{def_addr:04X}_r{reg_no}"
        if cand not in all_vars:
            cand = f"r{reg_no}" if f"r{reg_no}" in all_vars else None
        if cand is not None:
            lines.append(
                f'  __CPROVER_assert((unsigned){cand} == (unsigned)a_r{reg_no}, "r{reg_no}");')
    if last_carry is not None:
        cand = f"v_0x{last_carry:04X}_C"
        if cand in all_vars:
            lines.append(f'  __CPROVER_assert((unsigned){cand} == (unsigned)a_C, "C");')
    lines.append("  return 0;")
    lines.append("}")
    return "\n".join(lines) + "\n"


def run_cbmc_blocks(sidecar: dict[int, list[dict[str, Any]]], program: Any = None,
                    *, timeout_s: int = 30) -> dict[str, Any]:
    """CBMC по блокам: нет бинаря — UNKNOWN с подсчитанными харнессами."""
    import subprocess
    import tempfile
    from pathlib import Path as _Path

    blocks = _segment_blocks(sidecar, program)
    cbmc_path = shutil.which("cbmc")
    results: list[dict[str, Any]] = []
    harnesses = 0
    if cbmc_path is None:
        for entry, records in blocks:
            try:
                generate_cbmc_harness(entry, records)
                harnesses += 1
                reason = "cbmc не найден в PATH; харнесс сгенерирован, проверка не запускалась"
            except _ParseError as exc:
                reason = f"харнесс не сгенерирован: {exc}"
            results.append({
                "entry": f"0x{entry:04X}", "start": f"0x{int(records[0]['address']):04X}",
                "status": "UNKNOWN", "reason": reason,
            })
        return {"available": False, "status": "UNKNOWN",
                "reason": "cbmc не найден в PATH (харнессы генерируются офлайн)",
                "harnesses": harnesses, "blocks": results}
    for entry, records in blocks:
        item = {"entry": f"0x{entry:04X}",
                "start": f"0x{int(records[0]['address']):04X}", "status": "UNKNOWN"}
        try:
            harness = generate_cbmc_harness(entry, records)
        except _ParseError as exc:
            item["reason"] = f"харнесс не сгенерирован: {exc}"
            results.append(item)
            continue
        harnesses += 1
        try:
            with tempfile.TemporaryDirectory() as tmp:
                path = _Path(tmp) / "block.c"
                path.write_text(harness, encoding="utf-8")
                proc = subprocess.run(
                    [cbmc_path, str(path), "--function", "main"],
                    capture_output=True, text=True, timeout=timeout_s)
            output = (proc.stdout or "") + (proc.stderr or "")
            if "VERIFICATION SUCCESSFUL" in output:
                item.update(status="CBMC_PROVEN", reason="CBMC: VERIFICATION SUCCESSFUL")
            elif "VERIFICATION FAILED" in output:
                item.update(status="CBMC_FAILED", reason="CBMC: VERIFICATION FAILED (контрпример в выводе cbmc)")
            else:
                item["reason"] = f"cbmc завершился без вердикта (rc={proc.returncode})"
        except subprocess.TimeoutExpired:
            item["reason"] = f"cbmc не уложился в {timeout_s} с"
        except Exception as exc:  # запуск cbmc не должен ронять отчёт
            item["reason"] = f"cbmc не запустился: {exc}"
        results.append(item)
    statuses = [r["status"] for r in results]
    if results and all(s == "CBMC_PROVEN" for s in statuses):
        overall = "CBMC_PROVEN"
    elif any(s == "CBMC_FAILED" for s in statuses):
        overall = "CBMC_FAILED"
    else:
        overall = "UNKNOWN"
    return {"available": True, "status": overall, "harnesses": harnesses, "blocks": results}


def check_blocks(sidecar: dict[int, list[dict[str, Any]]],
                 *, timeout_ms: int = 5000, program: Any = None,
                 run_cbmc: bool = True) -> BlockEquivalenceReport:
    """Эквивалентность блоков по сайдкару строгого лифтинга.

    `program` (IRProgram) нужен для точной сегментации по меткам: из одного
    сайдкара цели структурирующих ветвей не восстановить. CBMC-сторона:
    харнессы генерируются всегда, запускаются при наличии бинаря."""
    report = BlockEquivalenceReport(z3_available=z3 is not None, cbmc=cbmc_status())
    if not sidecar:
        return report
    for entry, records in _segment_blocks(sidecar, program):
        report.blocks.append(_check_block(entry, records, timeout_ms))
    report.cbmc = run_cbmc_blocks(sidecar, program) if run_cbmc else cbmc_status()
    return report
