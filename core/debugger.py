# core/debugger.py
"""Хост-отладчик AVR поверх существующего подмножества исполнителя (R5).

Это не cycle-accurate симулятор железа и не эмулятор периферии: шаг —
семантика `avr_executor` для заявленного подмножества инструкций
(`SUPPORTED_INSTRUCTION_FORMS`). Неподдержанная инструкция **останавливает**
отладку с явной причиной `unsupported_instruction` — тихо пропустить её
и продолжить нельзя (иначе покрытие и состояние лгут).

Возможности: breakpoints по адресу/функции, step-into / step-over /
step-out, continue до breakpoint или лимита шагов, стек вызовов из
фактических переходов `call`/`ret`, watch регистров и памяти, журнал
исполненных PC и покрытие инструкций/ветвей внутри выбранной функции.
Qt-независимое ядро: GUI-док только отображает его состояние.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Mapping, Optional

from core.analysis.avr_executor import AVRExecutionState
from core.analysis.ir_program import IRProgram

STOP_STEP = "step"
STOP_BREAKPOINT = "breakpoint"
STOP_STEP_OVER = "step_over"
STOP_STEP_OUT = "step_out"
STOP_STEP_LIMIT = "step_limit"
STOP_UNSUPPORTED = "unsupported_instruction"
STOP_MISSING = "missing_instruction"
STOP_FINISHED = "finished"

_FLAG_BITS = {"C": 0, "Z": 1, "N": 2, "V": 3, "S": 4, "H": 5, "T": 6, "I": 7}
_CALL_MNEMS = frozenset({"rcall", "call", "icall", "eicall"})
_RETURN_MNEMS = frozenset({"ret", "reti"})
_BRANCH_MNEMS = frozenset({
    "brbs", "brbc", "breq", "brne", "brcs", "brcc", "brlo", "brsh", "brmi", "brpl",
    "brvs", "brvc", "brlt", "brge", "brhs", "brhc", "sbrc", "sbrs", "sbic", "sbis", "cpse",
})


def _hex(address: int) -> str:
    return f"0x{address:04X}"


@dataclass
class Breakpoint:
    address: int
    enabled: bool = True
    temporary: bool = False
    hit_count: int = 0

    @property
    def address_hex(self) -> str:
        return _hex(self.address)


@dataclass
class DebugStop:
    reason: str
    pc: int
    detail: str = ""
    function: str = ""

    @property
    def pc_hex(self) -> str:
        return _hex(self.pc)

    def to_dict(self) -> dict[str, Any]:
        return {"reason": self.reason, "pc": self.pc_hex, "detail": self.detail,
                "function": self.function}


@dataclass
class AvrDebugger:
    """Отладочная сессия над IR-программой и состоянием avr_executor."""

    program: IRProgram
    state: AVRExecutionState = field(default=None)  # type: ignore[assignment]
    start_entry: Optional[int] = None
    breakpoints: dict[int, Breakpoint] = field(default_factory=dict)
    call_stack: list[dict[str, Any]] = field(default_factory=list)
    executed_pcs: list[int] = field(default_factory=list)
    branch_outcomes: dict[int, set[str]] = field(default_factory=dict)
    step_count: int = 0
    watch_registers: set[int] = field(default_factory=set)
    last_stop: Optional[DebugStop] = None
    _depth_at_run: int = 0

    def __post_init__(self) -> None:
        if self.state is None:
            entry = self.start_entry if self.start_entry is not None else self.program.reset_address
            self.state = AVRExecutionState(
                pc=entry,
                flash=self.program.flash,
                pc_word_bits=14 if self.program.mcu_type != "atmega2560" else 16,
                trace_enabled=False,
            )
            self.start_entry = entry
        if not self.call_stack:
            self.call_stack = [self._frame(self.state.pc, None)]

    # -- кадры и текущая функция --------------------------------------------
    def _function_at(self, pc: int) -> Optional[Any]:
        for entry, function in self.program.functions.items():
            if pc in function.addresses:
                return function
        return None

    def _frame(self, pc: int, call_site: Optional[int]) -> dict[str, Any]:
        function = self._function_at(pc)
        return {
            "function": function.name if function else f"sub_{pc:04X}",
            "entry": _hex(function.entry) if function else _hex(pc),
            "pc": _hex(pc),
            "call_site": _hex(call_site) if call_site is not None else None,
        }

    def current_function_name(self) -> str:
        function = self._function_at(self.state.pc)
        return function.name if function else f"sub_{self.state.pc:04X}"

    @property
    def pc(self) -> int:
        return self.state.pc

    # -- breakpoints -----------------------------------------------------------
    def set_breakpoint(self, address: int, *, enabled: bool = True, temporary: bool = False) -> Breakpoint:
        bp = Breakpoint(address=int(address), enabled=enabled, temporary=temporary)
        self.breakpoints[bp.address] = bp
        return bp

    def set_function_breakpoint(self, entry: int) -> Breakpoint:
        return self.set_breakpoint(entry)

    def clear_breakpoint(self, address: int) -> bool:
        return self.breakpoints.pop(int(address), None) is not None

    def toggle_breakpoint(self, address: int) -> Breakpoint:
        existing = self.breakpoints.get(int(address))
        if existing is None:
            return self.set_breakpoint(int(address))
        existing.enabled = not existing.enabled
        return existing

    def _breakpoint_at(self, pc: int) -> Optional[Breakpoint]:
        bp = self.breakpoints.get(pc)
        return bp if bp is not None and bp.enabled else None

    # -- один шаг ----------------------------------------------------------------
    def _step_once(self) -> DebugStop:
        record = self.program.records.get(self.state.pc)
        if record is None:
            stop = DebugStop(STOP_MISSING, self.state.pc,
                             detail=f"Нет инструкции IR по адресу {_hex(self.state.pc)}")
            self.last_stop = stop
            return stop
        before_pc = self.state.pc
        mnemonic = str(record.get("mnemonic", "")).lower()
        try:
            self.state.step(record)
        except (NotImplementedError, ValueError, RuntimeError, KeyError, IndexError) as exc:
            stop = DebugStop(STOP_UNSUPPORTED, before_pc,
                             detail=f"{mnemonic}: {exc}", function=self.current_function_name())
            self.last_stop = stop
            return stop
        self.step_count += 1
        self.executed_pcs.append(before_pc)
        if mnemonic in _BRANCH_MNEMS:
            outcome = "taken" if self.state.pc != before_pc + int(record.get("size_bytes") or 2) else "not-taken"
            self.branch_outcomes.setdefault(before_pc, set()).add(outcome)
        if mnemonic in _CALL_MNEMS:
            self.call_stack.append(self._frame(self.state.pc, before_pc))
        elif mnemonic in _RETURN_MNEMS and len(self.call_stack) > 1:
            self.call_stack.pop()
        stop = DebugStop(STOP_STEP, self.state.pc, function=self.current_function_name())
        self.last_stop = stop
        return stop

    def step(self) -> DebugStop:
        """Шаг с входом в вызываемые функции (step-into)."""
        return self._step_once()

    def step_over(self) -> DebugStop:
        """Шаг через вызов: call/rcall выполняется до return-site."""
        record = self.program.records.get(self.state.pc)
        if record is None or str(record.get("mnemonic", "")).lower() not in _CALL_MNEMS:
            return self._step_once()
        depth = len(self.call_stack)
        stop = self._step_once()
        while stop.reason == STOP_STEP and len(self.call_stack) > depth:
            stop = self._step_once()
        if stop.reason == STOP_STEP:
            stop = DebugStop(STOP_STEP_OVER, stop.pc, function=stop.function)
            self.last_stop = stop
        return stop

    def step_out(self) -> DebugStop:
        """Выполнить до выхода из текущей функции (ret в вызывающего)."""
        depth = len(self.call_stack)
        if depth <= 1:
            return self._finished("step_out в корневой функции не определён")
        stop = self._step_once()
        guard = 0
        while stop.reason == STOP_STEP and len(self.call_stack) >= depth and guard < 1_000_000:
            stop = self._step_once()
            guard += 1
        if stop.reason == STOP_STEP:
            stop = DebugStop(STOP_STEP_OUT, stop.pc, function=stop.function)
            self.last_stop = stop
        return stop

    def _finished(self, detail: str) -> DebugStop:
        stop = DebugStop(STOP_FINISHED, self.state.pc, detail=detail,
                         function=self.current_function_name())
        self.last_stop = stop
        return stop

    # -- продолжение ----------------------------------------------------------------
    def continue_run(self, *, max_steps: int = 100_000) -> DebugStop:
        """Выполнять до breakpoint (цели не проверяются до первого шага), лимита или отказа."""
        if max_steps <= 0:
            raise ValueError("max_steps must be positive")
        executed = 0
        stop: DebugStop | None = None
        while executed < max_steps:
            bp = self._breakpoint_at(self.state.pc)
            if bp is not None and executed > 0:
                bp.hit_count += 1
                if bp.temporary:
                    self.breakpoints.pop(bp.address, None)
                stop = DebugStop(STOP_BREAKPOINT, self.state.pc,
                                 detail=f"breakpoint {_hex(bp.address)} (hit #{bp.hit_count})",
                                 function=self.current_function_name())
                self.last_stop = stop
                return stop
            if self._breakpoint_at(self.state.pc) is not None and executed == 0:
                # Находимся ровно на breakpoint после предыдущего стопа: шаг вперёд.
                pass
            stop = self._step_once()
            executed += 1
            if stop.reason != STOP_STEP:
                return stop
        return DebugStop(STOP_STEP_LIMIT, self.state.pc,
                         detail=f"лимит {max_steps} инструкций (не циклы и не тайминг)",
                         function=self.current_function_name())

    # -- состояние, watch, покрытие ---------------------------------------------------
    def snapshot(self) -> dict[str, Any]:
        """Снимок для монитора: регистры, флаги SREG поимённо, SP/PC, стек."""
        flags = {name: (self.state.sreg >> bit) & 1 for name, bit in _FLAG_BITS.items()}
        return {
            "pc": _hex(self.state.pc),
            "function": self.current_function_name(),
            "registers": {f"r{i}": value for i, value in enumerate(self.state.registers)},
            "sreg": f"0x{self.state.sreg:02X}",
            "flags": flags,
            "sp": _hex(self.state.sp),
            "call_stack": [dict(frame) for frame in self.call_stack],
            "steps": self.step_count,
            "watched_registers": {
                f"r{i}": self.state.registers[i] for i in sorted(self.watch_registers)
            },
        }

    def watch(self, register: int) -> None:
        if not 0 <= register <= 31:
            raise ValueError("register must be r0..r31")
        self.watch_registers.add(register)

    def read_register(self, register: int) -> int:
        return self.state.registers[register]

    def write_register(self, register: int, value: int) -> None:
        if not 0 <= register <= 31 or not 0 <= value <= 0xFF:
            raise ValueError("register/value out of range")
        self.state.registers[register] = value

    def read_memory(self, address: int) -> int:
        return self.state.data.read(address)

    def write_memory(self, address: int, value: int) -> None:
        self.state.data.write(address, value)
        if address == 0x5F:
            self.state.sreg = value
        elif address == 0x5D:
            self.state.sp = (self.state.sp & 0xFF00) | value
        elif address == 0x5E:
            self.state.sp = (self.state.sp & 0x00FF) | (value << 8)

    def coverage(self, entry: Optional[int] = None) -> dict[str, Any]:
        """Покрытие инструкций/ветвей функции по фактически исполненным шагам.

        Покрыто ≠ доказано для всех входов: отчёт считает только то, что
        реально выполнялось в этой отладочной сессии.
        """
        target = entry if entry is not None else (self._function_at(self.state.pc).entry
                                                   if self._function_at(self.state.pc) else self.start_entry)
        function = self.program.functions.get(target or -1)
        if function is None:
            return {"entry": _hex(target or 0), "instructions_total": 0,
                    "instructions_executed": 0, "branches_total": 0, "branches_both_sides": 0}
        executed = {pc for pc in self.executed_pcs if pc in function.addresses}
        branch_addrs = [a for a in function.addresses
                        if str(self.program.records.get(a, {}).get("mnemonic", "")).lower() in _BRANCH_MNEMS]
        both = sum(1 for a in branch_addrs if self.branch_outcomes.get(a) == {"taken", "not-taken"})
        return {
            "entry": _hex(function.entry),
            "name": function.name,
            "instructions_total": len(function.addresses),
            "instructions_executed": len(executed),
            "executed_addresses": [_hex(a) for a in sorted(executed)],
            "branches_total": len(branch_addrs),
            "branches_seen": sum(1 for a in branch_addrs if a in self.branch_outcomes),
            "branches_both_sides": both,
            "note": "Покрытие одной сессии; не доказательство для всех входов.",
        }

    def trace_summary(self) -> dict[str, Any]:
        return {
            "steps": self.step_count,
            "unique_pcs": len(set(self.executed_pcs)),
            "scope_note": "Подмножество avr_executor; периферия и циклы не моделируются.",
            "supported_forms": "см. avr_executor.SUPPORTED_INSTRUCTION_FORMS",
        }
