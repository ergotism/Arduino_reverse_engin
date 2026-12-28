# core/system_monitor.py
"""Системный монитор: снимки и история состояния отладочной сессии (R5).

Монитор не симулирует железо — он показывает то, что реально знает
хост-исполнитель: PC, функцию, регистры, SREG по флагам, SP, глубину
стека, покрытие и (если заданы адреса) байты памяти/SFR data-space.
Каждый снимок индексируется номером шага сессии, поэтому diff между
снимками — это «что изменилось за N инструкций», а не обещание тайминга.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from core.debugger import AvrDebugger


@dataclass
class MonitorSnapshot:
    index: int
    step: int
    pc: str
    function: str
    sreg: str
    flags: dict[str, int]
    sp: str
    registers: dict[str, int]
    stack_depth: int
    memory: dict[str, int] = field(default_factory=dict)
    data: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "index": self.index, "step": self.step, "pc": self.pc,
            "function": self.function, "sreg": self.sreg, "flags": dict(self.flags),
            "sp": self.sp, "registers": dict(self.registers),
            "stack_depth": self.stack_depth, "memory": dict(self.memory),
            "data": self.data,
        }


class SystemMonitor:
    """История снимков поверх `AvrDebugger`."""

    def __init__(self, debugger: AvrDebugger, *, watch_memory: tuple[int, ...] = ()):
        self.debugger = debugger
        self.watch_memory = tuple(watch_memory)
        self.history: list[MonitorSnapshot] = []
        self.snapshot()

    def snapshot(self, *, data: dict[str, Any] | None = None) -> MonitorSnapshot:
        snap = self.debugger.snapshot()
        raw = self.debugger.state
        memory = {f"0x{address:04X}": raw.data.read(address) for address in self.watch_memory}
        record = MonitorSnapshot(
            index=len(self.history),
            step=int(snap["steps"]),
            pc=str(snap["pc"]),
            function=str(snap["function"]),
            sreg=str(snap["sreg"]),
            flags=dict(snap["flags"]),
            sp=str(snap["sp"]),
            registers=dict(snap["registers"]),
            stack_depth=len(snap["call_stack"]),
            memory=memory,
            data=dict(data or {}),
        )
        self.history.append(record)
        return record

    def latest(self) -> MonitorSnapshot | None:
        return self.history[-1] if self.history else None

    def diff(self, older: MonitorSnapshot, newer: MonitorSnapshot) -> dict[str, Any]:
        """Изменения между двумя снимками (регистры, флаги, память, PC/SP)."""
        changed_regs = {
            name: {"from": older.registers.get(name), "to": newer.registers.get(name)}
            for name in older.registers
            if older.registers.get(name) != newer.registers.get(name)
        }
        changed_flags = {
            name: {"from": older.flags.get(name), "to": newer.flags.get(name)}
            for name in older.flags
            if older.flags.get(name) != newer.flags.get(name)
        }
        changed_memory = {
            addr: {"from": older.memory.get(addr), "to": newer.memory.get(addr)}
            for addr in older.memory
            if older.memory.get(addr) != newer.memory.get(addr)
        }
        return {
            "from_index": older.index, "to_index": newer.index,
            "steps_delta": newer.step - older.step,
            "pc": {"from": older.pc, "to": newer.pc},
            "function": {"from": older.function, "to": newer.function},
            "sp": {"from": older.sp, "to": newer.sp},
            "stack_depth": {"from": older.stack_depth, "to": newer.stack_depth},
            "registers": changed_regs,
            "flags": changed_flags,
            "memory": changed_memory,
        }

    def diff_latest(self) -> dict[str, Any] | None:
        if len(self.history) < 2:
            return None
        return self.diff(self.history[-2], self.history[-1])

    def render_text(self, snapshot: MonitorSnapshot | None = None) -> str:
        snap = snapshot or self.latest()
        if snap is None:
            return "Монитор: снимков нет\n"
        flags = " ".join(f"{name}={value}" for name, value in snap.flags.items())
        lines = [
            f"Монитор #{snap.index} (шаг {snap.step}): PC={snap.pc} {snap.function}",
            f"  SREG={snap.sreg} [{flags}]  SP={snap.sp}  стек={snap.stack_depth}",
            "  Регистры: " + " ".join(f"{name}={value:02X}" for name, value in snap.registers.items()),
        ]
        if snap.memory:
            lines.append("  Память: " + " ".join(
                f"{addr}={value:02X}" for addr, value in snap.memory.items()))
        return "\n".join(lines) + "\n"

    def subscribe_step(self) -> MonitorSnapshot:
        """Один шаг отладчика + снимок монитора (удобно GUI-кнопке Step)."""
        self.debugger.step()
        return self.snapshot()
