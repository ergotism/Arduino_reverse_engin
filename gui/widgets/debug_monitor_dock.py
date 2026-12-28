"""Док «Отладчик и монитор»: оболочка GUI поверх core/debugger + core/system_monitor.

Логика (шаги, breakpoints, покрытие) полностью в Qt-независимом ядре;
виджет только отображает снимок монитора и вызывает кнопки. Подмножество
инструкций исполнителя честно видно в статусе: неподдержанная инструкция
останавливает сессию с причиной, а не пропускается молча.
"""
from __future__ import annotations

from typing import Optional

from PySide6.QtCore import Qt
from PySide6.QtWidgets import (
    QHBoxLayout, QLabel, QPlainTextEdit, QPushButton, QVBoxLayout, QWidget,
)

from core.analysis.ir_program import IRProgram
from core.debugger import AvrDebugger
from core.system_monitor import SystemMonitor

_WATCH_MEMORY = (0x23, 0x24, 0x25, 0x26, 0x27, 0x28, 0x29, 0x2A, 0x2B, 0x5D, 0x5E, 0x5F)


class DebugMonitorDockWidget(QWidget):
    """Панель отладки: step/continue, breakpoints, регистры и покрытие."""

    def __init__(self, parent: Optional[QWidget] = None, *, theme_name: str = "dark"):
        super().__init__(parent)
        self._theme = theme_name
        self._debugger: Optional[AvrDebugger] = None
        self._monitor: Optional[SystemMonitor] = None

        lay = QVBoxLayout(self)
        lay.setContentsMargins(6, 4, 6, 4)
        lay.setSpacing(4)

        self.lbl_status = QLabel("Отладчик: откройте ASM (нужна IR-программа) и нажмите «Сброс».")
        self.lbl_status.setWordWrap(True)
        lay.addWidget(self.lbl_status)

        btn_row = QHBoxLayout()
        self.btn_reset = QPushButton("⟲ Сброс")
        self.btn_reset.setToolTip("Новая сессия с reset-вектора (или выбранной функции)")
        self.btn_reset.clicked.connect(lambda: self.bind_program(self._program))
        self.btn_step = QPushButton("Шаг →")
        self.btn_step.setToolTip("Выполнить одну инструкцию (step-into)")
        self.btn_step.clicked.connect(self._on_step)
        self.btn_step_over = QPushButton("Шаг через")
        self.btn_step_over.setToolTip("call/rcall выполнить до return-site")
        self.btn_step_over.clicked.connect(self._on_step_over)
        self.btn_continue = QPushButton("▶ До breakpoint")
        self.btn_continue.setToolTip("Выполнять (с лимитом шагов) до breakpoint или отказа")
        self.btn_continue.clicked.connect(self._on_continue)
        self.btn_bp = QPushButton("⚑ Breakpoint на PC")
        self.btn_bp.setToolTip("Переключить breakpoint по текущему PC")
        self.btn_bp.clicked.connect(self._on_toggle_breakpoint)
        for button in (self.btn_reset, self.btn_step, self.btn_step_over, self.btn_bp, self.btn_continue):
            button.setStyleSheet("padding: 2px 6px; font-size: 11px;")
            btn_row.addWidget(button)
        btn_row.addStretch(1)
        lay.addLayout(btn_row)

        self.txt_state = QPlainTextEdit()
        self.txt_state.setReadOnly(True)
        self.txt_state.setLineWrapMode(QPlainTextEdit.LineWrapMode.NoWrap)
        self.txt_state.setStyleSheet("font-family: monospace; font-size: 11px;")
        lay.addWidget(self.txt_state, 1)

        self._program: Optional[IRProgram] = None
        self._refresh_controls()

    # -- привязка программы ----------------------------------------------------
    def bind_program(self, program: Optional[IRProgram], *, start_entry: Optional[int] = None) -> bool:
        """Создаёт сессию отладчика; False — если IR недоступна (статус подскажет)."""
        self._program = program
        if program is None:
            self._debugger = None
            self._monitor = None
            self.lbl_status.setText("Отладчик: IR-программа недоступна. Дизассемблируйте прошивку AVR.")
            self.txt_state.setPlainText("")
            self._refresh_controls()
            return False
        try:
            self._debugger = AvrDebugger(program, start_entry=start_entry)
            self._monitor = SystemMonitor(self._debugger, watch_memory=_WATCH_MEMORY)
        except Exception as exc:  # сессия не должна ронять IDE
            self._debugger = None
            self._monitor = None
            self.lbl_status.setText(f"Отладчик: не удалось создать сессию: {exc}")
            self._refresh_controls()
            return False
        self._refresh_view("сессия создана")
        return True

    def apply_theme(self, theme_name: str) -> None:
        self._theme = theme_name

    # -- действия ---------------------------------------------------------------
    def _on_step(self) -> None:
        if self._debugger is None or self._monitor is None:
            return
        stop = self._debugger.step()
        self._monitor.snapshot()
        self._refresh_view(f"шаг: {stop.reason} {stop.detail}".strip())

    def _on_step_over(self) -> None:
        if self._debugger is None or self._monitor is None:
            return
        stop = self._debugger.step_over()
        self._monitor.snapshot()
        self._refresh_view(f"шаг через вызов: {stop.reason} {stop.detail}".strip())

    def _on_continue(self) -> None:
        if self._debugger is None or self._monitor is None:
            return
        stop = self._debugger.continue_run()
        self._monitor.snapshot()
        self._refresh_view(f"останов: {stop.reason} {stop.detail}".strip())

    def _on_toggle_breakpoint(self) -> None:
        if self._debugger is None:
            return
        bp = self._debugger.toggle_breakpoint(self._debugger.pc)
        self._refresh_view(f"breakpoint {bp.address_hex}: {'вкл' if bp.enabled else 'выкл'}")

    # -- отображение --------------------------------------------------------------
    def _refresh_controls(self) -> None:
        ready = self._debugger is not None
        for button in (self.btn_step, self.btn_step_over, self.btn_bp, self.btn_continue):
            button.setEnabled(ready)
        self.btn_reset.setEnabled(self._program is not None)

    def _refresh_view(self, note: str = "") -> None:
        self._refresh_controls()
        if self._debugger is None or self._monitor is None:
            return
        stop = self._debugger.last_stop
        reason = f"{stop.reason} ({stop.pc_hex}) {stop.detail}".strip() if stop else note
        self.lbl_status.setText(
            f"Отладчик·монитор: {reason} · шагов {self._debugger.step_count} · "
            f"подмножество avr_executor, периферия не моделируется."
        )
        snap = self._debugger.snapshot()
        text = self._monitor.render_text()
        stack = "  ".join(
            f"{frame['function']}@{frame['pc']}" for frame in reversed(snap["call_stack"]))
        bps = ", ".join(
            f"{bp.address_hex}{'*' if bp.enabled else ' (выкл)'}×{bp.hit_count}"
            for bp in self._debugger.breakpoints.values()) or "—"
        coverage = self._debugger.coverage()
        text += (
            f"Стек вызовов: {stack}\n"
            f"Breakpoints: {bps}\n"
            f"Покрытие функции {coverage.get('name', '?')}: "
            f"инструкций {coverage.get('instructions_executed')}/{coverage.get('instructions_total')}, "
            f"ветвей обеими сторонами {coverage.get('branches_both_sides')}/{coverage.get('branches_total')}\n"
            f"Примечание: {coverage.get('note', '')}"
        )
        self.txt_state.setPlainText(text)
