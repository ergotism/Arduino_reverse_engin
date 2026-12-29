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
from core.i18n import tr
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

        self.lbl_status = QLabel(tr("dbg_status_initial"))
        self.lbl_status.setWordWrap(True)
        lay.addWidget(self.lbl_status)

        btn_row = QHBoxLayout()
        self.btn_reset = QPushButton(tr("dbg_btn_reset"))
        self.btn_reset.setToolTip(tr("dbg_tip_reset"))
        self.btn_reset.clicked.connect(lambda: self.bind_program(self._program))
        self.btn_step = QPushButton(tr("dbg_btn_step"))
        self.btn_step.setToolTip(tr("dbg_tip_step"))
        self.btn_step.clicked.connect(self._on_step)
        self.btn_step_over = QPushButton(tr("dbg_btn_step_over"))
        self.btn_step_over.setToolTip(tr("dbg_tip_step_over"))
        self.btn_step_over.clicked.connect(self._on_step_over)
        self.btn_continue = QPushButton(tr("dbg_btn_continue"))
        self.btn_continue.setToolTip(tr("dbg_tip_continue"))
        self.btn_continue.clicked.connect(self._on_continue)
        self.btn_bp = QPushButton(tr("dbg_btn_bp"))
        self.btn_bp.setToolTip(tr("dbg_tip_bp"))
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
            self.lbl_status.setText(tr("dbg_status_no_ir"))
            self.txt_state.setPlainText("")
            self._refresh_controls()
            return False
        try:
            self._debugger = AvrDebugger(program, start_entry=start_entry)
            self._monitor = SystemMonitor(self._debugger, watch_memory=_WATCH_MEMORY)
        except Exception as exc:  # сессия не должна ронять IDE
            self._debugger = None
            self._monitor = None
            self.lbl_status.setText(tr("dbg_status_create_failed").format(exc))
            self._refresh_controls()
            return False
        self._refresh_view(tr("dbg_note_created"))
        return True

    def apply_theme(self, theme_name: str) -> None:
        self._theme = theme_name

    # -- действия ---------------------------------------------------------------
    def _on_step(self) -> None:
        if self._debugger is None or self._monitor is None:
            return
        stop = self._debugger.step()
        self._monitor.snapshot()
        self._refresh_view(tr("dbg_note_step").format(stop.reason, stop.detail).strip())

    def _on_step_over(self) -> None:
        if self._debugger is None or self._monitor is None:
            return
        stop = self._debugger.step_over()
        self._monitor.snapshot()
        self._refresh_view(tr("dbg_note_step_over").format(stop.reason, stop.detail).strip())

    def _on_continue(self) -> None:
        if self._debugger is None or self._monitor is None:
            return
        stop = self._debugger.continue_run()
        self._monitor.snapshot()
        self._refresh_view(tr("dbg_note_stop").format(stop.reason, stop.detail).strip())

    def _on_toggle_breakpoint(self) -> None:
        if self._debugger is None:
            return
        bp = self._debugger.toggle_breakpoint(self._debugger.pc)
        self._refresh_view(tr("dbg_bp_state").format(
            bp.address_hex, tr("dbg_on") if bp.enabled else tr("dbg_off")))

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
            tr("dbg_status_line").format(reason, self._debugger.step_count))
        snap = self._debugger.snapshot()
        text = self._monitor.render_text()
        stack = "  ".join(
            f"{frame['function']}@{frame['pc']}" for frame in reversed(snap["call_stack"]))
        bps = ", ".join(
            f"{bp.address_hex}{'*' if bp.enabled else tr('dbg_bp_off_suffix')}×{bp.hit_count}"
            for bp in self._debugger.breakpoints.values()) or "—"
        coverage = self._debugger.coverage()
        text += (
            tr("dbg_call_stack").format(stack) + "\n"
            + tr("dbg_breakpoints_line").format(bps) + "\n"
            + tr("dbg_coverage").format(
                coverage.get('name', '?'),
                coverage.get('instructions_executed'),
                coverage.get('instructions_total'),
                coverage.get('branches_both_sides'),
                coverage.get('branches_total')) + "\n"
            + tr("dbg_note_line").format(coverage.get('note', ''))
        )
        self.txt_state.setPlainText(text)
