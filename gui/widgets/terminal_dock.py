"""Встроенный терминал командной строки (IDE): QProcess, без PTY.

Запускает системную оболочку пользователя (pwsh/powershell/cmd на Windows,
$SHELL/bash/sh на POSIX) в каталоге проекта. Это не PTY: приглашение и
интерактивные программы могут работать ограниченно — для скриптов и команд
одной строкой достаточно. Процесс — единственный ребёнок дока; закрытие
дока/окна убивает оболочку. Никакого shell=True со склейкой строк: одна
программа + фиксированные аргументы.

Кодировки (Windows): русская консоль по умолчанию — OEM CP866, и наивное
чтение её вывода как UTF-8 даёт кашу в баннере и выводе. Поэтому PowerShell
стартует с явной UTF-8-инициализацией консоли, cmd — с `chcp 65001`, а
вывод дополнительно декодируется с fallback'ом UTF-8 → CP866 → CP1251.
"""
from __future__ import annotations

import os
import shutil
import sys
from pathlib import Path
from typing import Optional

from PySide6.QtCore import QProcess
from PySide6.QtGui import QFont
from PySide6.QtWidgets import (
    QDockWidget, QHBoxLayout, QLabel, QLineEdit, QPlainTextEdit, QPushButton,
    QSizePolicy, QVBoxLayout, QWidget,
)

from core.i18n import tr


def default_shell() -> tuple[str, list[str]]:
    """(программа, аргументы) системной оболочки пользователя."""
    if sys.platform == "win32":
        # PowerShell 5.1 на русской Windows выводит в OEM CP866 — баннер и
        # кириллический вывод превращаются в кашу при чтении как UTF-8.
        # -NoExit -Command с UTF-8-инициализацией: команды выполняются, затем
        # сессия остаётся интерактивной; вывод и ввод — UTF-8.
        ps_init = ("[Console]::OutputEncoding=[System.Text.Encoding]::UTF8; "
                   "[Console]::InputEncoding=[System.Text.Encoding]::UTF8; "
                   "$OutputEncoding=[System.Text.Encoding]::UTF8")
        for candidate in ("pwsh", "powershell", "powershell.exe"):
            found = shutil.which(candidate)
            if found:
                return found, ["-NoLogo", "-NoExit", "-Command", ps_init]
        comspec = os.environ.get("COMSPEC") or "cmd.exe"
        return comspec, ["/K", "chcp 65001"]
    shell = os.environ.get("SHELL") or ""
    if shell and Path(shell).is_file():
        return shell, []
    for candidate in ("bash", "zsh", "sh"):
        found = shutil.which(candidate)
        if found:
            return found, []
    return "/bin/sh", []


def decode_terminal_output(data: bytes) -> str:
    """Декодировать вывод оболочки: строгий UTF-8 (PowerShell после UTF-8-
    инициализации, современные инструменты), затем OEM CP866 и CP1251
    (русская Windows-консоль по умолчанию), в конце — UTF-8 с заменой."""
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError:
        pass
    for encoding in ("cp866", "cp1251"):
        try:
            return data.decode(encoding)
        except UnicodeDecodeError:
            continue
    return data.decode("utf-8", errors="replace")


class TerminalDockWidget(QDockWidget):
    """Док встроенного терминала: вывод + строка ввода + Start/Stop/Clear."""

    def __init__(self, parent: Optional[QWidget] = None,
                 theme_name: str = "dark"):
        super().__init__(parent)
        self._process: Optional[QProcess] = None
        self._workdir: Optional[Path] = None

        content = QWidget()
        self.setWidget(content)
        layout = QVBoxLayout(content)
        layout.setContentsMargins(4, 2, 4, 4)
        layout.setSpacing(2)

        header = QHBoxLayout()
        self.btn_start = QPushButton(tr("term_start"))
        self.btn_start.clicked.connect(self.start_shell)
        self.btn_stop = QPushButton(tr("term_stop"))
        self.btn_stop.clicked.connect(self.stop_shell)
        self.btn_stop.setEnabled(False)
        self.btn_clear = QPushButton(tr("term_clear"))
        self.btn_clear.clicked.connect(lambda: self.output.clear())
        self.lbl_status = QLabel(tr("term_status_stopped"))
        self.lbl_status.setSizePolicy(
            QSizePolicy.Policy.Ignored, QSizePolicy.Policy.Preferred)
        for btn in (self.btn_start, self.btn_stop, self.btn_clear):
            btn.setStyleSheet("padding: 1px 6px; font-size: 11px;")
            header.addWidget(btn)
        header.addWidget(self.lbl_status, 1)
        layout.addLayout(header)

        self.output = QPlainTextEdit()
        self.output.setReadOnly(True)
        font = QFont("Consolas" if sys.platform == "win32" else "Monospace", 10)
        font.setStyleHint(QFont.StyleHint.Monospace)
        self.output.setFont(font)
        self.output.setPlaceholderText(tr("term_placeholder"))
        layout.addWidget(self.output, 1)

        self.input = QLineEdit()
        self.input.setPlaceholderText(tr("term_input_placeholder"))
        self.input.returnPressed.connect(self._send_input)
        layout.addWidget(self.input)

    # --- жизненный цикл оболочки -------------------------------------------
    def set_working_directory(self, path: Optional[Path]) -> None:
        self._workdir = Path(path) if path else None
        if self._process is not None and self._process.state() == QProcess.ProcessState.Running:
            self._process.setWorkingDirectory(str(self._workdir or Path.home()))

    def is_running(self) -> bool:
        return self._process is not None and \
            self._process.state() == QProcess.ProcessState.Running

    def start_shell(self) -> None:
        if self.is_running():
            return
        program, args = default_shell()
        proc = QProcess(self)
        proc.setProcessChannelMode(QProcess.ProcessChannelMode.MergedChannels)
        if self._workdir is not None:
            proc.setWorkingDirectory(str(self._workdir))
        proc.readyReadStandardOutput.connect(self._on_output)
        proc.finished.connect(self._on_finished)
        proc.errorOccurred.connect(self._on_error)
        proc.start(program, args)
        self._process = proc
        if not proc.waitForStarted(5000):
            self.lbl_status.setText(f"{tr('term_status_error')}: {program}")
            self._process = None
            return
        self.btn_start.setEnabled(False)
        self.btn_stop.setEnabled(True)
        self.lbl_status.setText(f"{tr('term_status_running')}: {program}")
        self.input.setFocus()

    def stop_shell(self) -> None:
        if self._process is not None and self.is_running():
            self._process.terminate()
            if not self._process.waitForFinished(2000):
                self._process.kill()
                self._process.waitForFinished(1000)

    def closeEvent(self, event) -> None:  # noqa: N802 (Qt override)
        self.stop_shell()
        super().closeEvent(event)

    # --- ввод/вывод ----------------------------------------------------------
    def _send_input(self) -> None:
        line = self.input.text()
        self.input.clear()
        if not self.is_running():
            self.start_shell()
            if not self.is_running():
                return
        newline = "\r\n" if sys.platform == "win32" else "\n"
        self._process.write((line + newline).encode("utf-8", errors="replace"))

    def _on_output(self) -> None:
        if self._process is None:
            return
        data = decode_terminal_output(bytes(self._process.readAllStandardOutput()))
        if data:
            self.output.appendPlainText(data.rstrip("\n"))
            self.output.verticalScrollBar().setValue(
                self.output.verticalScrollBar().maximum())

    def _on_finished(self, exit_code: int, _status) -> None:
        self.btn_start.setEnabled(True)
        self.btn_stop.setEnabled(False)
        self.lbl_status.setText(f"{tr('term_status_finished')} ({exit_code})")
        self._process = None

    def _on_error(self, _error) -> None:
        if not self.is_running():
            self.btn_start.setEnabled(True)
            self.btn_stop.setEnabled(False)
            self.lbl_status.setText(tr("term_status_error"))
