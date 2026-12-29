"""Диалог «Зависимости проекта»: заголовки × компоненты + состояние тулчейнов."""
from __future__ import annotations

from typing import Optional

from PySide6.QtWidgets import (
    QDialog, QDialogButtonBox, QPlainTextEdit, QPushButton, QTableWidget,
    QTableWidgetItem, QVBoxLayout,
)

from core.i18n import tr


class DependenciesDialog(QDialog):
    """Отчёт `core.dependencies.dependency_report` таблицей и текстом."""

    def __init__(self, report: dict, parent: Optional[object] = None,
                 on_install=None):
        super().__init__(parent)  # type: ignore[arg-type]
        self.setWindowTitle(tr("btn_dependencies"))
        self.resize(720, 480)
        layout = QVBoxLayout(self)

        includes = report.get("includes", []) or []
        table = QTableWidget(len(includes), 4)
        table.setHorizontalHeaderLabels(
            [tr("dep_col_header"), tr("dep_col_category"),
             tr("dep_col_component"), tr("dep_col_variants")])
        for row, entry in enumerate(includes):
            component = f"{entry.get('library') or '—'}: {entry.get('provided_by', '')}"
            if entry.get("installed") is True:
                component += " ✓"
            elif entry.get("installed") is False:
                component += " ✗"
                if entry.get("install_hint"):
                    component += f" ({entry['install_hint']})"
            cells = [
                str(entry.get("header", "")),
                str(entry.get("category", "")),
                component,
                ", ".join(entry.get("used_by", []) or []),
            ]
            for col, text in enumerate(cells):
                table.setItem(row, col, QTableWidgetItem(text))
        table.resizeColumnsToContents()
        layout.addWidget(table)

        details: list[str] = []
        tools = report.get("toolchains", {}) or {}
        details.append(tr("dep_toolchains_title"))
        for name in ("avr_gcc", "avr_gpp", "avr_objcopy", "avr_objdump", "arduino_cli"):
            details.append(f"  {name}: {tools.get(name) or tr('dep_not_found')}")
        details.append(
            f"  Arduino IDE: {tools.get('arduino_ide_dir') or tr('dep_not_found')}")
        details.append(
            f"  Arduino15: {tools.get('arduino15_dir') or tr('dep_not_found')}")
        arduino = report.get("arduino", {}) or {}
        if arduino.get("fqbn"):
            details.append(
                f"FQBN: {arduino['fqbn']}; ядро установлено: "
                f"{arduino.get('core_installed')}")
        for note in report.get("notes", []) or []:
            details.append(f"• {note}")
        text = QPlainTextEdit()
        text.setReadOnly(True)
        text.setPlainText("\n".join(details))
        layout.addWidget(text)

        missing_libraries = [str(n) for n in (report.get("missing_libraries") or [])]
        if missing_libraries and on_install is not None:
            def _install_clicked() -> None:
                on_install(missing_libraries)
                self.accept()

            install_btn = QPushButton(tr("dep_install_libraries"))
            install_btn.clicked.connect(_install_clicked)
            layout.addWidget(install_btn)
            self.btn_install_libraries = install_btn

        buttons = QDialogButtonBox(QDialogButtonBox.StandardButton.Close)
        buttons.rejected.connect(self.reject)
        layout.addWidget(buttons)
