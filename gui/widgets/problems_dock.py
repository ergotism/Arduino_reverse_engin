"""Док «Проблемы»: список диагностик компилятора/анализа по вариантам.

Заполняется из `WorkerResultsMixin._apply_variant_diagnostics` (те же
диагностики, что подсвечиваются в редакторах). Двойной клик или Enter по
строке испускает `goto_requested(variant, line)` — переход по вкладкам
выполняет главное окно. Правка текста в редакторе чистит записи его
варианта (сигнал `CodeEditor.diagnostics_cleared`), чтобы панель не
показывала устаревшие проблемы прежнего текста.
"""
from __future__ import annotations

from typing import Optional

from PySide6.QtCore import QEvent, Qt, Signal
from PySide6.QtGui import QColor
from PySide6.QtWidgets import (
    QDockWidget, QHeaderView, QHBoxLayout, QLabel, QPushButton, QTableWidget,
    QTableWidgetItem, QVBoxLayout, QWidget,
)

from core.i18n import tr

_SEVERITY_RANK = {"error": 3, "fatal error": 3, "warning": 2, "note": 1}
_SEVERITY_COLORS = {
    "error": QColor("#E74C3C"),
    "fatal error": QColor("#E74C3C"),
    "warning": QColor("#F1C40F"),
    "note": QColor("#94A3B8"),
}


def _normalize_variant(variant: str) -> str:
    v = str(variant or "")
    return "sketch" if v == "sketch_ready" else v


class ProblemsDockWidget(QDockWidget):
    """Список диагностик с переходом к строке по двойному клику."""

    goto_requested = Signal(str, int)

    def __init__(self, parent: Optional[QWidget] = None):
        super().__init__(tr("dock_problems"), parent)
        self.setObjectName("dock_problems")
        self.setAllowedAreas(
            Qt.DockWidgetArea.BottomDockWidgetArea
            | Qt.DockWidgetArea.RightDockWidgetArea)
        self._items: list[dict] = []

        content = QWidget()
        self.setWidget(content)
        layout = QVBoxLayout(content)
        layout.setContentsMargins(4, 2, 4, 4)
        layout.setSpacing(2)

        header = QHBoxLayout()
        self.lbl_count = QLabel("")
        self.btn_clear = QPushButton(tr("problems_clear"))
        self.btn_clear.clicked.connect(self.clear_all)
        self.btn_clear.setStyleSheet("padding: 1px 6px; font-size: 11px;")
        header.addWidget(self.lbl_count, 1)
        header.addWidget(self.btn_clear)
        layout.addLayout(header)

        self.table = QTableWidget(0, 4)
        self.table.setSelectionBehavior(
            QTableWidget.SelectionBehavior.SelectRows)
        self.table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        self.table.itemDoubleClicked.connect(
            lambda item: self._activate_row(item.row()))
        self.table.installEventFilter(self)
        layout.addWidget(self.table, 1)
        # Колонки 0–2 — по содержимому, колонка сообщения забирает остаток
        # ширины. Режимы выставляются при создании дока: таблица заполняет
        # его ширину сразу (в т.ч. пустая — до первого открытия/данных),
        # а не схлопывается под заголовки, как после одного лишь
        # resizeColumnsToContents() в _rebuild.
        col_header = self.table.horizontalHeader()
        for col in (0, 1, 2):
            col_header.setSectionResizeMode(
                col, QHeaderView.ResizeMode.ResizeToContents)
        col_header.setSectionResizeMode(
            3, QHeaderView.ResizeMode.Stretch)
        col_header.setStretchLastSection(True)
        self._apply_header_labels()
        self._rebuild()

    # --- публичный API -----------------------------------------------------
    def set_variant_diagnostics(self, variant: str, diagnostics) -> None:
        """Заменить диагностики одного варианта (пустой список — убрать)."""
        v = _normalize_variant(variant)
        self._items = [it for it in self._items if it["variant"] != v]
        for diag in diagnostics or []:
            try:
                line = int(diag.get("line", 0))
                column = int(diag.get("column", 0) or 0)
            except (TypeError, ValueError, AttributeError):
                continue
            self._items.append({
                "variant": v,
                "file": str(diag.get("file", "")),
                "line": line,
                "column": column,
                "severity": str(diag.get("severity", "")).lower(),
                "message": str(diag.get("message", "")),
            })
        self._sort_items()
        self._rebuild()

    def clear_variant(self, variant: str) -> None:
        v = _normalize_variant(variant)
        kept = [it for it in self._items if it["variant"] != v]
        if len(kept) != len(self._items):
            self._items = kept
            self._rebuild()

    def clear_all(self) -> None:
        if self._items:
            self._items = []
            self._rebuild()

    def diagnostics_count(self) -> int:
        return len(self._items)

    def has_errors(self) -> bool:
        return any(_SEVERITY_RANK.get(it["severity"], 0) >= 3
                   for it in self._items)

    def retranslate_ui(self) -> None:
        self.btn_clear.setText(tr("problems_clear"))
        self._apply_header_labels()
        self._rebuild()

    # --- внутреннее -------------------------------------------------------
    def eventFilter(self, obj, event) -> bool:  # noqa: N802 (Qt override)
        if obj is self.table and event.type() == QEvent.Type.KeyPress \
                and event.key() in (Qt.Key.Key_Return, Qt.Key.Key_Enter):
            row = self.table.currentRow()
            if row >= 0:
                self._activate_row(row)
            return True
        return super().eventFilter(obj, event)

    def _apply_header_labels(self) -> None:
        self.table.setHorizontalHeaderLabels([
            tr("problems_col_severity"), tr("problems_col_variant"),
            tr("problems_col_line"), tr("problems_col_message"),
        ])

    def _sort_items(self) -> None:
        self._items.sort(key=lambda it: (
            -_SEVERITY_RANK.get(it["severity"], 0), it["variant"], it["line"]))

    def _rebuild(self) -> None:
        self.table.setRowCount(len(self._items))
        for row, it in enumerate(self._items):
            sev_text = it["severity"] or "—"
            sev_item = QTableWidgetItem(sev_text)
            color = _SEVERITY_COLORS.get(it["severity"])
            if color is not None:
                sev_item.setForeground(color)
            line_text = "—"
            if it["line"] > 0:
                line_text = (f"{it['line']}:{it['column']}"
                             if it["column"] else str(it["line"]))
            cells = [sev_item, QTableWidgetItem(it["variant"]),
                     QTableWidgetItem(line_text),
                     QTableWidgetItem(it["message"])]
            for col, cell in enumerate(cells):
                if it["file"]:
                    cell.setToolTip(
                        f"{it['file']}:{it['line']} {it['message']}".strip())
                self.table.setItem(row, col, cell)
        self.table.resizeColumnsToContents()
        count = len(self._items)
        self.setWindowTitle(tr("dock_problems") + (f" ({count})" if count else ""))
        self.lbl_count.setText(
            tr("problems_count").format(n=count) if count
            else tr("problems_empty"))

    def _activate_row(self, row: int) -> None:
        if 0 <= row < len(self._items):
            item = self._items[row]
            if item["line"] > 0:
                self.goto_requested.emit(item["variant"], item["line"])
