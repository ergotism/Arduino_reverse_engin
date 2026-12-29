# gui/widgets/agent_review_dialog.py
"""Диалог просмотра и выборочного принятия изменений внутреннего AI-агента."""

from __future__ import annotations

from typing import List

from PySide6.QtCore import Qt
from PySide6.QtGui import QColor
from PySide6.QtWidgets import (
    QCheckBox,
    QDialog,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QPushButton,
    QTableWidget,
    QTableWidgetItem,
    QVBoxLayout,
)

from core.ai.firmware_agent import ProposedChange
from core.i18n import tr


class AgentReviewDialog(QDialog):
    """Позволяет принять/отклонить каждую правку агента (Было -> Стало) перед применением."""

    def __init__(self, changes: List[ProposedChange], parent=None):
        super().__init__(parent)
        self.setWindowTitle(tr("agent_review_title"))
        self.setMinimumSize(940, 500)
        self._changes = list(changes)
        self._setup_ui()

    def _setup_ui(self) -> None:
        layout = QVBoxLayout(self)

        header = QLabel(tr("agent_review_header").format(len(self._changes)))
        layout.addWidget(header)

        self.table = QTableWidget(len(self._changes), 8)
        self.table.setHorizontalHeaderLabels([
            "✓", tr("agent_col_address"), tr("agent_col_action"), tr("agent_col_before"),
            tr("agent_col_after"), tr("agent_col_why"), tr("agent_col_conf"),
            tr("agent_col_status"),
        ])
        self.table.setAlternatingRowColors(True)
        self.table.setSelectionBehavior(QTableWidget.SelectionBehavior.SelectRows)
        self.table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        self.table.verticalHeader().setVisible(False)

        hh = self.table.horizontalHeader()
        hh.setSectionResizeMode(0, QHeaderView.ResizeMode.ResizeToContents)
        hh.setSectionResizeMode(1, QHeaderView.ResizeMode.ResizeToContents)
        hh.setSectionResizeMode(2, QHeaderView.ResizeMode.ResizeToContents)
        hh.setSectionResizeMode(3, QHeaderView.ResizeMode.Interactive)
        hh.setSectionResizeMode(4, QHeaderView.ResizeMode.Interactive)
        hh.setSectionResizeMode(5, QHeaderView.ResizeMode.Stretch)
        hh.setSectionResizeMode(6, QHeaderView.ResizeMode.ResizeToContents)
        hh.setSectionResizeMode(7, QHeaderView.ResizeMode.ResizeToContents)

        self.table.setColumnWidth(3, 150)
        self.table.setColumnWidth(4, 170)

        for row, ch in enumerate(self._changes):
            chk_item = QTableWidgetItem()
            chk_item.setFlags(Qt.ItemFlag.ItemIsUserCheckable | Qt.ItemFlag.ItemIsEnabled | Qt.ItemFlag.ItemIsSelectable)
            chk_item.setCheckState(Qt.CheckState.Unchecked if ch.shadowed_by else Qt.CheckState.Checked)
            self.table.setItem(row, 0, chk_item)

            addr_item = QTableWidgetItem(ch.address)
            addr_item.setData(Qt.ItemDataRole.UserRole, row)
            self.table.setItem(row, 1, addr_item)

            self.table.setItem(row, 2, QTableWidgetItem(ch.tool_name))

            before_item = QTableWidgetItem(ch.before)
            before_item.setToolTip(ch.before)
            before_item.setForeground(QColor("#f48771"))
            self.table.setItem(row, 3, before_item)

            after_item = QTableWidgetItem(ch.after)
            after_item.setToolTip(ch.after)
            after_item.setForeground(QColor("#89d185"))
            self.table.setItem(row, 4, after_item)

            rat_item = QTableWidgetItem(ch.rationale)
            rat_item.setToolTip(ch.rationale)
            self.table.setItem(row, 5, rat_item)

            conf_text = f"{int(round(ch.confidence * 100))}%" if isinstance(ch.confidence, (int, float)) else "—"
            self.table.setItem(row, 6, QTableWidgetItem(conf_text))

            if ch.shadowed_by:
                st_item = QTableWidgetItem(tr("agent_status_shadowed").format(ch.shadowed_by))
                st_item.setForeground(QColor("#cca700"))
            else:
                st_item = QTableWidgetItem(tr("agent_status_new"))
                st_item.setForeground(QColor("#4ec9b0"))
            self.table.setItem(row, 7, st_item)

        self.table.itemChanged.connect(self._update_apply_label)
        layout.addWidget(self.table, stretch=1)

        # Нижняя панель
        controls = QHBoxLayout()
        btn_all = QPushButton(tr("btn_select_all"))
        btn_all.clicked.connect(lambda: self._set_all_checked(True))
        btn_none = QPushButton(tr("btn_unselect_all"))
        btn_none.clicked.connect(lambda: self._set_all_checked(False))
        controls.addWidget(btn_all)
        controls.addWidget(btn_none)

        controls.addSpacing(12)
        self.chk_promote = QCheckBox(tr("agent_promote_user"))
        self.chk_promote.setChecked(False)
        controls.addWidget(self.chk_promote)

        controls.addStretch()

        self.btn_cancel = QPushButton(tr("btn_reject_all"))
        self.btn_cancel.clicked.connect(self.reject)
        self.btn_apply = QPushButton()
        self.btn_apply.setObjectName("PrimaryBtn")
        self.btn_apply.clicked.connect(self.accept)
        controls.addWidget(self.btn_cancel)
        controls.addWidget(self.btn_apply)

        layout.addLayout(controls)
        self._update_apply_label()

    def _set_all_checked(self, checked: bool) -> None:
        state = Qt.CheckState.Checked if checked else Qt.CheckState.Unchecked
        self.table.blockSignals(True)
        for row in range(self.table.rowCount()):
            item = self.table.item(row, 0)
            if item is not None:
                item.setCheckState(state)
        self.table.blockSignals(False)
        self._update_apply_label()

    def _update_apply_label(self) -> None:
        n = len(self.selected_changes())
        self.btn_apply.setText(tr("agent_apply_selected").format(n))
        self.btn_apply.setEnabled(n > 0)

    def selected_changes(self) -> List[ProposedChange]:
        out: List[ProposedChange] = []
        for row in range(self.table.rowCount()):
            item = self.table.item(row, 0)
            if item is not None and item.checkState() == Qt.CheckState.Checked:
                out.append(self._changes[row])
        return out

    def promote_to_user(self) -> bool:
        return self.chk_promote.isChecked()
