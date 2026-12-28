# gui/widgets/project_files.py
"""Дерево файлов проекта (реформа GUI): файлы открываются вкладками/документами.

Dock слева; содержимое — файлы текущего проекта (исходники, артефакты
конвейера и верификации). Двойной клик/Enter шлёт ``file_open_requested``;
маршрутизацию (Arduino-источники vs документ-вкладка) делает владелец окна.
"""
from __future__ import annotations

from pathlib import Path
from typing import Optional

from PySide6.QtCore import Qt, Signal
from PySide6.QtWidgets import (
    QDockWidget,
    QHBoxLayout,
    QPushButton,
    QTreeWidget,
    QTreeWidgetItem,
    QWidget,
)

_SKIP_DIRS = {".venv", ".git", "__pycache__", ".mypy_cache", ".pytest_cache",
              "node_modules", ".idea", ".vscode"}
_FILE_EXTS = {".asm", ".s", ".cpp", ".h", ".hpp", ".c", ".ino", ".json",
              ".hex", ".md", ".txt", ".csv", ".log"}
_MAX_DEPTH = 3
_MAX_FILES = 400


class ProjectFilesDock(QDockWidget):
    """Панель «Файлы проекта»: дерево каталогов проекта с открытием по сигналу."""

    file_open_requested = Signal(str)

    def __init__(self, parent=None):
        super().__init__("Файлы проекта", parent)
        self.setObjectName("dock_files")
        self._root: Optional[Path] = None

        page = QWidget(self)
        layout = QHBoxLayout(page)
        layout.setContentsMargins(2, 2, 2, 2)
        layout.setSpacing(2)
        self.tree = QTreeWidget(page)
        self.tree.setHeaderHidden(True)
        self.tree.setMinimumWidth(180)
        self.tree.itemDoubleClicked.connect(self._on_item_activated)
        self.tree.itemActivated.connect(self._on_item_activated)
        layout.addWidget(self.tree, 1)
        self.setWidget(page)

        refresh = QPushButton("↻", self)
        refresh.setToolTip("Обновить список файлов проекта")
        refresh.setFixedWidth(24)
        refresh.clicked.connect(lambda: self.refresh_project_files(self._root))
        layout.addWidget(refresh)
        self.btn_refresh = refresh

    def refresh_project_files(self, root) -> None:
        """Перестроить дерево по корню проекта (None — пустой проект)."""
        self._root = Path(root) if root else None
        self.tree.clear()
        if self._root is None or not self._root.is_dir():
            placeholder = QTreeWidgetItem(self.tree, ["Проект не открыт"])
            placeholder.setData(0, Qt.ItemDataRole.UserRole, None)
            return
        try:
            self._fill_dir(self.tree.invisibleRootItem(), self._root, 0, [0])
        except OSError:
            placeholder = QTreeWidgetItem(self.tree, ["Каталог недоступен для чтения"])
            placeholder.setData(0, Qt.ItemDataRole.UserRole, None)

    def _fill_dir(self, parent: QTreeWidgetItem, directory: Path, depth: int,
                  counter: list) -> None:
        if depth > _MAX_DEPTH or counter[0] >= _MAX_FILES:
            return
        try:
            entries = sorted(directory.iterdir(),
                               key=lambda p: (not p.is_dir(), p.name.lower()))
        except OSError:
            return
        for entry in entries:
            if counter[0] >= _MAX_FILES:
                break
            if entry.is_dir():
                if entry.name in _SKIP_DIRS:
                    continue
                item = QTreeWidgetItem(parent, [entry.name])
                item.setData(0, Qt.ItemDataRole.UserRole, None)
                self._fill_dir(item, entry, depth + 1, counter)
                if item.childCount() == 0:
                    parent.removeChild(item)
            elif entry.suffix.lower() in _FILE_EXTS:
                item = QTreeWidgetItem(parent, [entry.name])
                item.setData(0, Qt.ItemDataRole.UserRole, str(entry))
                item.setToolTip(0, str(entry))
                counter[0] += 1

    def _on_item_activated(self, item: QTreeWidgetItem, _column: int = 0) -> None:
        path = item.data(0, Qt.ItemDataRole.UserRole)
        if isinstance(path, str) and path:
            self.file_open_requested.emit(path)
