"""Мини-карта длинного документа справки (аналог карты кода редактора).

Документы справки вроде MODULE_REFERENCE.md тянутся на тысячи строк —
листать их колёсиком неудобно. Мини-карта справа от текста рисует сэмплы
блоков всего документа (заголовки — акцентной линией на всю ширину),
полоса видимой части подсвечена; щелчок или перетаскивание прыгает к
соответствующей позиции прокрутки, как в CodeOverview редакторов кода.
"""
from __future__ import annotations

from PySide6.QtCore import Qt, QTimer
from PySide6.QtGui import QColor, QPainter, QPen
from PySide6.QtWidgets import QWidget


class DocsOverview(QWidget):
    """Правая мини-карта QTextBrowser: сэмплы блоков + видимая полоса + прыжок."""

    def __init__(self, browser, parent=None):
        super().__init__(parent)
        self.browser = browser
        self.setFixedWidth(56)
        self.setToolTip("Обзор всего документа: щёлкните или перетащите для перехода")
        self.setCursor(Qt.CursorShape.PointingHandCursor)
        self._timer = QTimer(self)
        self._timer.setSingleShot(True)
        self._timer.setInterval(120)
        self._timer.timeout.connect(self.update)
        browser.document().contentsChanged.connect(self._timer.start)
        scrollbar = browser.verticalScrollBar()
        scrollbar.valueChanged.connect(self.update)
        scrollbar.rangeChanged.connect(self.update)

    # --- внутреннее ---------------------------------------------------
    def _doc_height(self) -> float:
        return max(1.0, float(self.browser.document().size().height()))

    def _heading_level(self, block, base_pt: float) -> int:
        """Уровень заголовка блока: по headingLevel формата, иначе по крупному шрифту."""
        try:
            level = int(block.blockFormat().headingLevel())
        except Exception:
            level = 0
        if level:
            return level
        pt = block.charFormat().fontPointSize()
        if pt and base_pt and pt > base_pt * 1.25:
            return 2
        return 0

    def paintEvent(self, event):  # noqa: N802 (Qt override)
        painter = QPainter(self)
        painter.fillRect(self.rect(), QColor("#151d2a"))
        doc = self.browser.document()
        layout = doc.documentLayout()
        if layout is not None:
            total = self._doc_height()
            height = max(1, self.height() - 1)
            scale = height / total
            count = max(1, doc.blockCount())
            base_pt = float(doc.defaultFont().pointSize()) or 0.0
            # Одна выборка на каждые 2 px высоты — как в CodeOverview,
            # painting ограничен высотой виджета, а не размером документа.
            samples = min(count, max(1, height // 2))
            pen = QPen(QColor("#63748a"), 1)
            head_pen = QPen(QColor("#e8b64c"), 2)
            for sample in range(samples):
                idx = min(count - 1, sample * count // samples)
                block = doc.findBlockByNumber(idx)
                if not block.isValid():
                    continue
                text = block.text().strip()
                if not text:
                    continue
                rect = layout.blockBoundingRect(block)
                if rect.isEmpty():
                    continue
                y = int(rect.y() * scale)
                if self._heading_level(block, base_pt):
                    painter.setPen(head_pen)
                    painter.drawLine(3, y, self.width() - 4, y)
                    painter.setPen(pen)
                else:
                    width = min(49, max(4, len(text) // 3))
                    painter.drawLine(3, y, 3 + width, y)
            scrollbar = self.browser.verticalScrollBar()
            top = int(scrollbar.value() * scale)
            bottom = max(top + 4,
                         int((scrollbar.value() + scrollbar.pageStep()) * scale))
            painter.fillRect(0, top, self.width(),
                             min(self.height() - top, bottom - top),
                             QColor(69, 160, 255, 65))
            painter.setPen(QColor("#45a0ff"))
            painter.drawLine(0, top, self.width() - 1, top)
        painter.end()

    def _jump(self, y: float) -> None:
        scrollbar = self.browser.verticalScrollBar()
        total = self._doc_height()
        frac = y / max(1, self.height())
        target = frac * total - scrollbar.pageStep() / 2
        scrollbar.setValue(int(max(0, min(scrollbar.maximum(), target))))
        self.browser.setFocus()

    def mousePressEvent(self, event):  # noqa: N802 (Qt override)
        if event.button() == Qt.MouseButton.LeftButton:
            self._jump(event.position().y())

    def mouseMoveEvent(self, event):  # noqa: N802 (Qt override)
        if event.buttons() & Qt.MouseButton.LeftButton:
            self._jump(event.position().y())
