# gui/widgets/about_dialog.py
"""Диалог «О программе»: версия приложения и окружение.

Версия — из единственного источника (core.version.__version__); те же
строки Python/Qt полезны в багрепортах («какая версия и на чём собран»).
"""
import platform

from PySide6.QtCore import qVersion
from PySide6.QtWidgets import QDialog, QDialogButtonBox, QLabel, QVBoxLayout

from core.i18n import tr
from core.version import __version__


class AboutDialog(QDialog):
    """Краткая карточка приложения: имя, версия, описание, Python/Qt."""

    def __init__(self, parent=None):
        super().__init__(parent)
        self.setWindowTitle(tr("menu_about"))
        self.setModal(True)

        layout = QVBoxLayout(self)
        layout.setContentsMargins(20, 16, 20, 16)
        layout.setSpacing(6)
        title = QLabel("MCU Reconstruction IDE")
        title.setStyleSheet("font-size: 16px; font-weight: bold;")
        layout.addWidget(title)
        layout.addWidget(QLabel(tr("about_version").format(version=__version__)))
        layout.addWidget(QLabel(tr("app_tagline")))
        layout.addWidget(QLabel(f"Python: {platform.python_version()}"))
        layout.addWidget(QLabel(f"Qt: {qVersion()}"))
        buttons = QDialogButtonBox(QDialogButtonBox.StandardButton.Ok, parent=self)
        buttons.accepted.connect(self.accept)
        layout.addWidget(buttons)
