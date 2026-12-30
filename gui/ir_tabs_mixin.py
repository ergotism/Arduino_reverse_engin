"""Вкладки «ASM-скелет» и «IR-скелет» правой панели и генерация C++ из IR."""
from __future__ import annotations

import re
from pathlib import Path

from PySide6.QtCore import Qt, QTimer
from PySide6.QtWidgets import (
    QButtonGroup,
    QComboBox,
    QDialog,
    QDialogButtonBox,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QMessageBox,
    QPlainTextEdit,
    QPushButton,
    QSizePolicy,
    QTabBar,
    QTabWidget,
    QVBoxLayout,
    QWidget,
)

from core.analysis.c_skeleton import build_c_skeleton
from core.analysis.heuristic_cpp import build_heuristic_cpp
from core.analysis.ir_listing import render_asm_skeleton, render_ir_listing
from core.analysis.ir_native_cpp import lift_program
from core.analysis.ir_program import IRProgram, build_ir_program
from core.analysis.pseudo_c import build_pseudo_c
from core.analysis.readable_cpp import readable_cpp_code
from core.dependencies import dependency_report, sanitize_library_names
from core.config_manager import config
from core.mcu_profiles import board_fqbn, get_mcu_profile
from core.profiler import profile_program
from gui.widgets.dependencies_dialog import DependenciesDialog
from core.artifacts import (
    STAGES,
    STAGE_ASM_SKELETON,
    STAGE_CPP_HEURISTIC,
    STAGE_CPP_STRICT,
    STAGE_C_SKELETON,
    STAGE_IR_SKELETON,
    STAGE_MERGED_CPP,
    STAGE_PSEUDO_C,
    STAGE_SKETCH,
    stage_relpath,
)
from core.verification.block_smt import check_blocks
from core.verification.dread import run_dread
from core.verification.sketch_ready import build_ready_sketch
from core.i18n import tr
from gui.highlighters import AsmHighlighter, CppHighlighter
from gui.widgets.code_editor import CodeEditor, FindReplaceBar
from gui.widgets.code_overview import CodeOverview

# Вкладки по требованию (v2): постоянных страниц нет — центральный QTabWidget
# открывается страницами по типу файла проекта (asm/hex/cpp/arduino/graph/…),
# каждая страница закрывается крестиком и открывается заново по файлу.
# Константы MAIN_TAB_* оставлены для совместимости импортов: это ключи страниц
# вкладок (см. _page_specs/_open_pages в IrTabsMixin), а не индексы QTabWidget.
MAIN_TAB_ASM = "asm"
MAIN_TAB_ARDUINO = "arduino"
MAIN_TAB_ASM_SKELETON = "asm_skeleton"
MAIN_TAB_IR_SKELETON = "ir_skeleton"
MAIN_TAB_STRINGS = "strings"
MAIN_TAB_HEX = "hex"
MAIN_TAB_GRAPH = "graph"
MAIN_TAB_CPP_STRICT = "cpp_strict"
MAIN_TAB_CPP_HEURISTIC = "cpp_heuristic"
MAIN_TAB_PSEUDO_C = "pseudo_c"
MAIN_TAB_C_SKELETON = "c_skeleton"
MAIN_TAB_MERGED_CPP = "merged_cpp"
MAIN_TABS_COUNT = len({MAIN_TAB_ASM, MAIN_TAB_ARDUINO, MAIN_TAB_ASM_SKELETON,
                       MAIN_TAB_IR_SKELETON, MAIN_TAB_STRINGS, MAIN_TAB_HEX, MAIN_TAB_GRAPH,
                       MAIN_TAB_CPP_STRICT, MAIN_TAB_CPP_HEURISTIC, MAIN_TAB_PSEUDO_C,
                       MAIN_TAB_C_SKELETON, MAIN_TAB_MERGED_CPP})
# Совместимые алиасы прежних имён (ключи страниц).
ASM_SKELETON_TAB, IR_SKELETON_TAB, ARDUINO_TAB = (
    MAIN_TAB_ASM_SKELETON, MAIN_TAB_IR_SKELETON, MAIN_TAB_ARDUINO)
CPP_STRICT_TAB, CPP_HEURISTIC_TAB, PSEUDO_C_TAB, C_SKELETON_TAB, MERGED_CPP_TAB = (
    MAIN_TAB_CPP_STRICT, MAIN_TAB_CPP_HEURISTIC, MAIN_TAB_PSEUDO_C,
    MAIN_TAB_C_SKELETON, MAIN_TAB_MERGED_CPP)


class IrTabsMixin:
    """Скелеты строятся только по кнопке из текущего ASM."""

    def _make_skeleton_page(self, theme_name: str, buttons: list) -> tuple:
        page = QWidget()
        layout = QVBoxLayout(page)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(2)
        header = QHBoxLayout()
        header.setContentsMargins(4, 2, 6, 2)
        header.setSpacing(4)
        status = QLabel()
        status.setSizePolicy(QSizePolicy.Policy.Ignored, QSizePolicy.Policy.Preferred)
        for button in buttons[:3]:
            button.setStyleSheet("padding: 1px 6px; font-size: 11px;")
            header.addWidget(button)
        header.addWidget(status, 1)
        layout.addLayout(header)
        if len(buttons) > 3:
            extra = QHBoxLayout()
            extra.setContentsMargins(4, 0, 6, 0)
            for button in buttons[3:]:
                button.setStyleSheet("padding: 1px 6px; font-size: 11px;")
                extra.addWidget(button)
            extra.addStretch(1)
            layout.addLayout(extra)
        editor = CodeEditor(theme_name=theme_name, comment_prefix=";")
        editor.setReadOnly(True)
        editor.setLineWrapMode(QPlainTextEdit.LineWrapMode.NoWrap)
        find_bar = FindReplaceBar(editor, page)
        layout.addWidget(find_bar)
        editor.find_requested.connect(lambda _replace, bar=find_bar: bar.open_bar(replace=False))
        editor.goto_requested.connect(self._jump_from_skeleton)
        highlighter = AsmHighlighter(editor.document(), theme_name=theme_name)
        body = QHBoxLayout()
        body.setContentsMargins(0, 0, 0, 0)
        body.setSpacing(0)
        body.addWidget(editor, 1)
        body.addWidget(CodeOverview(editor, page))
        layout.addLayout(body, 1)
        return page, editor, find_bar, highlighter, status

    def _make_track_page(self, theme_name: str, regen_button: QPushButton | None = None) -> tuple:
        """Страница трека плана v2: read-only C++-редактор + статусная строка."""
        page = QWidget()
        layout = QVBoxLayout(page)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(2)
        header = QHBoxLayout()
        header.setContentsMargins(4, 2, 6, 2)
        header.setSpacing(4)
        status = QLabel()
        status.setSizePolicy(QSizePolicy.Policy.Ignored, QSizePolicy.Policy.Preferred)
        header.addWidget(status, 1)
        if regen_button is not None:
            regen_button.setStyleSheet("padding: 1px 6px; font-size: 11px;")
            header.addWidget(regen_button)
        layout.addLayout(header)
        editor = CodeEditor(theme_name=theme_name, comment_prefix="//")
        editor.setReadOnly(True)
        editor.setLineWrapMode(QPlainTextEdit.LineWrapMode.NoWrap)
        find_bar = FindReplaceBar(editor, page)
        layout.addWidget(find_bar)
        editor.find_requested.connect(lambda _replace, bar=find_bar: bar.open_bar(replace=False))
        highlighter = CppHighlighter(editor.document(), theme_name=theme_name)
        body = QHBoxLayout()
        body.setContentsMargins(0, 0, 0, 0)
        body.setSpacing(0)
        body.addWidget(editor, 1)
        body.addWidget(CodeOverview(editor, page))
        layout.addLayout(body, 1)
        return page, editor, find_bar, highlighter, status

    def _build_main_tabs(self, asm_page: QWidget, strings_widget: QWidget,
                         hex_widget: QWidget, graph_widget: QWidget,
                         theme_name: str) -> QTabWidget:
        """Единый центральный QTabWidget: ASM/треки C++/Arduino/скелеты/строки/hex/граф."""
        self.btn_build_asm_skeleton = QPushButton(tr("btn_build_skeletons"))
        self.btn_build_asm_skeleton.clicked.connect(lambda _=False: self.action_build_skeletons(ASM_SKELETON_TAB))
        self.btn_build_ir_skeleton = QPushButton(tr("btn_build_skeletons"))
        self.btn_build_ir_skeleton.clicked.connect(lambda _=False: self.action_build_skeletons(IR_SKELETON_TAB))
        self.btn_cpp_strict_track = QPushButton(tr("btn_cpp_strict_track"))
        self.btn_cpp_strict_track.clicked.connect(lambda _=False: self.action_show_strict_track())
        self.btn_cpp_heuristic_track = QPushButton(tr("btn_cpp_heuristic_track"))
        self.btn_cpp_heuristic_track.clicked.connect(lambda _=False: self.action_show_heuristic_track())
        self.btn_pseudo_c_track = QPushButton(tr("btn_pseudo_c_track"))
        self.btn_pseudo_c_track.clicked.connect(lambda _=False: self.action_show_pseudo_c_track())
        self.btn_c_skeleton_track = QPushButton(tr("btn_c_skeleton"))
        self.btn_c_skeleton_track.clicked.connect(lambda _=False: self.action_show_c_skeleton_track())
        self.btn_merged_track = QPushButton(tr("btn_merged_track"))
        self.btn_merged_track.clicked.connect(lambda _=False: self.action_show_merged_track())
        self._set_cpp_button_tips()

        # Кнопки перегенерации стадий: пересчёт из текущего ASM + запись
        # файла стадии в папку проекта (см. action_regenerate_stage).
        def _regen_button(stage: str, attr: str) -> QPushButton:
            btn = QPushButton(tr("btn_regen_stage"))
            btn.setToolTip(tr("tip_regen_stage"))
            btn.clicked.connect(lambda _=False, s=stage: self.action_regenerate_stage(s))
            setattr(self, attr, btn)
            return btn

        self.btn_regen_asm_skeleton = _regen_button("asm_skeleton", "btn_regen_asm_skeleton")
        self.btn_regen_ir_skeleton = _regen_button("ir_skeleton", "btn_regen_ir_skeleton")
        btn_regen_strict = _regen_button("cpp_strict", "btn_regen_cpp_strict")
        btn_regen_heuristic = _regen_button("cpp_heuristic", "btn_regen_cpp_heuristic")
        btn_regen_pseudo = _regen_button("pseudo_c", "btn_regen_pseudo_c")
        btn_regen_c_skeleton = _regen_button("c_skeleton", "btn_regen_c_skeleton")
        btn_regen_merged = _regen_button("merged_cpp", "btn_regen_merged_cpp")

        asm_skel_page, self.asm_skeleton_editor, self.asm_skeleton_find_bar, \
            self.asm_skeleton_highlighter, self.lbl_asm_skeleton = self._make_skeleton_page(
                theme_name, [self.btn_build_asm_skeleton, self.btn_regen_asm_skeleton])
        ir_skel_page, self.ir_skeleton_editor, self.ir_skeleton_find_bar, \
            self.ir_skeleton_highlighter, self.lbl_ir_skeleton = self._make_skeleton_page(
                theme_name, [self.btn_build_ir_skeleton,
                             self.btn_cpp_strict_track,
                             self.btn_cpp_heuristic_track, self.btn_pseudo_c_track,
                             self.btn_c_skeleton_track,
                             self.btn_merged_track, self.btn_regen_ir_skeleton])
        strict_page, self.cpp_strict_editor, self.cpp_strict_find_bar, \
            self.cpp_strict_highlighter, self.lbl_cpp_strict = self._make_track_page(
                theme_name, btn_regen_strict)
        heur_page, self.cpp_heuristic_editor, self.cpp_heuristic_find_bar, \
            self.cpp_heuristic_highlighter, self.lbl_cpp_heuristic = self._make_track_page(
                theme_name, btn_regen_heuristic)
        pseudo_page, self.pseudo_c_editor, self.pseudo_c_find_bar, \
            self.pseudo_c_highlighter, self.lbl_pseudo_c = self._make_track_page(
                theme_name, btn_regen_pseudo)
        c_skeleton_page, self.c_skeleton_editor, self.c_skeleton_find_bar, \
            self.c_skeleton_highlighter, self.lbl_c_skeleton = self._make_track_page(
                theme_name, btn_regen_c_skeleton)
        merged_page, self.merged_cpp_editor, self.merged_cpp_find_bar, \
            self.merged_cpp_highlighter, self.lbl_merged_cpp = self._make_track_page(
                theme_name, btn_regen_merged)
        self._skeleton_source: tuple | None = None
        self._skeleton_status_timer = QTimer(self)
        self._skeleton_status_timer.setSingleShot(True)
        self._skeleton_status_timer.setInterval(250)
        self._skeleton_status_timer.timeout.connect(self._update_skeleton_status)
        self.asm_editor.textChanged.connect(self._skeleton_status_timer.start)

        arduino_page = self._make_arduino_page(theme_name)

        self.main_tabs = QTabWidget()
        self.main_tabs.setUsesScrollButtons(True)
        self.main_tabs.setElideMode(Qt.TextElideMode.ElideRight)
        self.main_tabs.setMinimumWidth(260)
        # Вкладочная модель по требованию: постоянных страниц больше нет,
        # сначала — пустая область с подсказкой; страницы добавляются,
        # когда открывают файл их типа (см. _ensure_main_page).
        self._page_placeholders: list = []
        self._page_specs: dict = {
            "asm": (asm_page, tr("tab_asm"), "Ассемблерный листинг с комментариями (GNU ASM)"),
            "arduino": (arduino_page, tr("tab_arduino"), ""),
            "asm_skeleton": (asm_skel_page, tr("tab_asm_skeleton"), ""),
            "ir_skeleton": (ir_skel_page, tr("tab_ir_skeleton"), ""),
            "strings": (strings_widget, tr("tab_strings"), ""),
            "hex": (hex_widget, tr("tab_hex_entropy"), ""),
            "graph": (graph_widget, tr("tab_graph"), ""),
            "notes": (self._make_notes_page(theme_name), tr("tab_notes"), ""),
            "cpp_strict": (strict_page, tr("tab_cpp_strict"), ""),
            "cpp_heuristic": (heur_page, tr("tab_cpp_heuristic"), ""),
            "pseudo_c": (pseudo_page, tr("tab_pseudo_c"), tr("tip_pseudo_c_track")),
            "c_skeleton": (c_skeleton_page, tr("tab_c_skeleton"), tr("tip_c_skeleton_track")),
            "merged_cpp": (merged_page, tr("tab_merged_cpp"), tr("tip_merged_track")),
        }
        # Виджеты пула до первого добавления во вкладки не должны висеть детьми
        # окна в (0, 0) с дефолтной геометрией: StringsWidget/HexEntropyWidget
        # перекрывали menu bar («Файл»/«Правка») и перехватывали клики и
        # клавиатурный фокус (поле поиска строк). QTabWidget сам показывает
        # страницу при addTab и прячет при removeTab.
        for _pool_widget, _t, _tip in self._page_specs.values():
            _pool_widget.hide()
        self._open_pages: dict = {}
        placeholder = self._make_page_placeholder()
        self._page_placeholders.append(placeholder)
        self.main_tabs.addTab(placeholder, tr("tab_start"))
        # Граф — единственная постоянная вкладка (как до v2): всегда присутствует
        # и не закрывается; файлом проекта он не является.
        _gw, _gt, _gtip = self._page_specs["graph"]
        _gidx = self.main_tabs.addTab(_gw, _gt)
        self.main_tabs.tabBar().setTabButton(
            _gidx, QTabBar.ButtonPosition.RightSide, None)
        # Каждая открытая страница закрывается крестиком (стартовой — нет).
        self.main_tabs.setTabsClosable(True)
        self.main_tabs.tabBar().setTabButton(
            0, QTabBar.ButtonPosition.RightSide, None)
        self.main_tabs.tabCloseRequested.connect(self._on_main_tab_close)
        self.main_tabs.currentChanged.connect(self._on_main_tab_changed)
        self._doc_editors: list = []
        self._doc_theme_name = theme_name
        self._pipeline_actions.extend([self.btn_cpp_strict_track, self.btn_cpp_heuristic_track,
                                       self.btn_pseudo_c_track, self.btn_c_skeleton_track,
                                       self.btn_merged_track,
                                       self.btn_regen_asm_skeleton, self.btn_regen_ir_skeleton,
                                       btn_regen_strict, btn_regen_heuristic,
                                       btn_regen_pseudo, btn_regen_c_skeleton, btn_regen_merged])
        self._clear_skeletons()
        # Производные артефакты сразу пишутся файлами проекта (v2):
        # строки — strings.txt (граф файлом не является — постоянная вкладка).
        if hasattr(strings_widget, "strings_changed"):
            strings_widget.strings_changed.connect(self._on_strings_changed)
        return self.main_tabs

    # -- Автосохранение файловых артефактов проекта --------------------------

    def _project_root(self) -> Path | None:
        root = getattr(self, "current_project_dir", None)
        return Path(root) if root else None

    def _write_if_changed(self, path: Path, text: str) -> bool:
        """Пишет файл только если содержимое изменилось (без трения mtime)."""
        try:
            if path.is_file() and path.read_text(encoding="utf-8", errors="replace") == text:
                return False
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(text, encoding="utf-8")
            return True
        except OSError:
            return False

    def _write_stage_file(self, stage: str, text: str) -> Path | None:
        """Записать результат стадии в её канонический файл проекта.

        Путь — core.artifacts.stage_relpath (те же имена, что пишет
        конвейер). Без открытого проекта — молча None: генерация в
        редакторах от этого не страдает.
        """
        root = self._project_root()
        if root is None or not text:
            return None
        rel = stage_relpath(stage, self._arduino_project_name())
        if rel is None:
            return None
        path = root / rel
        self._write_if_changed(path, text)
        if path.is_file():
            self._refresh_project_files()
            return path
        return None

    def _report_stage_regenerated(self, stage: str, written: Path | None) -> None:
        """Статус-бар после перегенерации: стадия + куда записан файл."""
        tab_keys = {
            "asm": "tab_asm", "asm_skeleton": "tab_asm_skeleton",
            "ir_skeleton": "tab_ir_skeleton", "sketch": "tab_arduino",
            "cpp_strict": "tab_cpp_strict", "cpp_heuristic": "tab_cpp_heuristic",
            "pseudo_c": "tab_pseudo_c", "c_skeleton": "tab_c_skeleton",
            "merged_cpp": "tab_merged_cpp",
        }
        title = tr(tab_keys.get(stage, "tab_asm"))
        msg = f"{tr('status_stage_regenerated')}: {title}"
        if written is not None:
            root = self._project_root()
            try:
                rel = str(written.relative_to(root)) if root is not None else str(written)
            except ValueError:
                rel = str(written)
            msg += f" — {rel}"
        elif self._project_root() is None:
            msg += f" ({tr('status_stage_no_project')})"
        else:
            msg += f" ({tr('status_stage_write_failed')})"
        self.statusBar().showMessage(msg)

    def _on_strings_changed(self, text: str) -> None:
        """Список строк обновился → файл strings.txt проекта."""
        root = self._project_root()
        if root is None:
            return
        if self._write_if_changed(root / "strings.txt", text or ""):
            self._refresh_project_files()

    def _notes_path(self) -> Path | None:
        root = self._project_root()
        return root / "notes.md" if root is not None else None

    def _load_notes_from_disk(self, *, force: bool = False) -> None:
        """Текст notes.md — в редактор заметок (только при смене проекта,
        чтобы не затирать несохранённые правки при частом refresh)."""
        path = self._notes_path()
        editor = getattr(self, "notes_editor", None)
        if path is None or editor is None:
            return
        key = str(path)
        if not force and getattr(self, "_notes_loaded_for", None) == key:
            return
        if path.is_file():
            try:
                text = path.read_text(encoding="utf-8", errors="replace")
            except OSError:
                return
        else:
            text = ""
        editor.blockSignals(True)
        editor.setPlainText(text)
        editor.blockSignals(False)
        self._notes_loaded_for = key

    def _save_notes_now(self) -> None:
        path = self._notes_path()
        editor = getattr(self, "notes_editor", None)
        if path is None or editor is None:
            return
        text = editor.toPlainText()
        if self._write_if_changed(path, text):
            self._notes_loaded_for = str(path)
            self._refresh_project_files()

    def _ensure_project_docs(self) -> None:
        """Офлайн-документация проекта: docs/index.html со ссылками на артефакты.
        Генерируется статично (без сети), переписывается только при изменениях."""
        root = self._project_root()
        if root is None:
            return
        sections = [
            ("Ассемблер", "disasm", (".s", ".asm", ".lst")),
            ("HEX прошивки", "backup", (".hex",)),
            ("Реконструированный C++ и скетчи", "reconstructed_src", (".cpp", ".ino", ".h")),
            ("Документация", "docs", (".html", ".md")),
        ]
        project_name = root.name
        parts = [
            "<!DOCTYPE html><html lang=\"ru\"><head><meta charset=\"utf-8\">",
            f"<title>{project_name} — документация проекта</title>",
            "<style>body{font-family:sans-serif;max-width:900px;margin:2em auto}"
            "code{background:#eee;padding:0 .3em;border-radius:3px}</style></head><body>",
            f"<h1>{project_name}</h1>",
            "<p>Сгенерировано офлайн IDE реконструкции. Файлы проекта:</p>",
        ]
        for title, sub, exts in sections:
            parts.append(f"<h2>{title}</h2><ul>")
            folder = root / sub
            found = []
            if folder.is_dir():
                for p in sorted(folder.rglob("*")):
                    if p.is_file() and p.suffix.lower() in exts:
                        found.append(p)
            for p in found:
                rel = p.relative_to(root).as_posix()
                parts.append(f'<li><a href="../{rel}">{rel}</a></li>')
            if sub == "backup":
                for extra in ("strings.txt", "notes.md"):
                    if (root / extra).is_file():
                        parts.append(f'<li><a href="../{extra}">{extra}</a></li>')
            if not found:
                parts.append("<li><em>пока нет</em></li>")
            parts.append("</ul>")
        parts.append("</body></html>")
        self._write_if_changed(root / "docs" / "index.html", "\n".join(parts))

    def _make_page_placeholder(self) -> QWidget:
        """Стартовая страница без открытого проекта/файла."""
        page = QWidget()
        layout = QVBoxLayout(page)
        label = QLabel(
            "Откройте или создайте проект, затем выберите файл в дереве слева — "
            "здесь появится страница, подходящая его типу:\n\n"
            "• *.s / *.asm — ассемблерный листинг\n"
            "• *.hex — HEX и энтропия\n"
            "• *.cpp — C++ (точные / ASM-скелет / IR-скелет — по имени файла)\n"
            "• *.ino — скетч Arduino\n"
            "• strings.txt — строки прошивки\n"
            "• notes.md — заметки проекта\n\n"
            "Граф вызовов/CFG — постоянная вкладка рядом (не закрывается)."
        )
        label.setAlignment(Qt.AlignmentFlag.AlignTop | Qt.AlignmentFlag.AlignLeft)
        label.setWordWrap(True)
        self._page_placeholder_label = label
        layout.addWidget(label)
        layout.addStretch()
        return page

    def _make_notes_page(self, theme_name: str) -> QWidget:
        """Страница заметок проекта (файл notes.md проекта)."""
        page = QWidget()
        layout = QVBoxLayout(page)
        layout.setContentsMargins(0, 0, 0, 0)
        editor = CodeEditor(theme_name)
        editor.setPlaceholderText("Заметки проекта (notes.md)…")
        self.notes_editor = editor
        # Автосохранение notes.md с дебаунсом (правки в файл проекта).
        self._notes_save_timer = QTimer(self)
        self._notes_save_timer.setSingleShot(True)
        self._notes_save_timer.setInterval(800)
        self._notes_save_timer.timeout.connect(self._save_notes_now)
        editor.textChanged.connect(self._notes_save_timer.start)
        body = QHBoxLayout()
        body.setContentsMargins(0, 0, 0, 0)
        body.setSpacing(0)
        body.addWidget(editor, 1)
        body.addWidget(CodeOverview(editor, page))
        layout.addLayout(body, 1)
        return page

    def _graph_index(self) -> int:
        """Индекс постоянной вкладки графа, -1 если её вдруг нет."""
        spec = self._page_specs.get("graph")
        if spec is None:
            return -1
        return self.main_tabs.indexOf(spec[0])

    def _hide_graph_close_button(self) -> None:
        """У постоянной вкладки графа кнопки закрытия нет (индексы плавают
        из-за placeholder, поэтому прячем заново после структурных изменений)."""
        idx = self._graph_index()
        if idx >= 0:
            self.main_tabs.tabBar().setTabButton(
                idx, QTabBar.ButtonPosition.RightSide, None)

    def _page_index(self, key: str) -> int:
        """Индекс открытой страницы по ключу, -1 если она не открыта.
        Граф — постоянная вкладка вне _open_pages."""
        if key == "graph":
            return self._graph_index()
        return self._open_pages.get(key, -1)

    def _resync_page_indices(self) -> None:
        """Индексы открытых страниц — по фактическим позициям виджетов в вкладках."""
        for k in list(self._open_pages):
            w = self._page_specs.get(k, (None,))[0]
            idx = self.main_tabs.indexOf(w) if w is not None else -1
            if idx >= 0:
                self._open_pages[k] = idx
            else:
                del self._open_pages[k]
        for entry in getattr(self, "_doc_editors", []):
            p = entry.get("path")
            found = -1
            if p:
                for j in range(self.main_tabs.count()):
                    w = self.main_tabs.widget(j)
                    if w is not None and w.property("doc_path") == p:
                        found = j
                        break
            entry["tab_index"] = found
        self._hide_graph_close_button()

    def ensure_main_page(self, key: str) -> int:
        """Открывает (если не открыта) страницу типа key и делает её активной.
        Placeholder-вкладка при этом убирается (она видна только без страниц).
        Граф — исключение: постоянная вкладка, её просто активируют."""
        spec = self._page_specs.get(key)
        if spec is None:
            return -1
        if key == "graph":
            idx = self._graph_index()
            if idx < 0:  # страховка: вернуть постоянную вкладку на место
                idx = self.main_tabs.addTab(spec[0], spec[1])
                self._hide_graph_close_button()
            self.main_tabs.setCurrentIndex(idx)
            return idx
        widget, title, tip = spec
        idx = self.main_tabs.indexOf(widget)
        if idx >= 0:
            self._open_pages[key] = idx
            self.main_tabs.setCurrentIndex(idx)
            return idx
        self._open_pages.pop(key, None)
        self.main_tabs.addTab(widget, title)
        # placeholder больше не нужен, когда есть реальная страница
        self._drop_start_placeholders()
        self._open_pages[key] = self.main_tabs.indexOf(widget)
        self._resync_page_indices()
        if tip:
            self.main_tabs.setTabToolTip(self._open_pages[key], tip)
        self.main_tabs.setCurrentIndex(self._open_pages[key])
        return self._open_pages[key]

    def _on_main_tab_changed(self, index: int) -> None:
        """Смена активной страницы (страховка): placeholder не должен жить
        рядом с открытыми страницами — убираем его, если вдруг появился."""
        w = self.main_tabs.widget(index) if 0 <= index < self.main_tabs.count() else None
        if w is not None and w in self._page_placeholders and self._open_pages:
            self.main_tabs.removeTab(index)
            self._page_placeholders.remove(w)
            w.deleteLater()
            self._resync_page_indices()

    def _on_main_tab_close(self, index: int) -> None:
        """Закрытие вкладки по крестику: страница возвращается в пул (не уничтожается,
        removeTab сам reparent'ит виджет); документы уничтожаются.
        Вкладка графа постоянная — закрытие игнорируется."""
        if index == self._graph_index():
            return
        for entry in list(getattr(self, "_doc_editors", [])):
            if entry.get("tab_index") == index:
                self._close_doc_tab(entry)
                self._resync_page_indices()
                return
        key = next((k for k, i in self._open_pages.items() if i == index), None)
        if key is None:
            return
        self.main_tabs.removeTab(index)
        del self._open_pages[key]
        self._resync_page_indices()
        # Ни одной страницы и ни одного документа не осталось — вернуть placeholder.
        has_real = bool(self._open_pages) or any(
            e.get("tab_index", -1) >= 0 for e in getattr(self, "_doc_editors", []))
        has_placeholder = any(
            self.main_tabs.indexOf(w) >= 0 for w in self._page_placeholders)
        # Пока проект открыт, стартовая вкладка не возвращается (остаётся граф).
        if not has_real and not has_placeholder and self._project_root() is None:
            ph = self._make_page_placeholder()
            self._page_placeholders.append(ph)
            self.main_tabs.addTab(ph, tr("tab_start"))
            self.main_tabs.tabBar().setTabButton(
                self.main_tabs.count() - 1, QTabBar.ButtonPosition.RightSide, None)

    def _set_cpp_button_tips(self) -> None:
        self.btn_cpp_strict_track.setToolTip(tr("tip_cpp_strict_track"))
        self.btn_cpp_heuristic_track.setToolTip(tr("tip_cpp_heuristic_track"))
        self.btn_pseudo_c_track.setToolTip(tr("tip_pseudo_c_track"))
        self.btn_c_skeleton_track.setToolTip(tr("tip_c_skeleton_track"))
        self.btn_merged_track.setToolTip(tr("tip_merged_track"))

    def _retranslate_right_tabs(self) -> None:
        for key, idx in list(getattr(self, "_open_pages", {}).items()):
            self.main_tabs.setTabText(idx, tr("tab_" + key) if key != "asm_skeleton" else tr("tab_asm_skeleton"))
        gidx = self._graph_index()
        if gidx >= 0:
            self.main_tabs.setTabText(gidx, tr("tab_graph"))
        self.btn_arduino_evidence.setText(tr("btn_arduino_evidence"))
        self.btn_arduino_generate.setText(tr("btn_arduino_generate"))
        self.btn_arduino_compile.setText(tr("btn_arduino_compile"))
        self._update_arduino_board_label()
        self.btn_build_asm_skeleton.setText(tr("btn_build_skeletons"))
        self.btn_build_ir_skeleton.setText(tr("btn_build_skeletons"))
        for _btn in (getattr(self, "btn_regen_asm_skeleton", None),
                     getattr(self, "btn_regen_ir_skeleton", None),
                     getattr(self, "btn_regen_cpp_strict", None),
                     getattr(self, "btn_regen_cpp_heuristic", None),
                     getattr(self, "btn_regen_pseudo_c", None),
                     getattr(self, "btn_regen_c_skeleton", None),
                     getattr(self, "btn_regen_merged_cpp", None)):
            if _btn is not None:
                _btn.setText(tr("btn_regen_stage"))
                _btn.setToolTip(tr("tip_regen_stage"))
        self.btn_cpp_strict_track.setText(tr("btn_cpp_strict_track"))
        self.btn_cpp_heuristic_track.setText(tr("btn_cpp_heuristic_track"))
        self.btn_pseudo_c_track.setText(tr("btn_pseudo_c_track"))
        self.btn_c_skeleton_track.setText(tr("btn_c_skeleton"))
        self.btn_merged_track.setText(tr("btn_merged_track"))
        self._set_cpp_button_tips()
        self._update_skeleton_status()

    def _apply_skeleton_theme(self, theme_name: str) -> None:
        self._doc_theme_name = theme_name
        # _doc_editors хранит записи-словари {"editor": ..., "tab_index": ..., "path": ...},
        # а не сами редакторы: тему применяем к entry["editor"] (раньше здесь был
        # AttributeError: 'dict' object has no attribute 'apply_theme' при открытой
        # файловой вкладке и смене темы в настройках).
        doc_editors = []
        for entry in getattr(self, "_doc_editors", ()) or ():
            editor = entry.get("editor") if isinstance(entry, dict) else entry
            if editor is not None:
                doc_editors.append(editor)
        for editor in (self.asm_skeleton_editor, self.ir_skeleton_editor,
                       getattr(self, "arduino_editor", None),
                       getattr(self, "cpp_strict_editor", None),
                       getattr(self, "cpp_heuristic_editor", None),
                       getattr(self, "pseudo_c_editor", None),
                       getattr(self, "c_skeleton_editor", None),
                       getattr(self, "merged_cpp_editor", None),
                       *doc_editors):
            apply = getattr(editor, "apply_theme", None) if editor is not None else None
            if callable(apply):
                apply(theme_name)
        if getattr(self, "arduino_highlighter", None) is not None:
            self.arduino_highlighter.set_theme(theme_name)
        self.asm_skeleton_highlighter.set_theme(theme_name)
        self.ir_skeleton_highlighter.set_theme(theme_name)
        for hl_name in ("cpp_strict_highlighter", "cpp_heuristic_highlighter",
                        "pseudo_c_highlighter", "c_skeleton_highlighter",
                        "merged_cpp_highlighter"):
            hl = getattr(self, hl_name, None)
            if hl is not None:
                hl.set_theme(theme_name)

    def _clear_skeletons(self) -> None:
        self._skeleton_source = None
        self.asm_skeleton_editor.clear()
        self.ir_skeleton_editor.clear()
        self.asm_skeleton_editor.setPlaceholderText(tr("ph_skeletons"))
        self.ir_skeleton_editor.setPlaceholderText(tr("ph_skeletons"))
        for editor_name, label_name in (
                ("cpp_strict_editor", "lbl_cpp_strict"),
                ("cpp_heuristic_editor", "lbl_cpp_heuristic"),
                ("pseudo_c_editor", "lbl_pseudo_c"),
                ("c_skeleton_editor", "lbl_c_skeleton"),
                ("merged_cpp_editor", "lbl_merged_cpp")):
            editor = getattr(self, editor_name, None)
            if editor is not None:
                editor.clear()
            label = getattr(self, label_name, None)
            if label is not None:
                label.setText("")
        self._update_skeleton_status()

    def _skeleton_key(self) -> tuple:
        return (self._get_raw_asm(), self.current_mcu, self.current_f_cpu)

    def _update_skeleton_status(self) -> None:
        if self._skeleton_source is None:
            text = ""
        elif self._skeleton_source != self._skeleton_key():
            text = tr("lbl_skeleton_stale")
        else:
            text = tr("lbl_skeleton_current")
        self.lbl_asm_skeleton.setText(text)
        self.lbl_ir_skeleton.setText(text)

    def _function_names_for_analysis(self) -> tuple[dict, dict]:
        """Имена функций для кода и отдельно гипотезы слоя [AUTO] для скелетов."""
        # Эвристические имена слоя [AUTO] в код не попадают, только пометкой в скелетах.
        names, hypotheses = {}, {}
        for address in self.analysis_db.functions:
            try:
                key = int(address, 16)
            except ValueError:
                continue
            names[key] = str(self.analysis_db.resolve_function_name(address, hidden_layers=("auto",))["name"])
            resolved = self.analysis_db.resolve_function_name(address)
            if resolved["layer"] == "auto":
                hypotheses[key] = str(resolved["name"])
        return names, hypotheses

    def _build_ir(self) -> IRProgram | None:
        """Строит IR из текущего ASM и обновляет обе вкладки скелетов."""
        raw_asm = self._get_raw_asm()
        names, hypotheses = self._function_names_for_analysis()
        try:
            program = build_ir_program(
                raw_asm, mcu_type=self.current_mcu, f_cpu=self.current_f_cpu, function_names=names
            )
        except ValueError as exc:
            QMessageBox.information(self, tr("tab_ir_skeleton"), str(exc))
            return None
        except Exception as exc:
            QMessageBox.critical(self, tr("tab_ir_skeleton"), str(exc))
            return None
        self.asm_skeleton_editor.setPlainText(render_asm_skeleton(program, hypotheses))
        self.ir_skeleton_editor.setPlainText(
            render_ir_listing(program, {}, list(program.problems), hypotheses)
        )
        self._skeleton_source = (raw_asm, self.current_mcu, self.current_f_cpu)
        self._update_skeleton_status()
        self._update_arduino_board_label()
        debug_dock = getattr(self, "debug_monitor_widget", None)
        if debug_dock is not None:
            debug_dock.bind_program(program)
        return program

    def _jump_from_skeleton(self, token: str) -> None:
        match = re.fullmatch(r"L_([0-9A-F]{4,6})", token)
        self._jump_to_asm_target(f"0x{match.group(1)}" if match else token)

    def action_build_skeletons(self, show_tab: str = ASM_SKELETON_TAB) -> bool:
        if self._build_ir() is None:
            return False
        # скелеты — стадии конвейера: их файлы в папке проекта обновляются
        # при каждом построении (как strict.cpp и т.д. у треков)
        self._write_stage_file("asm_skeleton", self.asm_skeleton_editor.toPlainText())
        self._write_stage_file("ir_skeleton", self.ir_skeleton_editor.toPlainText())
        self.ensure_main_page(str(show_tab) or ASM_SKELETON_TAB)
        self.statusBar().showMessage(tr("status_skeletons_built"))
        return True



    def _dual_track_program(self):
        """IRProgram из текущего ASM (через _build_ir) или None с диалогом."""
        built = self._build_ir()
        return built

    def action_show_strict_track(self) -> bool:
        """Строгий трек плана v2: доказанный лифтинг + SMT по блокам (вкладка)."""
        program = self._dual_track_program()
        if program is None:
            return False
        lift = lift_program(program, semantic=False)
        strict_text = lift.code
        user_note = ""
        try:
            from core.analysis.user_code import classify_program, filter_lifted_code
            _cls = classify_program(program)
            if _cls.user:
                strict_text = filter_lifted_code(lift.code, _cls.excluded_addrs)
                strict_text = ("// Только пользовательский код: тела ядра/библиотек/"
                               "загрузчика исключены (code_map.json в папке проекта).\n"
                               + strict_text)
                user_note = (f" · пользовательский код: {len(_cls.user)} функций, "
                             f"исключено тел {len(_cls.excluded_addrs)}")
        except Exception:
            pass  # классификация недоступна — показываем полный лифтинг
        # читаемая презентация на границе показа/записи: SSA-имена движка
        # остаются в движке (SMT), пользователю — обычные переменные
        try:
            strict_text = readable_cpp_code(strict_text)
        except Exception:
            pass
        self.cpp_strict_editor.setPlainText(strict_text)
        self._write_stage_file("cpp_strict", strict_text)
        counts = {"native_ok": 0, "native_partial": 0, "fallback_ir": 0}
        for st in lift.statuses or []:
            key = str(st.get("status") or "")
            if key in counts:
                counts[key] += 1
        smt_text = ""
        try:
            report = check_blocks(lift.sidecar, program=program, timeout_ms=2000,
                                  run_cbmc=False)
            c = report.counts
            smt_text = (f" · SMT proven={c.get('SMT_PROVEN', 0)} "
                        f"refuted={c.get('SMT_REFUTED', 0)} unknown={c.get('UNKNOWN', 0)}"
                        f" · CBMC {report.cbmc.get('status', 'UNKNOWN')}")
        except Exception as exc:  # SMT в GUI — бейдж, не причина падать
            smt_text = f" · SMT недоступен: {exc}"
        self.lbl_cpp_strict.setText(
            f"Строгий трек: native_ok={counts['native_ok']} "
            f"partial={counts['native_partial']} fallback={counts['fallback_ir']}"
            + user_note + smt_text)
        self.ensure_main_page(CPP_STRICT_TAB)
        self.statusBar().showMessage(tr("tab_cpp_strict"))
        return True

    def action_show_heuristic_track(self) -> bool:
        """Эвристический трек: полная программа с догадками GUESS (вкладка)."""
        program = self._dual_track_program()
        if program is None:
            return False
        heur = build_heuristic_cpp(program, f_cpu=self.current_f_cpu)
        heur_text = heur.code
        try:
            heur_text = readable_cpp_code(heur_text)
        except Exception:
            pass
        self.cpp_heuristic_editor.setPlainText(heur_text)
        self._write_stage_file("cpp_heuristic", heur_text)
        _hcls = getattr(heur, "classification", None)
        _hnote = ""
        if _hcls is not None and _hcls.user:
            _hnote = (f" · пользовательский код: {len(_hcls.user)} функций, "
                      f"исключено тел {len(_hcls.excluded_addrs)} "
                      f"(ядро {len(_hcls.core)}, библиотеки {len(_hcls.library)}, "
                      f"недостижимых {len(_hcls.unreachable)})")
        elif _hcls is not None:
            _diag = (_hcls.diagnostics[0][:170] if _hcls.diagnostics
                     else "setup/loop не определены")
            _hnote = f" · ⚠ фильтр кода не сработал: {_diag}"
        self.lbl_cpp_heuristic.setText(
            f"Эвристический трек (UNVERIFIED): догадок {len(heur.guesses)}, "
            f"TODO(native) {'есть' if heur.has_todo() else 'отсутствуют'}" + _hnote)
        self.ensure_main_page(CPP_HEURISTIC_TAB)
        self.statusBar().showMessage(tr("tab_cpp_heuristic"))
        return True

    def action_show_pseudo_c_track(self) -> bool:
        """Псевдо-C: читаемое представление прошивки (вкладка)."""
        program = self._dual_track_program()
        if program is None:
            return False
        lift = lift_program(program, semantic=False)
        pseudo_code = build_pseudo_c(program, lift)
        self.pseudo_c_editor.setPlainText(pseudo_code)
        self._write_stage_file("pseudo_c", pseudo_code)
        counts = {"native_ok": 0, "native_partial": 0, "fallback_ir": 0}
        for st in lift.statuses or []:
            key = str(st.get("status") or "")
            if key in counts:
                counts[key] += 1
        self.lbl_pseudo_c.setText(
            f"Псевдо-C (не собирать): ✓={counts['native_ok']} "
            f"⚠={counts['native_partial']} ?={counts['fallback_ir']}")
        self.ensure_main_page(PSEUDO_C_TAB)
        self.statusBar().showMessage(tr("tab_pseudo_c"))
        return True

    def action_show_c_skeleton_track(self) -> bool:
        """C-скелет: вся программа одним читаемым C-файлом (вкладка)."""
        program = self._dual_track_program()
        if program is None:
            return False
        try:
            heur = build_heuristic_cpp(program, f_cpu=self.current_f_cpu)
            c_skeleton_text = build_c_skeleton(program, heur, f_cpu=self.current_f_cpu)
        except Exception as exc:
            QMessageBox.critical(self, tr("tab_c_skeleton"), str(exc))
            return False
        self.c_skeleton_editor.setPlainText(c_skeleton_text)
        self._write_stage_file("c_skeleton", c_skeleton_text)
        self.lbl_c_skeleton.setText(
            f"C-скелет: функций {len(getattr(heur, 'sections', None) or ())}, "
            f"догадок {len(getattr(heur, 'guesses', None) or ())}, "
            f"TODO(native) {'есть' if heur.has_todo() else 'отсутствуют'}")
        self.ensure_main_page(C_SKELETON_TAB)
        self.statusBar().showMessage(tr("tab_c_skeleton"))
        return True

    # -- IDE-инструменты вариантов: компиляция текущего, сборка всех HEX,
    #    хост-запуск, зависимости, профиль -----------------------------------

    def _project_sketch_dir(self) -> Path | None:
        """Каталог скетча проекта (reconstructed_src, плоско) или None."""
        root = self._project_root()
        if root is None:
            return None
        rel = stage_relpath("cpp_strict", self._arduino_project_name())
        return (root / rel).parent if rel else None

    def _doc_stage(self, doc_path: str) -> str | None:
        """Каноническая стадия файла документа дерева проекта или None.

        Канонические файлы стадий (strict.cpp / heuristic.cpp / merged.cpp /
        c_skeleton.c / pseudo.c / <проект>.ino / asm_skeleton.asm /
        ir_skeleton.txt / disasm/firmware.asm) мапятся на стадии
        core.artifacts; любой другой .ino напрямую в каталоге скетча —
        тоже стадия sketch. Иначе None (не файл стадии; reconstructed.cpp —
        обычный документ, не трек).
        """
        root = self._project_root()
        if root is None or not doc_path:
            return None
        try:
            target = Path(doc_path).resolve()
        except OSError:
            return None
        project_name = self._arduino_project_name()
        for stage in STAGES:
            rel = stage_relpath(stage, project_name)
            if not rel:
                continue
            try:
                if (root / rel).resolve() == target:
                    return stage
            except OSError:
                continue
        sketch_dir = self._project_sketch_dir()
        if sketch_dir is None:
            return None
        try:
            same_dir = target.parent == sketch_dir.resolve()
        except OSError:
            return None
        if not same_dir:
            return None
        if target.suffix == ".ino":
            return STAGE_SKETCH
        return None

    def _variant_for_doc_path(self, doc_path: str) -> str | None:
        """Вариант компиляции по пути документа дерева проекта.

        Стадии C++-треков и скетч мапятся на варианты; стадии скелетов
        (asm_skeleton / ir_skeleton) и asm — не варианты компиляции → None.
        """
        return {
            STAGE_CPP_STRICT: "strict",
            STAGE_CPP_HEURISTIC: "heuristic",
            STAGE_MERGED_CPP: "merged",
            STAGE_C_SKELETON: "c_skeleton",
            STAGE_PSEUDO_C: "pseudo",
            STAGE_SKETCH: "sketch",
        }.get(self._doc_stage(doc_path) or "")

    def _current_variant_editor(self):
        """(variant, editor) текущей открытой страницы или (None, None).

        Страница пула — по _open_pages; если текущая вкладка — документ
        дерева проекта (strict.cpp/heuristic.cpp/… открыто из дерева, а не
        трековой кнопкой), вариант определяется по каноническому пути файла
        стадии, а редактором служит редактор документ-вкладки.
        """
        mapping = {
            "cpp_strict": ("strict", "cpp_strict_editor"),
            "cpp_heuristic": ("heuristic", "cpp_heuristic_editor"),
            "merged_cpp": ("merged", "merged_cpp_editor"),
            "c_skeleton": ("c_skeleton", "c_skeleton_editor"),
            "pseudo_c": ("pseudo", "pseudo_c_editor"),
            "arduino": ("sketch", "arduino_editor"),
        }
        tabs = getattr(self, "_open_pages", None) or {}
        idx = self.main_tabs.currentIndex() if hasattr(self, "main_tabs") else -1
        key = next((k for k, i in tabs.items() if i == idx), None)
        if key in mapping:
            variant, attr = mapping[key]
            return variant, getattr(self, attr, None)
        widget = self.main_tabs.currentWidget() if hasattr(self, "main_tabs") else None
        doc_path = str(widget.property("doc_path") or "") if widget is not None else ""
        if doc_path:
            for entry in getattr(self, "_doc_editors", ()) or ():
                if entry.get("path") == doc_path:
                    variant = self._variant_for_doc_path(doc_path)
                    editor = entry.get("editor")
                    if variant and editor is not None:
                        return variant, editor
                    break
        return None, None

    def _adopt_doc_editor_text(self, variant: str, editor) -> None:
        """Перенести текст документ-вкладки варианта в pool-редактор.

        Нужно только для sketch: его pool-действие (action_arduino_compile)
        читает текст pool-редактора, а пользователь видит и правит
        документ-вкладку — без синхронизации скомпилировался бы не тот текст.
        Прочие варианты идут в worker напрямую с текстом переданного редактора.
        Синхронизируем лишь когда pool показывает .ino (при native не трогаем
        pool вообще).
        """
        if editor is None:
            return
        if variant == "sketch":
            pool = getattr(self, "arduino_editor", None)
            if pool is not None and editor is not pool \
                    and getattr(self, "_arduino_source_kind", "ino") == "ino":
                text = editor.toPlainText()
                pool.setPlainText(text)
                texts = getattr(self, "_arduino_texts", None)
                if isinstance(texts, dict):
                    texts["ino"] = text

    def _variant_compile_prereqs(self, variant: str) -> Path | None:
        """Общие проверки компиляции варианта; возвращает build-каталог или None."""
        if not self.current_project_dir:
            QMessageBox.warning(self, tr("title_attention"), tr("msg_create_or_open_project"))
            return None
        prof = get_mcu_profile(self.current_mcu) or {}
        if prof.get("architecture") != "avr":
            QMessageBox.information(
                self, tr("title_compile_cpp"),
                tr("msg_cpp_compile_avr_only").format(self.current_mcu))
            return None
        sketch_dir = self._project_sketch_dir()
        if sketch_dir is None:
            QMessageBox.warning(self, tr("title_attention"), tr("msg_sketch_dir_unknown"))
            return None
        return sketch_dir / "build"

    def action_compile_current_variant(self) -> None:
        """Компиляция варианта ТЕКУЩЕЙ вкладки в HEX."""
        variant, editor = self._current_variant_editor()
        if variant is None:
            self.action_compile_cpp()
            return
        if variant in ("sketch", "sketch_ready"):
            self._adopt_doc_editor_text("sketch", editor)
            self.action_arduino_compile()
            return
        code = editor.toPlainText() if editor is not None else ""
        if not code.strip():
            QMessageBox.warning(self, tr("title_attention"), tr("msg_variant_empty"))
            return
        build_dir = self._variant_compile_prereqs(variant)
        if build_dir is None:
            return
        self._start_worker(
            "compile_cpp", tr("status_compile_progress"),
            compiler=self.compiler, cpp_code=code,
            output_hex=build_dir / f"{variant}.hex",
            mcu_type=self.current_mcu, f_cpu=self.current_f_cpu,
            variant=variant, include_dirs=(str(build_dir.parent),))

    def action_check_current_syntax(self) -> None:
        """Проверка синтаксиса варианта ТЕКУЩЕЙ вкладки."""
        variant, editor = self._current_variant_editor()
        if variant is None:
            self.action_check_cpp_syntax()
            return
        if variant in ("sketch", "sketch_ready"):
            self._adopt_doc_editor_text("sketch", editor)
            self.action_arduino_compile()
            return
        code = editor.toPlainText() if editor is not None else ""
        if not code.strip():
            QMessageBox.warning(self, tr("title_attention"), tr("msg_variant_empty"))
            return
        sketch_dir = self._project_sketch_dir()
        self._start_worker(
            "check_syntax", "Проверка синтаксиса C++ (avr-g++ -fsyntax-only)...",
            compiler=self.compiler, cpp_code=code,
            mcu_type=self.current_mcu, f_cpu=self.current_f_cpu,
            variant=variant,
            include_dirs=(str(sketch_dir),) if sketch_dir is not None else ())

    def action_run_current_variant(self) -> None:
        """Хост-запуск варианта ТЕКУЩЕЙ вкладки (хост-g++ + стабы, таймаут)."""
        variant, editor = self._current_variant_editor()
        if variant is None or editor is None:
            QMessageBox.information(
                self, tr("btn_run_variant"),
                tr("msg_open_variant_tab_to_run"))
            return
        code = editor.toPlainText()
        if not code.strip():
            QMessageBox.warning(self, tr("title_attention"), tr("msg_variant_empty"))
            return
        self._start_worker(
            "run_variant", tr("status_run_variant"),
            source_text=code, timeout_s=5.0, loop_calls=1, variant=variant)

    def action_build_all_variants(self) -> None:
        """Собрать HEX всех вариантов каталога скетча проекта."""
        sketch_dir = self._project_sketch_dir()
        if sketch_dir is None or not sketch_dir.is_dir():
            QMessageBox.warning(
                self, tr("title_attention"),
                tr("msg_no_sketch_dir_build_tracks"))
            return
        from core.arduino_compiler import ArduinoCliCompiler

        fqbn = self._ensure_board_fqbn() or ""
        original_sha = None
        try:
            from core.artifacts import sha256_file

            _orig = self.pm.get_original_firmware_path() if hasattr(self, "pm") else None
            if _orig:
                original_sha = sha256_file(_orig)
        except Exception:
            original_sha = None
        self._start_worker(
            "build_all_variants", tr("status_build_all_variants"),
            sketch_dir=str(sketch_dir), build_dir=str(sketch_dir / "build"),
            cpp_compiler=self.compiler,
            arduino_compiler=ArduinoCliCompiler.from_config(),
            mcu_type=self.current_mcu, f_cpu=self.current_f_cpu,
            board_id=getattr(self, "current_board_id", "") or "",
            fqbn=fqbn, original_sha256=original_sha,
            project_dir=str(self.current_project_dir) if self.current_project_dir else "")

    def action_show_dependencies(self) -> None:
        """Диалог зависимостей: заголовки вариантов × тулчейны × ядро Arduino."""
        sources: dict[str, str] = {}
        sketch_dir = self._project_sketch_dir()
        file_map = (("strict", "strict.cpp"), ("heuristic", "heuristic.cpp"),
                    ("merged", "merged.cpp"), ("c_skeleton", "c_skeleton.c"))
        editor_map = {"strict": "cpp_strict_editor", "heuristic": "cpp_heuristic_editor",
                      "merged": "merged_cpp_editor", "c_skeleton": "c_skeleton_editor",
                      "sketch": "arduino_editor"}
        for name, filename in file_map:
            candidate = (sketch_dir / filename) if sketch_dir else None
            if candidate is not None and candidate.is_file():
                sources[name] = candidate.read_text(encoding="utf-8", errors="replace")
            else:
                editor = getattr(self, editor_map[name], None)
                text = editor.toPlainText() if editor is not None else ""
                if text.strip():
                    sources[name] = text
        if sketch_dir is not None and sketch_dir.is_dir():
            for ino in sorted(sketch_dir.glob("*.ino")):
                sources["sketch"] = ino.read_text(encoding="utf-8", errors="replace")
                break
        if not sources:
            editor = getattr(self, "arduino_editor", None)
            text = editor.toPlainText() if editor is not None else ""
            if text.strip():
                sources["sketch"] = text
        if not sources:
            QMessageBox.information(
                self, tr("btn_dependencies"),
                tr("msg_no_variants_for_deps"))
            return
        from core.arduino_compiler import ArduinoCliCompiler

        report = dependency_report(
            sources, toolchain=getattr(self, "toolchain", None),
            arduino_compiler=ArduinoCliCompiler.from_config(),
            board_id=getattr(self, "current_board_id", "") or "")
        DependenciesDialog(report, self, on_install=self.action_install_libraries).exec()

    def action_install_libraries(self, names) -> None:
        """Установка отсутствующих библиотек через arduino-cli (кнопка в диалоге
        «Зависимости»). Сеть — только после явного подтверждения пользователя;
        сами имена дополнительно санитизируются перед worker'ом."""
        clean = sanitize_library_names(names)
        if not clean:
            return
        answer = QMessageBox.question(
            self, tr("btn_dependencies"),
            tr("dep_install_confirm").format(names=", ".join(clean)))
        if answer != QMessageBox.StandardButton.Yes:
            return
        self._start_worker(
            "install_libraries", tr("dep_install_libraries"), libraries=clean)

    def action_show_profiler(self) -> None:
        """Профиль прошивки: статика IR сразу, динамический прогон — воркером."""
        program = self._dual_track_program()
        if program is None:
            return
        self._pending_static_profile = profile_program(program)
        self._start_worker(
            "profile_execution", tr("status_profiler"),
            raw_asm=self._get_raw_asm(), mcu_type=self.current_mcu,
            f_cpu=self.current_f_cpu, max_steps=20000)

    def action_show_merged_track(self) -> bool:
        """Merged-трек DREAD-1/2/3 (вкладка): синхронно, кап мутантов ограничен."""
        program = self._dual_track_program()
        if program is None:
            return False
        try:
            strict_lift = lift_program(program, semantic=False)
            heur = build_heuristic_cpp(program, f_cpu=self.current_f_cpu)
            report = run_dread(program, strict_lift, heur, max_mutants=60)
        except Exception as exc:
            QMessageBox.critical(self, tr("tab_merged_cpp"), str(exc))
            return False
        merged_text = report["merged_code"]
        try:
            merged_text = readable_cpp_code(merged_text)
        except Exception:
            pass
        self.merged_cpp_editor.setPlainText(merged_text)
        self._write_stage_file("merged_cpp", merged_text)
        d2 = report.get("dread2") or {}
        d3 = report.get("dread3") or {}
        sketch_note = ""
        try:
            sketch = build_ready_sketch(program, report["merged_code"],
                                        report.get("provenance") or {}, report,
                                        check_host=False,
                                        classification=getattr(heur, "classification", None))
            sketch_note = f" · скетч {sketch['label']}"
        except Exception:
            sketch_note = " · скетч: не собран"
        d2_counts: dict[str, int] = {}
        for _f in (d2.get("functions") or {}).values():
            _v = str(_f.get("verdict") or "?")
            d2_counts[_v] = d2_counts.get(_v, 0) + 1
        d2_note = "".join(f" {_k}={d2_counts[_k]}" for _k in sorted(d2_counts))
        skipped_note = (f" пропущено={len(d2.get('skipped') or {})}"
                        if d2.get("skipped") else "")
        self.lbl_merged_cpp.setText(
            f"DREAD {report['verdict']}: сравнено {d2.get('compared', 0)}{d2_note}, "
            f"покрытие {report.get('coverage_ratio')}, "
            f"мутантов {d3.get('killed', 0)}/{d3.get('evaluated', 0)}"
            f" (unknown {d3.get('unknown', 0)}){skipped_note}{sketch_note}")
        self.ensure_main_page(MERGED_CPP_TAB)
        self.statusBar().showMessage(tr("tab_merged_cpp"))
        return True

    # -- Перегенерация стадий и пересборка папок проекта ----------------------

    def action_regenerate_stage(self, stage: str) -> None:
        """Кнопка «Перегенерировать» стадии: пересчёт из текущего ASM, показ
        вкладки и запись результата в папку проекта (пути файла стадии —
        core.artifacts.stage_relpath; те же имена, что у конвейера)."""
        if stage == "asm":
            self.ensure_main_page("asm")
            self._regenerate_asm_stage()
            return
        if stage == "sketch":
            self.action_arduino_generate()
            return
        if stage in ("asm_skeleton", "ir_skeleton"):
            if self._build_ir() is None:
                return
            editor = (self.asm_skeleton_editor if stage == "asm_skeleton"
                      else self.ir_skeleton_editor)
            written = self._write_stage_file(stage, editor.toPlainText())
            self.ensure_main_page(ASM_SKELETON_TAB if stage == "asm_skeleton"
                                  else IR_SKELETON_TAB)
            self._report_stage_regenerated(stage, written)
            return
        show = {
            "cpp_strict": self.action_show_strict_track,
            "cpp_heuristic": self.action_show_heuristic_track,
            "pseudo_c": self.action_show_pseudo_c_track,
            "c_skeleton": self.action_show_c_skeleton_track,
            "merged_cpp": self.action_show_merged_track,
        }.get(stage)
        editors = {
            "cpp_strict": "cpp_strict_editor",
            "cpp_heuristic": "cpp_heuristic_editor",
            "pseudo_c": "pseudo_c_editor",
            "c_skeleton": "c_skeleton_editor",
            "merged_cpp": "merged_cpp_editor",
        }
        if show is None or stage not in editors:
            return
        if not show():  # действие само показало диалог ошибки
            return
        editor = getattr(self, editors[stage], None)
        text = editor.toPlainText() if editor is not None else ""
        written = self._write_stage_file(stage, text)
        self._report_stage_regenerated(stage, written)

    def _regenerate_asm_stage(self) -> None:
        """Стадия ASM: если в проекте есть оригинал прошивки — повторное
        дизассемблирование (воркер дизассемблера; он же пишет
        disasm/firmware.asm и проверяет бит-в-бит). Без HEX-оригинала —
        перерендер текущего листинга (overlay/подмены заново) и запись
        сырого ASM в disasm/firmware.asm."""
        pm = getattr(self, "pm", None)
        orig = None
        if pm is not None and getattr(self, "current_project_dir", None):
            try:
                orig = pm.get_original_firmware_path()
            except Exception:
                orig = None
        if orig is not None:
            self.action_disasm_verify()
            return
        raw = self._get_raw_asm()
        if not raw.strip():
            QMessageBox.information(
                self, tr("tab_asm"),
                tr("msg_asm_empty_open"))
            return
        self._set_raw_asm(raw)
        written = self._write_stage_file("asm", raw)
        self._report_stage_regenerated("asm", written)

    def action_rebuild_project_folders(self) -> None:
        """Пересборка папок проекта: все стадии подряд, файлы перезаписываются.

        Синхронные стадии (скелеты, скетч-основа IR, строгий трек, эвристика,
        псевдо-C, merged) пересчитываются здесь же; скетч (.ino/native.cpp)
        генерирует воркер arduino_generate, как по кнопке «Скетч». Файл
        стадии ASM перезаписывается текущим листингом (повторное
        дизассемблирование — отдельная кнопка на вкладке ASM).
        """
        if not self._get_raw_asm().strip():
            QMessageBox.information(
                self, tr("tab_asm"),
                tr("msg_asm_empty_open"))
            return
        written: list[str] = []

        def _note(stage: str, text: str) -> None:
            path = self._write_stage_file(stage, text)
            if path is not None:
                written.append(path.name)

        if self._build_ir() is None:
            return  # диалог ошибки уже показан; без IR остальные стадии бессмысленны
        _note("asm_skeleton", self.asm_skeleton_editor.toPlainText())
        _note("ir_skeleton", self.ir_skeleton_editor.toPlainText())
        _note("asm", self._get_raw_asm())
        for stage, show, editor_name in (
                ("cpp_strict", self.action_show_strict_track, "cpp_strict_editor"),
                ("cpp_heuristic", self.action_show_heuristic_track, "cpp_heuristic_editor"),
                ("pseudo_c", self.action_show_pseudo_c_track, "pseudo_c_editor"),
                ("c_skeleton", self.action_show_c_skeleton_track, "c_skeleton_editor"),
                ("merged_cpp", self.action_show_merged_track, "merged_cpp_editor")):
            if show():
                editor = getattr(self, editor_name, None)
                if editor is not None:
                    _note(stage, editor.toPlainText())
        self.action_arduino_generate()
        self._refresh_project_files()
        note = tr("status_folders_rebuilt")
        if written:
            note += f": {', '.join(sorted(set(written)))}"
        if self._project_root() is None:
            note += f" ({tr('status_stage_no_project')})"
        self.statusBar().showMessage(note)



    def _make_arduino_page(self, theme_name: str) -> QWidget:
        page = QWidget()
        layout = QVBoxLayout(page)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(2)
        header = QHBoxLayout()
        header.setContentsMargins(4, 2, 6, 2)
        header.setSpacing(4)
        self.btn_arduino_evidence = QPushButton(tr("btn_arduino_evidence"))
        self.btn_arduino_evidence.setToolTip(tr("tip_arduino_tab"))
        self.btn_arduino_evidence.clicked.connect(lambda _=False: self.action_arduino_evidence())
        self.btn_arduino_generate = QPushButton(tr("btn_arduino_generate"))
        self.btn_arduino_generate.setToolTip(tr("tip_arduino_tab"))
        self.btn_arduino_generate.clicked.connect(lambda _=False: self.action_arduino_generate())
        self.btn_arduino_compile = QPushButton(tr("btn_arduino_compile"))
        self.btn_arduino_compile.setToolTip(tr("tip_arduino_tab"))
        self.btn_arduino_compile.clicked.connect(lambda _=False: self.action_arduino_compile())
        for button in (self.btn_arduino_evidence, self.btn_arduino_generate,
                       self.btn_arduino_compile):
            button.setStyleSheet("padding: 1px 6px; font-size: 11px;")
            header.addWidget(button)
        self.lbl_arduino_board = QLabel()
        self.lbl_arduino_board.setSizePolicy(QSizePolicy.Policy.Ignored, QSizePolicy.Policy.Preferred)
        header.addWidget(self.lbl_arduino_board, 1)
        layout.addLayout(header)

        # Переключатель источников Arduino-страницы: сгенерированный скетч (.ino)
        # и поднятый лифтером native.cpp — раньше native_code в GUI не показывался.
        toggle_row = QHBoxLayout()
        toggle_row.setContentsMargins(4, 0, 6, 0)
        toggle_row.setSpacing(4)
        self._arduino_sources = QButtonGroup(self)
        self._arduino_sources.setExclusive(True)
        self.btn_arduino_ino = QPushButton("Скетч (.ino)")
        self.btn_arduino_native = QPushButton("native.cpp")
        for btn, kind in ((self.btn_arduino_ino, "ino"), (self.btn_arduino_native, "native")):
            btn.setCheckable(True)
            btn.setStyleSheet("padding: 1px 6px; font-size: 11px;")
            btn.clicked.connect(lambda _=False, k=kind: self._show_arduino_source(k))
            self._arduino_sources.addButton(btn)
            toggle_row.addWidget(btn)
        self.btn_arduino_ino.setChecked(True)
        toggle_row.addStretch(1)
        layout.addLayout(toggle_row)
        self._arduino_texts: dict[str, str] = {"ino": "", "native": ""}
        self._arduino_source_kind = "ino"

        self.arduino_editor = CodeEditor(theme_name=theme_name, comment_prefix="//")
        self.arduino_editor.setLineWrapMode(QPlainTextEdit.LineWrapMode.NoWrap)
        self.arduino_editor.setPlaceholderText(tr("ph_arduino"))
        self.arduino_highlighter = CppHighlighter(self.arduino_editor.document(), theme_name=theme_name)
        arduino_body = QHBoxLayout()
        arduino_body.setContentsMargins(0, 0, 0, 0)
        arduino_body.setSpacing(0)
        arduino_body.addWidget(self.arduino_editor, 1)
        self.arduino_overview = CodeOverview(self.arduino_editor, page)
        arduino_body.addWidget(self.arduino_overview)
        layout.addLayout(arduino_body, 1)
        self._pipeline_actions.extend([
            self.btn_arduino_evidence, self.btn_arduino_generate,
            self.btn_arduino_compile])
        return page

    def _update_arduino_board_label(self) -> None:
        label = getattr(self, "lbl_arduino_board", None)
        if label is None:
            return
        board = self.current_board_id or "—"
        fqbn = self._ensure_board_fqbn(prompt=False) or "FQBN не выбран"
        label.setText(f"{board} · {fqbn}")
        label.setToolTip(tr("tip_arduino_tab"))

    def _arduino_project_name(self) -> str:
        if self.current_project_dir:
            return self.current_project_dir.name
        return "sketch"

    def _arduino_kwargs(self) -> dict:
        names, _hypotheses = self._function_names_for_analysis()
        return {
            "raw_asm": self._get_raw_asm(),
            "mcu_type": self.current_mcu,
            "f_cpu": self.current_f_cpu,
            "board_id": self.current_board_id or "",
            "project_name": self._arduino_project_name(),
            "function_names": names,
            "project_dir": str(self.current_project_dir) if self.current_project_dir else None,
            "project_manager": self.pm,
            "signature_db": self._signature_db,
            "original_sha256": (self.pm.get_metadata().get("sha256") or "")
            if self.current_project_dir else "",
        }

    def action_arduino_evidence(self) -> None:
        if not self._get_raw_asm().strip():
            QMessageBox.information(self, tr("tab_arduino"), tr("ph_arduino"))
            return
        self._start_worker("arduino_evidence", tr("status_arduino_evidence"), **self._arduino_kwargs())

    def action_arduino_generate(self) -> None:
        if not self._get_raw_asm().strip():
            QMessageBox.information(self, tr("tab_arduino"), tr("ph_arduino"))
            return
        self._start_worker("arduino_generate", tr("status_arduino_generated"), **self._arduino_kwargs())

    def _pick_board_fqbn(self):
        """Диалог выбора платы для сборки скетча.

        Пресеты с известным FQBN (предвыбор — текущий board_id или подсказка
        по MCU проекта) либо ручной FQBN для плат вне пресетов/ядер.
        Возвращает (board_id|None, fqbn|None); None целиком — отмена.
        """
        from core.mcu_profiles import boards_with_fqbn, suggest_board_id_for_mcu

        presets = boards_with_fqbn()
        dlg = QDialog(self)
        dlg.setWindowTitle(tr("btn_arduino_compile"))
        layout = QVBoxLayout(dlg)
        layout.addWidget(QLabel(tr("msg_no_board_fqbn")))
        combo = QComboBox()
        for board_id, name, fqbn in presets:
            combo.addItem(f"{name} — {fqbn}", board_id)
        combo.addItem(tr("board_custom_fqbn"), "")
        wanted = getattr(self, "current_board_id", "") or \
            suggest_board_id_for_mcu(getattr(self, "current_mcu", ""))
        if wanted:
            index = combo.findData(wanted)
            if index >= 0:
                combo.setCurrentIndex(index)
        custom_edit = QLineEdit()
        custom_edit.setPlaceholderText("arduino:avr:uno")
        custom_edit.setEnabled(not combo.currentData())
        combo.currentIndexChanged.connect(
            lambda _i: custom_edit.setEnabled(not combo.currentData()))
        layout.addWidget(combo)
        layout.addWidget(custom_edit)
        buttons = QDialogButtonBox(
            QDialogButtonBox.StandardButton.Ok | QDialogButtonBox.StandardButton.Cancel)
        buttons.accepted.connect(dlg.accept)
        buttons.rejected.connect(dlg.reject)
        layout.addWidget(buttons)
        if dlg.exec() != QDialog.DialogCode.Accepted:
            return None
        board_id = str(combo.currentData() or "")
        if board_id:
            return board_id, board_fqbn(board_id)
        custom = custom_edit.text().strip()
        return (None, custom or None)

    def _ensure_board_fqbn(self, *, prompt: bool = True) -> str | None:
        """FQBN для сборки скетча без тупикового предупреждения.

        Порядок: пресет выбранной платы → сохранённый вручную FQBN из
        настроек → (prompt) диалог выбора. Выбор пресета пишется в проект
        (meta board_id), ручной FQBN — в настройки приложения (ключ
        arduino_custom_fqbn). None — плата не выбрана / диалог отменён.
        """
        fqbn = board_fqbn(getattr(self, "current_board_id", "") or "")
        if fqbn:
            return fqbn
        custom = str(config.get("arduino_custom_fqbn", "") or "").strip()
        if custom:
            return custom
        if not prompt:
            return None
        picked = self._pick_board_fqbn()
        if picked is None:
            return None
        board_id, picked_fqbn = picked
        if board_id:
            self.current_board_id = board_id
            try:
                self.pm.update_board_settings(board_id=board_id)
            except Exception:
                pass  # без инициализированного проекта meta писать некуда
            self._update_arduino_board_label()
        elif picked_fqbn:
            config.set("arduino_custom_fqbn", picked_fqbn)
        return picked_fqbn or None

    def action_arduino_compile(self) -> None:
        fqbn = self._ensure_board_fqbn()
        if not fqbn:
            QMessageBox.warning(
                self, tr("btn_arduino_compile"),
                tr("msg_no_board_fqbn"))
            return
        text = self.arduino_editor.toPlainText()
        if not text.strip():
            QMessageBox.information(self, tr("tab_arduino"), tr("ph_arduino"))
            return
        sketch_name = self._arduino_project_name()
        if self.current_project_dir:
            sketch_dir = self.pm.get_sketch_dir(sketch_name)
            staging_parent = self.current_project_dir / ".tmp" / "sketch-build"
        else:
            sketch_dir = self.pm.ensure_temp_dir() / "mcu-ide-sketch" / sketch_name
            staging_parent = self.pm.ensure_temp_dir() / "sketch-build"
        output_dir = (self.current_project_dir / "verification" / "arduino" / "output"
                      if self.current_project_dir else sketch_dir.parent / "output")
        self._start_worker(
            "arduino_compile", tr("status_arduino_compiled"),
            sketch_dir=str(sketch_dir), ino_text=text, fqbn=fqbn,
            sketch_name=sketch_name, staging_parent=str(staging_parent),
            project_dir=str(self.current_project_dir or ""),
            output_dir=str(output_dir), board_id=self.current_board_id or "",
            original_sha256=self._arduino_kwargs()["original_sha256"],
        )

    def action_auto_reconstruct(self) -> None:
        """Реформа R4: последовательный конвейер одной кнопкой."""
        if not self._get_raw_asm().strip():
            QMessageBox.information(self, tr("tab_arduino"), tr("ph_arduino"))
            return
        kwargs = self._arduino_kwargs()
        kwargs["build_sketch"] = True
        self._start_worker("auto_reconstruct", tr("status_reconstruct_progress"), **kwargs)

    def _show_arduino_tab(self) -> None:
        self.ensure_main_page("arduino")

    # --- Arduino-источники (.ino / native.cpp) и документы дерева файлов ---

    def _set_arduino_texts(self, ino: str = "", native: str = "") -> None:
        """Сохранить тексты обоих источников; редактор показывает активный."""
        if ino:
            self._arduino_texts["ino"] = ino
        if native:
            self._arduino_texts["native"] = native
        self._show_arduino_source(self._arduino_source_kind)

    def _show_arduino_source(self, kind: str) -> None:
        """Переключить редактор Arduino-страницы .ino <-> native.cpp (правки сохраняются)."""
        if kind not in ("ino", "native"):
            return
        if kind != self._arduino_source_kind:
            self._arduino_texts[self._arduino_source_kind] = self.arduino_editor.toPlainText()
            self._arduino_source_kind = kind
        if not self._arduino_texts[kind]:
            self._load_arduino_slot_from_disk(kind)
        self.arduino_editor.setPlainText(self._arduino_texts[kind])
        self.btn_arduino_ino.setChecked(kind == "ino")
        self.btn_arduino_native.setChecked(kind == "native")

    def _load_arduino_slot_from_disk(self, kind: str) -> None:
        """Ленивая загрузка пустого слота из файлов проекта (после reopen)."""
        get_dir = getattr(getattr(self, "pm", None), "get_sketch_dir", None)
        if get_dir is None or not getattr(self, "current_project_dir", None):
            return
        try:
            sketch_dir = get_dir(self._arduino_project_name())
        except Exception:
            return
        if sketch_dir is None:
            return
        name = "native.cpp" if kind == "native" else f"{self._arduino_project_name()}.ino"
        path = Path(sketch_dir) / name
        if path.is_file():
            try:
                self._arduino_texts[kind] = path.read_text(encoding="utf-8", errors="replace")
            except OSError:
                pass

    def _read_project_text(self, path: Path) -> str | None:
        try:
            return path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            return None

    def _open_project_file(self, path_str: str) -> None:
        """Открыть файл из дерева проекта (v2+):
        исходники (asm/cpp/c/h/ino, включая native.cpp и скелеты) — собственная
        редактируемая вкладка-файл: несколько файлов одного типа открыты
        одновременно, каждый в своей вкладке (не затирают рабочие редакторы
        инструментов); hex→страница HEX, strings.txt→строки, notes.md→заметки,
        прочее→read-only документ-вкладка. Граф файлом не открывается —
        это постоянная вкладка окна."""
        path = Path(path_str)
        if not path.is_file():
            return
        name = path.name.lower()
        suffix = path.suffix.lower()
        if name == "notes.md":
            self._load_notes_from_disk(force=True)
            self.ensure_main_page("notes")
            return
        if suffix in (".s", ".asm", ".lst", ".cpp", ".c", ".h", ".hpp", ".ino"):
            self._open_file_tab(path)
            return
        if suffix == ".hex":
            self._open_hex_project_file(path)
            return
        if name == "strings.txt":
            text = self._read_project_text(path)
            if text is None:
                return
            if hasattr(self.strings_widget, "load_strings_text"):
                self.strings_widget.load_strings_text(text)
            self.ensure_main_page("strings")
            return
        self._open_document_tab(path)

    def _open_hex_project_file(self, path: Path) -> None:
        """HEX-файл → страница HEX: инспектор бинарника по этому файлу."""
        self.ensure_main_page("hex")
        try:
            from core.analysis.binary_inspector import BinaryInspector

            mcu = getattr(self, "current_mcu", None)
            inspector = BinaryInspector.from_file(path, mcu_type=mcu)
        except Exception as exc:
            self.statusBar().showMessage(f"HEX не загружен: {exc}")
            return
        for widget in (getattr(self, "strings_widget", None),
                       getattr(self, "hex_entropy_widget", None),
                       getattr(self, "hex_widget", None)):
            if widget is not None and hasattr(widget, "set_inspector"):
                widget.set_inspector(inspector)
        self.statusBar().showMessage(f"HEX: {path.name}")

    def _save_file_tab(self, editor, path: Path) -> None:
        """Сохранить редактируемую файловую вкладку обратно в её файл проекта."""
        try:
            path.write_text(editor.toPlainText(), encoding="utf-8")
        except OSError as exc:
            QMessageBox.warning(self, tr("title_file_save"), f"{path.name}: {exc}")
            return
        self.statusBar().showMessage(f"Сохранено: {path}")
        self._refresh_project_files()

    def _doc_kind_buttons(self, kind: str | None, editor=None) -> list:
        """Кнопки специфичного функционала прямо на вкладке-файле дерева.

        Функционал представления доступен при открытии его вкладки, а не
        только через тулбар/pool-страницу: скетч — анализ/сгенерировать/
        собрать/проверить; IR-скелет — весь набор его pool-страницы
        (построить + все треки + перегенерация); ASM-скелет — построить и
        перегенерировать; треки C++ — перегенерировать/скомпилировать/
        проверить синтаксис/запустить. Обычные файлы — без кнопок.
        """
        def _btn(text_key, slot, tip_key=None):
            b = QPushButton(tr(text_key))
            b.setStyleSheet("padding: 1px 6px; font-size: 11px;")
            if tip_key:
                b.setToolTip(tr(tip_key))
            b.clicked.connect(slot)
            return b

        if kind == STAGE_SKETCH:
            def _compile(_=False):
                # Текст документ-вкладки — источник правды для сборки:
                # синхронизируем pool-редактор перед компиляцией (как
                # action_compile_current_variant для sketch).
                self._adopt_doc_editor_text("sketch", editor)
                self.action_arduino_compile()

            def _check(_=False):
                self._adopt_doc_editor_text("sketch", editor)
                self.action_check_current_syntax()

            return [
                _btn("btn_arduino_evidence",
                     lambda _=False: self.action_arduino_evidence(),
                     "tip_arduino_tab"),
                _btn("btn_arduino_generate",
                     lambda _=False: self.action_arduino_generate(),
                     "tip_arduino_tab"),
                _btn("btn_arduino_compile", _compile, "tip_arduino_tab"),
                _btn("btn_verify_current", _check, "tip_compile_current"),
            ]
        if kind == STAGE_IR_SKELETON:
            return [
                _btn("btn_build_skeletons",
                     lambda _=False: self.action_build_skeletons(IR_SKELETON_TAB),
                     "tip_ir_skeleton"),
                _btn("btn_cpp_strict_track",
                     lambda _=False: self.action_show_strict_track(),
                     "tip_cpp_strict_track"),
                _btn("btn_cpp_heuristic_track",
                     lambda _=False: self.action_show_heuristic_track(),
                     "tip_cpp_heuristic_track"),
                _btn("btn_pseudo_c_track",
                     lambda _=False: self.action_show_pseudo_c_track(),
                     "tip_pseudo_c_track"),
                _btn("btn_c_skeleton",
                     lambda _=False: self.action_show_c_skeleton_track(),
                     "tip_c_skeleton_track"),
                _btn("btn_merged_track",
                     lambda _=False: self.action_show_merged_track(),
                     "tip_merged_track"),
                _btn("btn_regen_stage",
                     lambda _=False: self.action_regenerate_stage(STAGE_IR_SKELETON),
                     "tip_regen_stage"),
            ]
        if kind == STAGE_ASM_SKELETON:
            return [
                _btn("btn_build_skeletons",
                     lambda _=False: self.action_build_skeletons(ASM_SKELETON_TAB),
                     "tip_asm_skeleton"),
                _btn("btn_regen_stage",
                     lambda _=False: self.action_regenerate_stage(STAGE_ASM_SKELETON),
                     "tip_regen_stage"),
            ]
        if kind in (STAGE_CPP_STRICT, STAGE_CPP_HEURISTIC, STAGE_PSEUDO_C,
                    STAGE_C_SKELETON, STAGE_MERGED_CPP):
            return [
                _btn("btn_regen_stage",
                     lambda _=False, s=kind: self.action_regenerate_stage(s),
                     "tip_regen_stage"),
                _btn("tbtn_compile_current",
                     lambda _=False: self.action_compile_current_variant(),
                     "tip_compile_current"),
                _btn("btn_check_syntax",
                     lambda _=False: self.action_check_current_syntax()),
                _btn("tbtn_run",
                     lambda _=False: self.action_run_current_variant()),
            ]
        return []

    def _make_doc_header(self, path: Path, buttons: list, on_save=None) -> QWidget:
        """Шапка документ-вкладки: имя файла, кнопки функционала её
        представления (больше трёх уезжают во вторую строку, как на
        скелетных pool-страницах) и «Сохранить» для редактируемых вкладок."""
        outer = QWidget()
        layout = QVBoxLayout(outer)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(2)
        row = QHBoxLayout()
        row.setContentsMargins(4, 2, 4, 2)
        row.setSpacing(4)
        name_label = QLabel(path.name)
        name_label.setToolTip(str(path))
        row.addWidget(name_label)
        row.addStretch()
        for button in buttons[:3]:
            row.addWidget(button)
        if on_save is not None:
            save_btn = QPushButton(tr("btn_save_file"))
            save_btn.clicked.connect(on_save)
            row.addWidget(save_btn)
        layout.addLayout(row)
        if len(buttons) > 3:
            extra = QHBoxLayout()
            extra.setContentsMargins(4, 0, 4, 2)
            extra.setSpacing(4)
            for button in buttons[3:]:
                extra.addWidget(button)
            extra.addStretch(1)
            layout.addLayout(extra)
        return outer

    def _open_file_tab(self, path: Path) -> None:
        """Исходный файл проекта — собственная редактируемая вкладка с кнопкой
        «Сохранить» в свой файл. Несколько файлов одного типа (cpp, ino, asm…)
        открываются одновременно в разных вкладках и не затирают друг друга
        и рабочие редакторы инструментов (треки C++/asm_editor/Arduino)."""
        key = str(path.resolve())
        for idx in range(self.main_tabs.count()):
            w = self.main_tabs.widget(idx)
            if w is not None and w.property("doc_path") == key:
                self.main_tabs.setCurrentIndex(idx)
                return
        try:
            if path.stat().st_size > 5_000_000:
                QMessageBox.warning(self, tr("title_file_too_large"),
                                    tr("msg_file_too_large_open").format(path.name))
                return
            text = path.read_text(encoding="utf-8", errors="replace")
        except OSError as exc:
            QMessageBox.warning(self, tr("title_open_file"), f"{path.name}: {exc}")
            return
        theme_name = getattr(self, "_doc_theme_name", "dark")
        suffix = path.suffix.lower()
        is_asm = suffix in (".asm", ".s", ".lst")
        editor = CodeEditor(theme_name=theme_name,
                            comment_prefix=";" if is_asm else "//")
        editor.setLineWrapMode(QPlainTextEdit.LineWrapMode.NoWrap)
        editor.setPlainText(text)
        if is_asm:
            AsmHighlighter(editor.document(), theme_name=theme_name)
        else:
            CppHighlighter(editor.document(), theme_name=theme_name)
        header = self._make_doc_header(
            path, self._doc_kind_buttons(self._doc_stage(key), editor),
            on_save=lambda _=False, e=editor, p=path: self._save_file_tab(e, p))
        page = QWidget()
        page_layout = QVBoxLayout(page)
        page_layout.setContentsMargins(0, 0, 0, 0)
        page_layout.setSpacing(0)
        page_layout.addWidget(header)
        body = QHBoxLayout()
        body.setContentsMargins(0, 0, 0, 0)
        body.setSpacing(0)
        body.addWidget(editor, 1)
        body.addWidget(CodeOverview(editor, page))
        page_layout.addLayout(body, 1)
        page.setProperty("doc_path", key)
        idx = self.main_tabs.addTab(page, path.name)
        self._doc_editors.append(
            {"editor": editor, "tab_index": idx, "path": key, "editable": True})
        self.main_tabs.setCurrentIndex(idx)
        self.statusBar().showMessage(f"Файл: {path.name}")

    def _open_document_tab(self, path: Path) -> None:
        """Документ из дерева — read-only вкладка следом за открытыми страницами."""
        key = str(path.resolve())
        for idx in range(self.main_tabs.count()):
            w = self.main_tabs.widget(idx)
            if w is not None and w.property("doc_path") == key:
                self.main_tabs.setCurrentIndex(idx)
                return
        try:
            if path.stat().st_size > 5_000_000:
                QMessageBox.warning(self, tr("title_file_too_large"),
                                    tr("msg_doc_too_large_open").format(path.name))
                return
            text = path.read_text(encoding="utf-8", errors="replace")
        except OSError as exc:
            QMessageBox.warning(self, tr("title_open_file"), f"{path.name}: {exc}")
            return
        theme_name = getattr(self, "_doc_theme_name", "dark")
        editor = CodeEditor(theme_name=theme_name, comment_prefix="//")
        editor.setReadOnly(True)
        editor.setLineWrapMode(QPlainTextEdit.LineWrapMode.NoWrap)
        page = QWidget()
        page_layout = QVBoxLayout(page)
        page_layout.setContentsMargins(0, 0, 0, 0)
        page_layout.setSpacing(0)
        # Файл представления (ir_skeleton.txt и т.п.) — read-only вкладка,
        # но со своим функционалом в шапке, как у редактируемых вкладок;
        # обычные документы шапки не получают (как раньше).
        kind_buttons = self._doc_kind_buttons(self._doc_stage(key), editor)
        if kind_buttons:
            page_layout.addWidget(self._make_doc_header(path, kind_buttons))
        body = QHBoxLayout()
        body.setContentsMargins(0, 0, 0, 0)
        body.setSpacing(0)
        body.addWidget(editor, 1)
        body.addWidget(CodeOverview(editor, page))
        page_layout.addLayout(body, 1)
        editor.setPlainText(text)
        suffix = path.suffix.lower()
        if suffix in (".asm", ".s"):
            AsmHighlighter(editor.document(), theme_name=theme_name)
        elif suffix in (".cpp", ".h", ".hpp", ".ino", ".c"):
            CppHighlighter(editor.document(), theme_name=theme_name)
        page.setProperty("doc_path", key)
        idx = self.main_tabs.addTab(page, path.name)
        self._doc_editors.append({"editor": editor, "tab_index": idx, "path": key})
        self.main_tabs.setCurrentIndex(idx)

    def _close_doc_tab(self, entry: dict) -> None:
        """Закрыть документ-вкладку и сдвинуть индексы оставшихся."""
        index = int(entry.get("tab_index", -1))
        page = self.main_tabs.widget(index) if 0 <= index < self.main_tabs.count() else None
        if entry in self._doc_editors:
            self._doc_editors.remove(entry)
        if page is not None:
            self.main_tabs.removeTab(index)
            page.deleteLater()
        for e in self._doc_editors:
            if int(e.get("tab_index", -1)) > index:
                e["tab_index"] -= 1

    def _drop_start_placeholders(self) -> None:
        """Закрыть стартовую вкладку(и): она нужна только до открытия проекта
        (и до первой открытой страницы)."""
        if not hasattr(self, "main_tabs"):
            return
        for ph in list(getattr(self, "_page_placeholders", [])):
            j = self.main_tabs.indexOf(ph)
            if j >= 0:
                self.main_tabs.removeTab(j)
                ph.deleteLater()
            self._page_placeholders.remove(ph)
        self._resync_page_indices()

    def _refresh_project_files(self) -> None:
        """Перестроить дерево файлов проекта (dock слева); вызывается при открытии/смене проекта.
        Также подгружает заметки (при смене проекта) и обновляет офлайн-документацию.
        При открытом проекте стартовая вкладка закрыта."""
        if self._project_root() is not None:
            self._drop_start_placeholders()
        self._load_notes_from_disk()
        self._ensure_project_docs()
        dock = getattr(self, "dock_files", None)
        if dock is not None and hasattr(dock, "refresh_project_files"):
            dock.refresh_project_files(getattr(self, "current_project_dir", None))
        cmd_terminal = getattr(self, "dock_cmd_terminal", None)
        if cmd_terminal is not None and hasattr(cmd_terminal, "set_working_directory"):
            cmd_terminal.set_working_directory(getattr(self, "current_project_dir", None))


def _bullet_list(reasons: list) -> str:
    """Первые 15 причин отказа для диалога."""
    shown = "\n".join(f"• {reason}" for reason in reasons[:15])
    if len(reasons) > 15:
        shown += f"\n… ещё {len(reasons) - 15} (см. вкладку IR-скелет)"
    return shown
