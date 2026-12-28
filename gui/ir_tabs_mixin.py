"""Вкладки «ASM-скелет» и «IR-скелет» правой панели и генерация C++ из IR."""
from __future__ import annotations

import re
from pathlib import Path

from PySide6.QtCore import Qt, QTimer
from PySide6.QtWidgets import (
    QButtonGroup,
    QHBoxLayout,
    QLabel,
    QMessageBox,
    QPlainTextEdit,
    QPushButton,
    QSizePolicy,
    QTabBar,
    QTabWidget,
    QVBoxLayout,
    QWidget,
)

from core.analysis.ir_cpp_emitter import CppEmitResult, emit_cpp
from core.analysis.ir_behavioral_cpp import emit_behavioral_cpp
from core.analysis.ir_exact_emitter import emit_exact_cpp
from core.analysis.ir_listing import render_asm_skeleton, render_ir_listing
from core.analysis.ir_program import IRProgram, build_ir_program
from core.i18n import tr
from gui.highlighters import AsmHighlighter, CppHighlighter
from gui.widgets.code_editor import CodeEditor, FindReplaceBar

# Единая центральная панель вкладок (сверху): все экраны — страницы одного
# QTabWidget; документы из дерева файлов открываются следом (индексы >= MAIN_TABS_COUNT).
MAIN_TAB_ASM = 0
MAIN_TAB_CPP = 1
MAIN_TAB_ARDUINO = 2
MAIN_TAB_ASM_SKELETON = 3
MAIN_TAB_IR_SKELETON = 4
MAIN_TAB_STRINGS = 5
MAIN_TAB_HEX = 6
MAIN_TAB_GRAPH = 7
MAIN_TABS_COUNT = 8
# Совместимые алиасы прежних имён (значения — новые индексы в main_tabs).
ASM_SKELETON_TAB, IR_SKELETON_TAB, CPP_TAB, ARDUINO_TAB = (
    MAIN_TAB_ASM_SKELETON, MAIN_TAB_IR_SKELETON, MAIN_TAB_CPP, MAIN_TAB_ARDUINO)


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
        layout.addWidget(editor, 1)
        return page, editor, find_bar, highlighter, status

    def _build_main_tabs(self, asm_page: QWidget, strings_widget: QWidget,
                         hex_widget: QWidget, graph_widget: QWidget,
                         cpp_page: QWidget, theme_name: str) -> QTabWidget:
        """Единый центральный QTabWidget: ASM/CPP/Arduino/скелеты/строки/hex/граф."""
        self.btn_build_asm_skeleton = QPushButton(tr("btn_build_skeletons"))
        self.btn_build_asm_skeleton.clicked.connect(lambda _=False: self.action_build_skeletons(ASM_SKELETON_TAB))
        self.btn_build_ir_skeleton = QPushButton(tr("btn_build_skeletons"))
        self.btn_build_ir_skeleton.clicked.connect(lambda _=False: self.action_build_skeletons(IR_SKELETON_TAB))
        self.btn_cpp_from_ir = QPushButton(tr("btn_cpp_from_ir"))
        self.btn_cpp_from_ir.clicked.connect(lambda _=False: self.action_generate_cpp_from_ir())
        self.btn_cpp_exact = QPushButton(tr("btn_cpp_exact"))
        self.btn_cpp_exact.clicked.connect(lambda _=False: self.action_generate_cpp_exact())
        self.btn_cpp_io = QPushButton(tr("btn_cpp_io"))
        self.btn_cpp_io.clicked.connect(lambda _=False: self.action_generate_cpp_io())
        self._set_cpp_button_tips()

        asm_skel_page, self.asm_skeleton_editor, self.asm_skeleton_find_bar, \
            self.asm_skeleton_highlighter, self.lbl_asm_skeleton = self._make_skeleton_page(
                theme_name, [self.btn_build_asm_skeleton])
        ir_skel_page, self.ir_skeleton_editor, self.ir_skeleton_find_bar, \
            self.ir_skeleton_highlighter, self.lbl_ir_skeleton = self._make_skeleton_page(
                theme_name, [self.btn_build_ir_skeleton, self.btn_cpp_from_ir, self.btn_cpp_exact,
                             self.btn_cpp_io])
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
        self.main_tabs.addTab(asm_page, tr("tab_asm"))
        self.main_tabs.addTab(cpp_page, tr("tab_cpp"))
        self.main_tabs.addTab(arduino_page, tr("tab_arduino"))
        self.main_tabs.addTab(asm_skel_page, tr("tab_asm_skeleton"))
        self.main_tabs.addTab(ir_skel_page, tr("tab_ir_skeleton"))
        self.main_tabs.addTab(strings_widget, tr("tab_strings"))
        self.main_tabs.addTab(hex_widget, tr("tab_hex_entropy"))
        self.main_tabs.addTab(graph_widget, tr("tab_graph"))
        self.main_tabs.setTabToolTip(MAIN_TAB_ASM, "Ассемблерный листинг с комментариями (GNU ASM)")
        # Документы из дерева файлов добавляются следом с кнопкой закрытия;
        # фиксированным страницам кнопку закрытия не показываем.
        self.main_tabs.setTabsClosable(True)
        for idx in range(MAIN_TABS_COUNT):
            self.main_tabs.tabBar().setTabButton(
                idx, QTabBar.ButtonPosition.RightSide, None)
        self.main_tabs.tabCloseRequested.connect(self._on_main_tab_close)
        self._doc_editors: list = []
        self._doc_theme_name = theme_name
        self.main_tabs.setCurrentIndex(MAIN_TAB_ASM)
        self._pipeline_actions.extend([self.btn_cpp_from_ir, self.btn_cpp_exact, self.btn_cpp_io])
        self._clear_skeletons()
        return self.main_tabs

    def _set_cpp_button_tips(self) -> None:
        self.btn_cpp_from_ir.setToolTip(tr("tip_cpp_from_ir"))
        self.btn_cpp_exact.setToolTip(tr("tip_cpp_exact"))
        self.btn_cpp_io.setToolTip(tr("tip_cpp_io"))

    def _show_cpp_tab(self) -> None:
        self.main_tabs.setCurrentIndex(MAIN_TAB_CPP)

    def _retranslate_right_tabs(self) -> None:
        self.main_tabs.setTabText(MAIN_TAB_ASM, tr("tab_asm"))
        self.main_tabs.setTabText(MAIN_TAB_CPP, tr("tab_cpp"))
        self.main_tabs.setTabText(MAIN_TAB_ARDUINO, tr("tab_arduino"))
        self.main_tabs.setTabText(MAIN_TAB_ASM_SKELETON, tr("tab_asm_skeleton"))
        self.main_tabs.setTabText(MAIN_TAB_IR_SKELETON, tr("tab_ir_skeleton"))
        self.main_tabs.setTabText(MAIN_TAB_STRINGS, tr("tab_strings"))
        self.main_tabs.setTabText(MAIN_TAB_HEX, tr("tab_hex_entropy"))
        self.main_tabs.setTabText(MAIN_TAB_GRAPH, tr("tab_graph"))
        self.btn_arduino_evidence.setText(tr("btn_arduino_evidence"))
        self.btn_arduino_generate.setText(tr("btn_arduino_generate"))
        self.btn_arduino_compile.setText(tr("btn_arduino_compile"))
        self._update_arduino_board_label()
        self.btn_build_asm_skeleton.setText(tr("btn_build_skeletons"))
        self.btn_build_ir_skeleton.setText(tr("btn_build_skeletons"))
        self.btn_cpp_from_ir.setText(tr("btn_cpp_from_ir"))
        self.btn_cpp_exact.setText(tr("btn_cpp_exact"))
        self.btn_cpp_io.setText(tr("btn_cpp_io"))
        self._set_cpp_button_tips()
        self._update_skeleton_status()

    def _apply_skeleton_theme(self, theme_name: str) -> None:
        self._doc_theme_name = theme_name
        for editor in (self.asm_skeleton_editor, self.ir_skeleton_editor,
                       getattr(self, "arduino_editor", None),
                       *getattr(self, "_doc_editors", ())):
            if editor is not None:
                editor.apply_theme(theme_name)
        if getattr(self, "arduino_highlighter", None) is not None:
            self.arduino_highlighter.set_theme(theme_name)
        self.asm_skeleton_highlighter.set_theme(theme_name)
        self.ir_skeleton_highlighter.set_theme(theme_name)

    def _clear_skeletons(self) -> None:
        self._skeleton_source = None
        self.asm_skeleton_editor.clear()
        self.ir_skeleton_editor.clear()
        self.asm_skeleton_editor.setPlaceholderText(tr("ph_skeletons"))
        self.ir_skeleton_editor.setPlaceholderText(tr("ph_skeletons"))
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

    def _build_ir(self) -> tuple[IRProgram, CppEmitResult] | None:
        """Строит IR из текущего ASM и обновляет обе вкладки скелетов."""
        raw_asm = self._get_raw_asm()
        names, hypotheses = self._function_names_for_analysis()
        try:
            program = build_ir_program(
                raw_asm, mcu_type=self.current_mcu, f_cpu=self.current_f_cpu, function_names=names
            )
            result = emit_cpp(program)
        except ValueError as exc:
            QMessageBox.information(self, tr("tab_ir_skeleton"), str(exc))
            return None
        except Exception as exc:
            QMessageBox.critical(self, tr("tab_ir_skeleton"), str(exc))
            return None
        self.asm_skeleton_editor.setPlainText(render_asm_skeleton(program, hypotheses))
        self.ir_skeleton_editor.setPlainText(
            render_ir_listing(program, result.unsupported, result.problems, hypotheses)
        )
        self._skeleton_source = (raw_asm, self.current_mcu, self.current_f_cpu)
        self._update_skeleton_status()
        self._update_arduino_board_label()
        debug_dock = getattr(self, "debug_monitor_widget", None)
        if debug_dock is not None:
            debug_dock.bind_program(program)
        return program, result

    def _jump_from_skeleton(self, token: str) -> None:
        match = re.fullmatch(r"L_([0-9A-F]{4,6})", token)
        self._jump_to_asm_target(f"0x{match.group(1)}" if match else token)

    def action_build_skeletons(self, show_tab: int = ASM_SKELETON_TAB) -> None:
        if self._build_ir() is None:
            return
        self.main_tabs.setCurrentIndex(show_tab)
        self.statusBar().showMessage(tr("status_skeletons_built"))

    def action_generate_cpp_from_ir(self) -> None:
        built = self._build_ir()
        if built is None:
            return
        program, result = built
        if not result.ok:
            reasons = result.problems + [
                f"0x{address:04X} {program.records[address]['mnemonic']}: {why}"
                for address, why in result.unsupported.items()
            ]
            self.main_tabs.setCurrentIndex(IR_SKELETON_TAB)
            QMessageBox.warning(
                self, tr("btn_cpp_from_ir"),
                f"C++ не сгенерирован: часть прошивки нельзя перевести без изменения поведения.\n\n"
                f"{_bullet_list(reasons)}\n\nИсходные инструкции без перевода даёт кнопка "
                f"«{tr('btn_cpp_exact')}».",
            )
            return
        self._insert_ir_cpp(result.code, tr("status_cpp_from_ir"))

    def action_generate_cpp_io(self) -> None:
        """Show an I/O-oriented, still unverified view of the ordinary IR C++."""
        built = self._build_ir()
        if built is None:
            return
        program, emitted = built
        result = emit_behavioral_cpp(program, emitted)
        if not result.ok:
            self.main_tabs.setCurrentIndex(IR_SKELETON_TAB)
            QMessageBox.warning(self, tr("btn_cpp_io"),
                                f"I/O C++ не сгенерирован.\n\n{_bullet_list(list(result.problems))}\n\n"
                                "Отсутствие преобразования не является I/O-проверкой.")
            return
        self._insert_ir_cpp(result.code, tr("status_cpp_io"))

    def action_generate_cpp_exact(self) -> None:
        """Точный вариант: генерация здесь, проверка сборкой — в фоне."""
        built = self._build_ir()
        if built is None:
            return
        program, _ = built
        raw_asm = self._get_raw_asm()
        try:
            result = emit_exact_cpp(program, raw_asm)
        except Exception as exc:
            QMessageBox.critical(self, tr("btn_cpp_exact"), str(exc))
            return
        if not result.ok:
            QMessageBox.warning(
                self, tr("btn_cpp_exact"), f"Точный C++ не сгенерирован.\n\n{_bullet_list(result.problems)}")
            return
        self._start_worker(
            "cpp_exact", tr("status_cpp_exact_progress"), program=program, raw_asm=raw_asm,
            result=result, compiler=self.compiler, source=self._skeleton_key(),
        )

    def _on_cpp_exact(self, result, source: tuple) -> None:
        if source != self._skeleton_key():
            self.statusBar().showMessage(tr("lbl_skeleton_stale"))
            QMessageBox.warning(
                self, tr("btn_cpp_exact"),
                "Пока шла проверка, ASM или МК изменились. Нажмите кнопку ещё раз.")
            return
        code = result.code
        if result.verified is False:
            answer = QMessageBox.warning(
                self, tr("btn_cpp_exact"),
                "Проверка не пройдена: сборка не даёт байты прошивки, поэтому код может вести "
                f"себя иначе.\n\n{result.verify_note}\n\nВставить его всё равно?",
                QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
                QMessageBox.StandardButton.No,
            )
            if answer != QMessageBox.StandardButton.Yes:
                self.statusBar().showMessage(result.verify_note)
                return
        if not result.verified:
            code = f"// ВНИМАНИЕ: сборкой не проверено, байты могут отличаться от прошивки.\n{code}"
        self._insert_ir_cpp(code, f"{tr('status_cpp_exact')} {result.verify_note}".strip())

    def _insert_ir_cpp(self, code: str, status: str) -> None:
        current = self.cpp_editor.toPlainText()
        if current.strip() and self._without_inserted_pins(current) != code:
            answer = QMessageBox.question(
                self, "Заменить код в редакторе C++?",
                f"В редакторе C++ уже есть код. Заменить его кодом из IR?\n{self._cpp_backup_hint('ir')}",
                QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
                QMessageBox.StandardButton.No,
            )
            if answer != QMessageBox.StandardButton.Yes:
                return
        backup = self._backup_cpp_before_replace(code, "ir")
        if backup is None:
            QMessageBox.warning(
                self, tr("btn_cpp_from_ir"),
                "Не удалось сохранить копию текущего кода, поэтому редактор не изменён.",
            )
            return
        self.cpp_editor.setPlainText(code)
        self._refresh_cpp_outline()
        self._show_cpp_tab()
        note = f"{status} Прежний код: {backup}." if backup else status
        self.statusBar().showMessage(note)
        self._request_pin_list(note=note)


    # -- Реформа R2/R3: вкладка Arduino (отдельный артефакт .ino) -------------------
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
        for button in (self.btn_arduino_evidence, self.btn_arduino_generate, self.btn_arduino_compile):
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
        layout.addWidget(self.arduino_editor, 1)
        self._pipeline_actions.extend([
            self.btn_arduino_evidence, self.btn_arduino_generate, self.btn_arduino_compile])
        return page

    def _update_arduino_board_label(self) -> None:
        label = getattr(self, "lbl_arduino_board", None)
        if label is None:
            return
        from core.mcu_profiles import board_fqbn
        board = self.current_board_id or "—"
        fqbn = board_fqbn(self.current_board_id or "") or "FQBN не выбран"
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

    def action_arduino_compile(self) -> None:
        from core.mcu_profiles import board_fqbn
        fqbn = board_fqbn(self.current_board_id or "")
        if not fqbn:
            QMessageBox.warning(
                self, tr("btn_arduino_compile"),
                "Не выбран FQBN платы. Выберите плату Arduino (Uno/Nano/Mega…), "
                "чтобы сборка .ino была определённой.")
            return
        text = self.arduino_editor.toPlainText()
        if not text.strip():
            QMessageBox.information(self, tr("tab_arduino"), tr("ph_arduino"))
            return
        sketch_name = self._arduino_project_name()
        if self.current_project_dir:
            sketch_dir = self.pm.get_sketch_dir(sketch_name)
        else:
            import tempfile
            sketch_dir = Path(tempfile.gettempdir()) / "mcu-ide-sketch" / sketch_name
        output_dir = (self.current_project_dir / "verification" / "arduino" / "output"
                      if self.current_project_dir else sketch_dir.parent / "output")
        self._start_worker(
            "arduino_compile", tr("status_arduino_compiled"),
            sketch_dir=str(sketch_dir), ino_text=text, fqbn=fqbn,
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
        self.main_tabs.setCurrentIndex(ARDUINO_TAB)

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

    def _open_project_file(self, path_str: str) -> None:
        """Открыть файл из дерева проекта: маршруты — Arduino-источники или документ-вкладка."""
        path = Path(path_str)
        if not path.is_file():
            return
        if path.name == "native.cpp":
            try:
                self._arduino_texts["native"] = path.read_text(encoding="utf-8", errors="replace")
            except OSError:
                return
            self._show_arduino_source("native")
            self._show_arduino_tab()
            return
        if path.suffix.lower() == ".ino":
            try:
                self._arduino_texts["ino"] = path.read_text(encoding="utf-8", errors="replace")
            except OSError:
                return
            self._show_arduino_source("ino")
            self._show_arduino_tab()
            return
        self._open_document_tab(path)

    def _open_document_tab(self, path: Path) -> None:
        """Документ из дерева — read-only вкладка следом за фиксированными страницами."""
        key = str(path.resolve())
        for idx in range(MAIN_TABS_COUNT, self.main_tabs.count()):
            if self.main_tabs.widget(idx).property("doc_path") == key:
                self.main_tabs.setCurrentIndex(idx)
                return
        try:
            if path.stat().st_size > 5_000_000:
                QMessageBox.warning(self, "Файл слишком большой",
                                    f"{path.name}: больше 5 МБ — документ не открывается.")
                return
            text = path.read_text(encoding="utf-8", errors="replace")
        except OSError as exc:
            QMessageBox.warning(self, "Открытие файла", f"{path.name}: {exc}")
            return
        theme_name = getattr(self, "_doc_theme_name", "dark")
        editor = CodeEditor(theme_name=theme_name, comment_prefix="//")
        editor.setReadOnly(True)
        editor.setLineWrapMode(QPlainTextEdit.LineWrapMode.NoWrap)
        page = QWidget()
        page_layout = QVBoxLayout(page)
        page_layout.setContentsMargins(0, 0, 0, 0)
        page_layout.setSpacing(0)
        page_layout.addWidget(editor)
        editor.setPlainText(text)
        suffix = path.suffix.lower()
        if suffix in (".asm", ".s"):
            AsmHighlighter(editor.document(), theme_name=theme_name)
        elif suffix in (".cpp", ".h", ".hpp", ".ino", ".c"):
            CppHighlighter(editor.document(), theme_name=theme_name)
        page.setProperty("doc_path", key)
        idx = self.main_tabs.addTab(page, path.name)
        self._doc_editors.append(editor)
        self.main_tabs.setCurrentIndex(idx)

    def _on_main_tab_close(self, index: int) -> None:
        """Закрываются только документ-вкладки; фиксированные страницы не трогаем."""
        if index < MAIN_TABS_COUNT:
            return
        page = self.main_tabs.widget(index)
        self.main_tabs.removeTab(index)
        if page is not None:
            page.deleteLater()

    def _refresh_project_files(self) -> None:
        """Перестроить дерево файлов проекта (dock слева); вызывается при открытии/смене проекта."""
        dock = getattr(self, "dock_files", None)
        if dock is not None and hasattr(dock, "refresh_project_files"):
            dock.refresh_project_files(getattr(self, "current_project_dir", None))


def _bullet_list(reasons: list) -> str:
    """Первые 15 причин отказа для диалога."""
    shown = "\n".join(f"• {reason}" for reason in reasons[:15])
    if len(reasons) > 15:
        shown += f"\n… ещё {len(reasons) - 15} (см. вкладку IR-скелет)"
    return shown
