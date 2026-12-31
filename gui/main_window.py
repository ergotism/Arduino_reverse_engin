# gui/main_window.py
import json
import os
import sys
import tempfile
from pathlib import Path

_curr = Path(__file__).resolve()
ROOT_DIR = _curr.parent.parent
for _p in [_curr] + list(_curr.parents):
    if (_p / "core").exists() and (_p / "core").is_dir():
        ROOT_DIR = _p
        if str(_p) not in sys.path:
            sys.path.insert(0, str(_p))
        break

from PySide6.QtCore import QTimer, Qt
from PySide6.QtGui import QGuiApplication, QKeySequence, QShortcut
from PySide6.QtWidgets import (
    QCheckBox, QComboBox, QDockWidget, QFileDialog, QGridLayout, QHBoxLayout,
    QInputDialog, QLabel, QMainWindow, QMessageBox, QPushButton,
    QSizePolicy, QToolBar, QVBoxLayout, QWidget,
)

from core.ai.ai_orchestrator import AIOrchestrator
from core.ai.firmware_agent import FirmwareAgent
from core.analysis.analysis_db import AnalysisDB
from core.analysis.asm_reachability import analyze_asm_reachability
from core.analysis.binary_inspector import BinaryInspector
from core.analysis.code_tools import find_cpp_definition
from core.analysis.device_desc import DeviceDescription, load_device_description
from core.analysis.firmware_diff import FunctionDiffReport, apply_subtraction_to_db
from core.analysis.signatures import SignatureDatabase
from core.analysis.symbol_importer import apply_imported_symbols, import_symbols_file
from core.backends.base_backend import BaseBackend
from core.backends.registry import default_backend_registry
from core.behavioral_verifier import BehavioralVerifier
from core.config_manager import config
from core.version import __version__
from core.cpp_compiler import CppCompiler, stale_build_reason
from core.emulator.emulator_engine import EmulatorEngine
from core.git_tracker import ProjectGitTracker
from core.hardware_manager import HardwareManager
from core.i18n import tr
from core.mcu_profiles import MCU_PROFILES, get_mcu_profile
from core.project_manager import ProjectManager
from core.toolchain_finder import ToolchainFinder, ToolchainPaths

from gui.highlighters import AsmHighlighter, CppHighlighter
from gui.asm_view_mixin import AsmViewMixin
from gui.icons import create_app_icon
from gui.ir_tabs_mixin import ASM_SKELETON_TAB, IR_SKELETON_TAB, IrTabsMixin
from gui.menu_builder import build_menus
from gui.widgets.project_files import ProjectFilesDock
from gui.pin_list_mixin import PinListMixin
from gui.pipeline_worker import PipelineWorker
from gui.theme_manager import get_theme_stylesheet, normalize_theme_name
from gui.widgets.ai_dock import AIDockWidget
from gui.widgets.code_editor import CodeEditor, FindReplaceBar
from gui.widgets.code_overview import CodeOverview
from gui.widgets.dump_mcu_dialog import DumpMcuDialog
from gui.widgets.firmware_diff_dialog import FirmwareDiffDialog
from gui.widgets.flash_mcu_dialog import FlashMcuDialog
from gui.widgets.git_window import GitWindow
from gui.widgets.problems_dock import ProblemsDockWidget
from gui.widgets.terminal_dock import TerminalDockWidget
from gui.widgets.debug_monitor_dock import DebugMonitorDockWidget
from gui.widgets.graph_widget import GraphWidget
from gui.widgets.about_dialog import AboutDialog
from gui.widgets.help_dialog import HelpDialog
from gui.widgets.hex_entropy_widget import HexEntropyWidget
from gui.widgets.serial_dock import SerialDockWidget
from gui.widgets.settings_dialog import SettingsDialog
from gui.widgets.strings_widget import StringsWidget
from gui.worker_results import WorkerResultsMixin


class MainWindow(AsmViewMixin, IrTabsMixin, PinListMixin, WorkerResultsMixin, QMainWindow):
    def __init__(self, toolchain: ToolchainPaths | None = None, workspace_dir: str | Path | None = None):
        super().__init__()
        self.setWindowTitle(f"{tr('app_title')} · v{__version__}")
        self.setWindowIcon(create_app_icon(128))
        self.resize(1380, 860)

        ws = Path(workspace_dir) if workspace_dir is not None else (ROOT_DIR / "workspace")
        self.pm = ProjectManager(workspace_dir=ws)
        self._point_tempdir()

        self.current_project_dir: Path | None = None
        saved_mcu = str(config.get("default_mcu", "atmega328p"))
        self.current_mcu: str = saved_mcu if saved_mcu in MCU_PROFILES else "atmega328p"
        prof = get_mcu_profile(self.current_mcu) or {}
        self.current_board_id: str | None = None
        self.current_f_cpu: int = int(prof.get("f_cpu", 16_000_000))
        self.analysis_db = AnalysisDB(
            mcu_type=self.current_mcu,
            architecture=str(prof.get("architecture", "avr")),
        )
        self._raw_asm_cache: str = ""
        self._overlay_enabled: bool = False
        self._asm_verbosity: str = str(config.get("analysis_verbosity", "compact"))
        if self._asm_verbosity not in ("compact", "verbose"):
            self._asm_verbosity = "compact"
        self._asm_substitute: bool = bool(config.get("analysis_substitute_operands", False))
        self._asm_hide_auto: bool = bool(config.get("analysis_hide_auto", False))
        self._nav_back: list[int] = []
        self._nav_forward: list[int] = []
        self.disasm_meta: dict | None = None
        self.binary_inspector: BinaryInspector | None = None
        self._device_desc: DeviceDescription | None = None
        self._signature_db: SignatureDatabase | None = None
        self._restore_persisted_databases()
        self.git_tracker: ProjectGitTracker | None = None
        self.agent_history: list[dict[str, str]] = []
        self.worker: PipelineWorker | None = None
        self._pipeline_actions: list = []
        self._pending_disasm_after_dump = False
        self._pending_pin_list: tuple[str, bool] | None = None  # (сообщение, сохранить ли C++)

        self.toolchain = toolchain or self._discover_toolchain()
        self.backend: BaseBackend
        self._backend_ready: bool = False
        self._backend_missing: list[str] = []
        self._init_services()

        self._init_menu()
        self._init_ui()
        self._update_backend_status_label()
        self._refresh_analysis_views()
        self.apply_theme()
        # Сессия пользователя: автоматически открыть последний проект.
        # Только обычный запуск без явного workspace_dir: тесты и встроенные
        # сценарии, передающие каталог явно, автовосстановление не трогает.
        if workspace_dir is None:
            QTimer.singleShot(0, self._restore_last_project_session)

    def _point_tempdir(self) -> None:
        """Весь временный след приложения — внутри проекта (.tmp), а не в
        системном %TEMP%: tempfile.tempdir виден всем воркерам процесса.
        Без открытого проекта — <workspace>/.tmp."""
        try:
            tempfile.tempdir = str(self.pm.ensure_temp_dir())
        except OSError:
            pass

    @staticmethod
    def _discover_toolchain(force_refresh: bool = False) -> ToolchainPaths:
        return ToolchainFinder.find_all_tools(
            custom_bin_dir=config.get("custom_toolchain_dir") or None,
            custom_avrdude_path=config.get("custom_avrdude_path") or None,
            custom_simavr_path=config.get("custom_simavr_path") or None,
            custom_arduino_cli_path=config.get("custom_arduino_cli_path") or None,
            force_refresh=force_refresh,
        )

    @staticmethod
    def _extra_backend_paths() -> dict[str, str | None]:
        return {
            "custom_toolchain_dir": config.get("custom_toolchain_dir") or None,
            "custom_arm_toolchain_dir": config.get("custom_arm_toolchain_dir") or None,
            "custom_rizin_path": config.get("custom_rizin_path") or None,
            "custom_ghidra_dir": config.get("custom_ghidra_dir") or None,
        }

    def _select_backend(self) -> None:
        preferred = str(config.get("preferred_backend", "auto"))
        try:
            self.backend, self._backend_ready, self._backend_missing = (
                default_backend_registry.select_for_mcu(
                    self.current_mcu,
                    preferred=preferred,
                    toolchain=self.toolchain,
                    extra_paths=self._extra_backend_paths(),
                )
            )
        except Exception:
            self.backend, self._backend_ready, self._backend_missing = (
                default_backend_registry.select_for_mcu(
                    self.current_mcu,
                    preferred="auto",
                    toolchain=self.toolchain,
                    extra_paths=self._extra_backend_paths(),
                )
            )
        try:
            # Временные каталоги бэкенда — в проектном .tmp (см. _start_worker).
            self.backend.temp_root = self.pm.ensure_temp_dir()
        except Exception:
            pass

    def _init_services(self) -> None:
        self._select_backend()
        self.compiler = CppCompiler(toolchain=self.toolchain)
        self.verifier = BehavioralVerifier(EmulatorEngine(toolchain=self.toolchain))
        self.hardware = HardwareManager(
            avrdude_path=str(self.toolchain.avrdude) if self.toolchain.avrdude else "avrdude",
            avrdude_conf=self.toolchain.avrdude_conf,
        )
        self.orchestrator = self._build_orchestrator()

    @staticmethod
    def _build_orchestrator() -> AIOrchestrator:
        provider = str(config.get("ai_provider", "offline")).strip().lower()
        api_key = None if provider in ("ollama", "offline") else (config.get(f"{provider}_api_key") or None)
        return AIOrchestrator(
            api_key=api_key,
            model_name=str(config.get("ai_model", "gpt-4o-mini")),
            custom_api_base=config.get("custom_api_base") or None,
            provider=provider,
            local_only=bool(config.get("local_only", False)),
            timeout=float(config.get("ai_timeout", 60)),
        )

    def _build_firmware_agent(self) -> FirmwareAgent:
        mode = str(config.get("agent_mode", "auto"))
        max_steps = int(config.get("agent_max_steps", 12))
        return FirmwareAgent(
            orchestrator=self.orchestrator,
            max_steps=max_steps,
            mode=mode,  # type: ignore[arg-type]
        )

    def _init_menu(self):
        build_menus(self)

    def _init_ui(self):
        theme_name = normalize_theme_name(str(config.get("theme", "dark")))
        # (центральная область — единая панель вкладок, собирается в _build_main_tabs)
        # Отдельные виджеты страниц создаются здесь и передаются в сборщик вкладок.
        asm_container = self._build_asm_page(theme_name)
        self.setCentralWidget(self._build_main_tabs(
            asm_container, self.strings_widget, self.hex_entropy_widget,
            self.graph_widget, theme_name))
        self._build_docks(theme_name)
        self._build_toolbars(theme_name)

    def _build_asm_page(self, theme_name):
        """Страница ASM: шапки с кнопками/опциями overlay, редактор, строки/hex-энтропия/граф."""
        asm_container = QWidget()
        asm_lay = QVBoxLayout(asm_container)
        asm_lay.setContentsMargins(0, 0, 0, 0)
        asm_lay.setSpacing(2)
        asm_header = QHBoxLayout()
        asm_header.setContentsMargins(4, 2, 6, 0)
        asm_header.setSpacing(4)
        self.lbl_tab_asm = QLabel(tr("tab_asm"))
        self.lbl_tab_asm.setToolTip("Ассемблерный листинг с комментариями (GNU ASM)")
        self.lbl_tab_asm.setSizePolicy(QSizePolicy.Policy.Ignored, QSizePolicy.Policy.Preferred)
        self.btn_nav_back = QPushButton("←")
        self.btn_nav_back.setFixedWidth(24)
        self.btn_nav_back.setToolTip("Назад по истории переходов (Alt+Left)")
        self.btn_nav_back.setEnabled(False)
        self.btn_nav_back.clicked.connect(self._nav_asm_back)
        self.btn_nav_fwd = QPushButton("→")
        self.btn_nav_fwd.setFixedWidth(24)
        self.btn_nav_fwd.setToolTip("Вперёд по истории переходов (Alt+Right)")
        self.btn_nav_fwd.setEnabled(False)
        self.btn_nav_fwd.clicked.connect(self._nav_asm_forward)
        self.btn_asm_find = QPushButton("Найти")
        self.btn_asm_find.setStyleSheet("padding: 1px 6px; font-size: 11px;")
        self.btn_asm_find.setToolTip("Поиск по ASM (Ctrl+F)")
        self.btn_asm_find.clicked.connect(lambda: self.asm_find_bar.open_bar(replace=False))
        self.btn_asm_goto = QPushButton("Перейти")
        self.btn_asm_goto.setStyleSheet("padding: 1px 6px; font-size: 11px;")
        self.btn_asm_goto.setToolTip("Перейти к строке, 0x-адресу или метке (Ctrl+G)")
        self.btn_asm_goto.clicked.connect(lambda: self._open_goto_dialog(is_cpp=False))
        self.btn_asm_export = QPushButton(tr("btn_export_renamed_asm"))
        self.btn_asm_export.setStyleSheet("padding: 1px 6px; font-size: 11px;")
        self.btn_asm_export.setToolTip("Экспортировать текущий ASM (с аннотациями и подменами) в отдельный файл")
        self.btn_asm_export.clicked.connect(self.action_export_renamed_asm)
        self.btn_save_asm = QPushButton(tr("btn_save_asm"))
        self.btn_save_asm.setStyleSheet("padding: 1px 6px; font-size: 11px;")
        self.btn_save_asm.clicked.connect(self.action_save_asm)
        # Перегенерация стадии ASM: повторный дизассемблер оригинала (если есть
        # HEX в проекте) или перерендер текущего листинга + запись в disasm/.
        self.btn_regen_asm = QPushButton(tr("btn_regen_stage"))
        self.btn_regen_asm.setStyleSheet("padding: 1px 6px; font-size: 11px;")
        self.btn_regen_asm.setToolTip(tr("tip_regen_stage"))
        self.btn_regen_asm.clicked.connect(
            lambda _=False: self.action_regenerate_stage("asm"))
        asm_header.addWidget(self.btn_nav_back)
        asm_header.addWidget(self.btn_nav_fwd)
        asm_header.addWidget(self.lbl_tab_asm, 1)
        asm_header.addWidget(self.btn_asm_find)
        asm_header.addWidget(self.btn_asm_goto)
        asm_header.addWidget(self.btn_asm_export)
        asm_header.addWidget(self.btn_save_asm)
        asm_header.addWidget(self.btn_regen_asm)
        asm_lay.addLayout(asm_header)

        asm_header2 = QGridLayout()
        asm_header2.setContentsMargins(4, 0, 6, 2)
        asm_header2.setHorizontalSpacing(6)
        asm_header2.setVerticalSpacing(2)
        self.chk_overlay = QCheckBox(tr("btn_overlay_annotations"))
        self.chk_overlay.setStyleSheet("font-size: 11px;")
        self.chk_overlay.setToolTip(
            "Показать комментарии и переименования из AnalysisDB (режим чтения; "
            "клавиши: N, ;, :, X, Enter, P)"
        )
        self.chk_overlay.toggled.connect(self._on_overlay_toggled)
        self.cmb_verbosity = QComboBox()
        self.cmb_verbosity.addItem(tr("verbosity_compact"), "compact")
        self.cmb_verbosity.addItem(tr("verbosity_verbose"), "verbose")
        self.cmb_verbosity.setSizeAdjustPolicy(QComboBox.SizeAdjustPolicy.AdjustToMinimumContentsLengthWithIcon)
        self.cmb_verbosity.setMinimumContentsLength(6)
        v_idx = self.cmb_verbosity.findData(self._asm_verbosity)
        self.cmb_verbosity.setCurrentIndex(v_idx if v_idx >= 0 else 0)
        self.cmb_verbosity.setToolTip("Детализация комментариев автоанализа")
        self.cmb_verbosity.setEnabled(False)
        self.cmb_verbosity.currentIndexChanged.connect(self._on_asm_view_options_changed)
        self.chk_substitute = QCheckBox(tr("chk_substitute_operands"))
        self.chk_substitute.setStyleSheet("font-size: 11px;")
        self.chk_substitute.setChecked(self._asm_substitute)
        self.chk_substitute.setToolTip(
            "Визуально подменять адреса SFR/RAM и имена функций в overlay (firmware.asm не меняется)"
        )
        self.chk_substitute.setEnabled(False)
        self.chk_substitute.toggled.connect(self._on_asm_view_options_changed)
        self.chk_hide_auto = QCheckBox(tr("chk_hide_auto"))
        self.chk_hide_auto.setStyleSheet("font-size: 11px;")
        self.chk_hide_auto.setChecked(self._asm_hide_auto)
        self.chk_hide_auto.setToolTip("Временно скрыть слой [AUTO]")
        self.chk_hide_auto.setEnabled(False)
        self.chk_hide_auto.toggled.connect(self._on_asm_view_options_changed)
        asm_header2.addWidget(self.chk_overlay, 0, 0)
        asm_header2.addWidget(self.cmb_verbosity, 0, 1)
        asm_header2.addWidget(self.chk_substitute, 1, 0)
        asm_header2.addWidget(self.chk_hide_auto, 1, 1)
        asm_header2.setColumnStretch(2, 1)
        asm_lay.addLayout(asm_header2)

        self.asm_editor = CodeEditor(theme_name=theme_name, comment_prefix=";")
        self.asm_editor.setContextMenuPolicy(Qt.ContextMenuPolicy.CustomContextMenu)
        self.asm_editor.customContextMenuRequested.connect(self._show_asm_context_menu)
        self.asm_find_bar = FindReplaceBar(self.asm_editor, asm_container)
        asm_lay.addWidget(self.asm_find_bar)
        self.asm_editor.find_requested.connect(lambda _rep: self.asm_find_bar.open_bar(replace=False))
        self.asm_editor.goto_dialog_requested.connect(lambda: self._open_goto_dialog(is_cpp=False))
        self.asm_editor.goto_requested.connect(self._jump_to_asm_target)
        self.asm_editor.overlay_shortcut_requested.connect(self._on_asm_overlay_shortcut)
        self.asm_editor.bookmark_toggled.connect(self._on_asm_bookmark_toggled)
        self.asm_highlighter = AsmHighlighter(self.asm_editor.document(), theme_name=theme_name)
        asm_body = QHBoxLayout()
        asm_body.setContentsMargins(0, 0, 0, 0)
        asm_body.setSpacing(0)
        asm_body.addWidget(self.asm_editor, 1)
        self.asm_overview = CodeOverview(self.asm_editor, asm_container)
        asm_body.addWidget(self.asm_overview)
        asm_lay.addLayout(asm_body, 1)

        QShortcut(QKeySequence("Alt+Left"), self.asm_editor, activated=self._nav_asm_back)
        QShortcut(QKeySequence("Alt+Right"), self.asm_editor, activated=self._nav_asm_forward)
        QShortcut(QKeySequence("Alt+N"), self.asm_editor, activated=self._asm_rename_at_cursor)
        QShortcut(QKeySequence("Alt+;"), self.asm_editor, activated=lambda: self._asm_edit_comment_at_cursor("eol"))

        self.strings_widget = StringsWidget(self)
        self.strings_widget.string_selected.connect(self._jump_to_hex)
        self.hex_entropy_widget = HexEntropyWidget(self)
        self.graph_widget = GraphWidget(self, theme_name=theme_name)
        self.graph_widget.address_selected.connect(self._jump_to_asm_target)
        return asm_container

    def _build_docks(self, theme_name):
        """Доки вокруг центральной области: файлы проекта, терминалы, проблемы, AI, отладчик, Git-окно."""
        # Дерево файлов проекта слева: файлы открываются вкладками/документами.
        self.dock_files = ProjectFilesDock(self)
        self.dock_files.file_open_requested.connect(self._open_project_file)
        self.addDockWidget(Qt.DockWidgetArea.LeftDockWidgetArea, self.dock_files)
        self.dock_files.refresh_project_files(
            self.current_project_dir if getattr(self, "current_project_dir", None) else None)

        self.dock_terminal = SerialDockWidget(self, theme_name=theme_name)
        self.dock_terminal.setWindowTitle(tr("dock_terminal"))
        self.dock_terminal.setObjectName("dock_terminal")
        self.serial_dock = self.dock_terminal
        self.addDockWidget(Qt.DockWidgetArea.BottomDockWidgetArea, self.dock_terminal)

        self.dock_cmd_terminal = TerminalDockWidget(self, theme_name=theme_name)
        self.dock_cmd_terminal.setWindowTitle(tr("dock_cmd_terminal"))
        self.dock_cmd_terminal.setObjectName("dock_cmd_terminal")
        self.addDockWidget(
            Qt.DockWidgetArea.BottomDockWidgetArea, self.dock_cmd_terminal)
        self.dock_cmd_terminal.hide()

        self.problems_dock = ProblemsDockWidget(self)
        self.addDockWidget(
            Qt.DockWidgetArea.BottomDockWidgetArea, self.problems_dock)
        self.problems_dock.hide()
        self.problems_dock.goto_requested.connect(self._goto_problem)
        self._connect_problems_editor_signals()

        self.ai_dock = AIDockWidget(self, theme_name=theme_name)
        self.ai_dock.run_agent_requested.connect(self._on_dock_run_agent)
        self.ai_dock.stop_agent_requested.connect(self.action_stop_agent)
        self.ai_dock.clear_agent_requested.connect(self.action_clear_agent_chat)
        self.ai_dock.undo_requested.connect(self.action_undo_analysis)
        self.ai_dock.redo_requested.connect(self.action_redo_analysis)
        self.ai_dock.promote_symbol_requested.connect(self.action_promote_symbol)
        self.ai_dock.symbol_activated.connect(self._jump_to_asm_target)
        self.ai_dock.finding_activated.connect(self._jump_to_asm_target)
        self.ai_dock.xref_activated.connect(self._jump_to_asm_target)

        self.dock_ai = QDockWidget(tr("dock_ai"), self)
        self.dock_ai.setWidget(self.ai_dock)
        self.dock_ai.setObjectName("dock_ai")
        self.addDockWidget(Qt.DockWidgetArea.RightDockWidgetArea, self.dock_ai)

        self.debug_monitor_widget = DebugMonitorDockWidget(self, theme_name=theme_name)
        self.dock_debugger = QDockWidget(tr("dock_debugger"), self)
        self.dock_debugger.setWidget(self.debug_monitor_widget)
        self.dock_debugger.setObjectName("dock_debugger")
        self.addDockWidget(Qt.DockWidgetArea.BottomDockWidgetArea, self.dock_debugger)
        self.dock_debugger.hide()

        # Отдельное немодальное окно Git (доступно всегда — с AI и без AI)
        self.git_window = GitWindow(self)
        self.git_widget = self.git_window.git_widget
        self.git_widget.file_restored.connect(self._on_git_file_restored)
        self.git_widget.request_save_before_commit.connect(self._save_all_editors_for_git)

    def _build_toolbars(self, theme_name):
        """Ряды тулбара (МК/панели, конвейер, генерация) и статус-бар; завершает resizeDocks."""
        toolbar = QToolBar("МК и панели")
        self.toolbar_main = toolbar
        toolbar.setObjectName("toolbar_main")
        toolbar.setStyleSheet("QToolButton { padding: 3px 6px; font-size: 11px; }")
        self.addToolBar(toolbar)

        # Файловые действия на тулбар не дублируем — они живут в меню «Файл»;
        # здесь только модель МК, git и свёртка доков (терминал/отладчик/анализ).

        self.mcu_selector = QComboBox()
        self.mcu_selector.setToolTip("Целевой профиль МК / ЭБУ")
        self.mcu_selector.setMaximumWidth(175)
        for key, prof in MCU_PROFILES.items():
            short = f"{key} ({prof.get('architecture', '')})"
            self.mcu_selector.addItem(short, key)
        idx = self.mcu_selector.findData(self.current_mcu)
        if idx >= 0:
            self.mcu_selector.setCurrentIndex(idx)
        self.mcu_selector.currentIndexChanged.connect(self._on_mcu_changed)
        toolbar.addWidget(self.mcu_selector)
        toolbar.addSeparator()
        # Автоанализ / пересборка ASM / AI — в верхний ряд: это главные действия
        # над проектом, а не вторичные операции второго ряда.
        self.act_t_static = toolbar.addAction(tr("tbtn_static"), self.action_static_analyze)
        self.act_t_static.setToolTip(tr("btn_static_analyze"))
        self.act_t_reasm = toolbar.addAction(tr("tbtn_reasm"), self.action_reasm_verify)
        self.act_t_reasm.setToolTip(tr("btn_reasm_verify"))
        self.act_t_ai = toolbar.addAction(tr("tbtn_ai"), self.action_ai_reconstruct)
        self.act_t_ai.setToolTip(tr("btn_ai_reconstruct"))
        toolbar.addSeparator()
        self.act_t_git = toolbar.addAction(tr("btn_open_git"), self.action_open_git_window)

        self.btn_toggle_terminal = QPushButton("⌨")
        self.btn_toggle_terminal.setObjectName("dockToggleBtn")
        self.btn_toggle_terminal.setToolTip(tr("dock_terminal"))
        self.btn_toggle_terminal.setFixedSize(26, 26)
        self.btn_toggle_terminal.setCheckable(True)
        self.btn_toggle_terminal.setChecked(True)
        self.btn_toggle_terminal.clicked.connect(self._toggle_terminal_dock)
        toolbar.addWidget(self.btn_toggle_terminal)

        self.btn_toggle_cmd_terminal = QPushButton(">_")
        self.btn_toggle_cmd_terminal.setObjectName("dockToggleBtn")
        self.btn_toggle_cmd_terminal.setToolTip(tr("dock_cmd_terminal"))
        self.btn_toggle_cmd_terminal.setFixedSize(26, 26)
        self.btn_toggle_cmd_terminal.setCheckable(True)
        self.btn_toggle_cmd_terminal.setChecked(False)
        self.btn_toggle_cmd_terminal.clicked.connect(self._toggle_cmd_terminal_dock)
        toolbar.addWidget(self.btn_toggle_cmd_terminal)
        self.dock_cmd_terminal.visibilityChanged.connect(
            self.btn_toggle_cmd_terminal.setChecked)

        self.btn_toggle_problems = QPushButton("⚠")
        self.btn_toggle_problems.setObjectName("dockToggleBtn")
        self.btn_toggle_problems.setToolTip(tr("dock_problems"))
        self.btn_toggle_problems.setFixedSize(26, 26)
        self.btn_toggle_problems.setCheckable(True)
        self.btn_toggle_problems.setChecked(False)
        self.btn_toggle_problems.clicked.connect(self._toggle_problems_dock)
        toolbar.addWidget(self.btn_toggle_problems)
        self.problems_dock.visibilityChanged.connect(
            self.btn_toggle_problems.setChecked)

        self.btn_toggle_ai = QPushButton("🧠")
        self.btn_toggle_ai.setObjectName("dockToggleBtn")
        self.btn_toggle_ai.setToolTip(tr("dock_ai"))
        self.btn_toggle_ai.setFixedSize(26, 26)
        self.btn_toggle_ai.setCheckable(True)
        self.btn_toggle_ai.setChecked(True)
        self.btn_toggle_ai.clicked.connect(self._toggle_ai_dock)
        toolbar.addWidget(self.btn_toggle_ai)

        self.btn_toggle_debugger = QPushButton("🐛")
        self.btn_toggle_debugger.setObjectName("dockToggleBtn")
        self.btn_toggle_debugger.setToolTip(tr("dock_debugger"))
        self.btn_toggle_debugger.setFixedSize(26, 26)
        self.btn_toggle_debugger.setCheckable(True)
        self.btn_toggle_debugger.setChecked(False)
        self.btn_toggle_debugger.clicked.connect(self._toggle_debugger_dock)
        toolbar.addWidget(self.btn_toggle_debugger)

        self.addToolBarBreak(Qt.ToolBarArea.TopToolBarArea)
        toolbar_pipe = QToolBar("Анализ и сборка")
        toolbar_pipe.setObjectName("toolbar_pipeline")
        toolbar_pipe.setStyleSheet("QToolButton { padding: 3px 6px; font-size: 11px; }")
        self.addToolBar(toolbar_pipe)
        self.toolbar_pipeline = toolbar_pipe

        # Подписи тулбара короткие, полные тексты — в подсказках и меню:
        # длинные подписи переполняли ряд, и кнопки справа обрезались.
        self.act_t_disasm = toolbar_pipe.addAction(tr("tbtn_disasm"), self.action_disasm_verify)
        self.act_t_disasm.setToolTip(tr("btn_disasm_verify"))
        self.act_t_compile = toolbar_pipe.addAction(tr("tbtn_compile"), self.action_compile_cpp)
        self.act_t_compile.setToolTip(tr("btn_compile_cpp"))
        self.act_t_compile_current = toolbar_pipe.addAction(
            tr("tbtn_compile_current"), self.action_compile_current_variant)
        self.act_t_compile_current.setToolTip(tr("tip_compile_current"))
        self.act_t_build_all = toolbar_pipe.addAction(
            tr("tbtn_compile_all"), self.action_build_all_variants)
        self.act_t_build_all.setToolTip(tr("tip_compile_all_variants"))
        self.act_t_run_variant = toolbar_pipe.addAction(
            tr("tbtn_run"), self.action_run_current_variant)
        self.act_t_run_variant.setToolTip(tr("tip_run_variant"))
        self.act_t_verify_io = toolbar_pipe.addAction(tr("tbtn_verify_io"), self.action_verify_io)
        self.act_t_verify_io.setToolTip(tr("btn_verify_io"))
        # Создание скелетов и C++ — отдельный ряд тулбара (страницы скелетов
        # открываются по требованию, кнопки внутри них были недостижимы, а в
        # общем ряду кнопки C++ уезжали за край окна).
        self.addToolBarBreak(Qt.ToolBarArea.TopToolBarArea)
        self.toolbar_generate = QToolBar("Скелеты и C++")
        self.toolbar_generate.setObjectName("toolbar_generate")
        self.toolbar_generate.setStyleSheet("QToolButton { padding: 3px 6px; font-size: 11px; }")
        self.addToolBar(self.toolbar_generate)
        self.act_t_build_asm_skeleton = self.toolbar_generate.addAction(
            tr("act_asm_skeleton"), lambda: self.action_build_skeletons(ASM_SKELETON_TAB))
        self.act_t_build_asm_skeleton.setToolTip(tr("tip_asm_skeleton"))
        self.act_t_build_ir_skeleton = self.toolbar_generate.addAction(
            tr("act_ir_skeleton"), lambda: self.action_build_skeletons(IR_SKELETON_TAB))
        self.act_t_build_ir_skeleton.setToolTip(tr("tip_ir_skeleton"))
        self.act_t_rizin_skeleton = self.toolbar_generate.addAction(
            tr("tbtn_rizin"), self.action_rizin_import)
        self.act_t_rizin_skeleton.setToolTip(tr("tip_rizin_skeleton"))
        # Скетч и представления C++ всех трёх треков — в нижнем ряду.
        self.act_t_arduino_generate = self.toolbar_generate.addAction(
            tr("tbtn_arduino"), self.action_arduino_generate)
        self.act_t_arduino_generate.setToolTip(tr("menu_arduino_generate"))
        self.act_t_cpp_strict = self.toolbar_generate.addAction(
            tr("btn_cpp_strict_track"), self.action_show_strict_track)
        self.act_t_cpp_strict.setToolTip(tr("tip_cpp_strict_track"))
        self.act_t_cpp_heuristic = self.toolbar_generate.addAction(
            tr("btn_cpp_heuristic_track"), self.action_show_heuristic_track)
        self.act_t_cpp_heuristic.setToolTip(tr("tip_cpp_heuristic_track"))
        self.act_t_pseudo_c = self.toolbar_generate.addAction(
            tr("btn_pseudo_c_track"), self.action_show_pseudo_c_track)
        self.act_t_pseudo_c.setToolTip(tr("tip_pseudo_c_track"))
        self.act_t_c_skeleton = self.toolbar_generate.addAction(
            tr("btn_c_skeleton"), self.action_show_c_skeleton_track)
        self.act_t_c_skeleton.setToolTip(tr("tip_c_skeleton_track"))
        # Merged-трек DREAD (лестница замен + верификация) — четвёртый
        # C++-трек нижнего ряда; раньше жил только на странице IR-скелета.
        self.act_t_cpp_merged = self.toolbar_generate.addAction(
            tr("btn_merged_track"), self.action_show_merged_track)
        self.act_t_cpp_merged.setToolTip(tr("tip_merged_track"))
        # Пересборка папок проекта: все стадии подряд + перезапись их файлов.
        self.act_t_rebuild_project_folders = self.toolbar_generate.addAction(
            tr("btn_rebuild_project_folders"), self.action_rebuild_project_folders)
        self.act_t_rebuild_project_folders.setToolTip(tr("tip_rebuild_project_folders"))
        self._pipeline_actions.extend([
            self.act_t_disasm,
            self.act_t_static,
            self.act_t_reasm,
            self.act_t_ai,
            self.act_t_compile,
            self.act_t_compile_current,
            self.act_t_build_all,
            self.act_t_run_variant,
            self.act_t_verify_io,
            self.act_t_build_asm_skeleton,
            self.act_t_build_ir_skeleton,
            self.act_t_rizin_skeleton,
            self.act_t_arduino_generate,
            self.act_t_cpp_strict,
            self.act_t_cpp_heuristic,
            self.act_t_pseudo_c,
            self.act_t_c_skeleton,
            self.act_t_cpp_merged,
            self.act_t_rebuild_project_folders,
        ])

        self.dock_terminal.visibilityChanged.connect(self.btn_toggle_terminal.setChecked)
        self.dock_ai.visibilityChanged.connect(self.btn_toggle_ai.setChecked)
        self.dock_debugger.visibilityChanged.connect(self.btn_toggle_debugger.setChecked)

        self.lbl_backend_status = QLabel()
        self.lbl_backend_status.setStyleSheet("padding: 0 8px; font-size: 11px;")
        self.lbl_backend_status.setSizePolicy(QSizePolicy.Policy.Maximum, QSizePolicy.Policy.Preferred)
        self.statusBar().addPermanentWidget(self.lbl_backend_status)
        self.statusBar().showMessage(tr("status_ready"))

        self.resizeDocks([self.dock_ai], [320], Qt.Orientation.Horizontal)
        self.resizeDocks([self.dock_terminal], [150], Qt.Orientation.Vertical)
        self._fit_initial_geometry()


    def _fit_initial_geometry(self) -> None:
        """Подбирает стартовый размер окна под доступную область экрана (с учётом DPI-масштаба)."""
        screen = QGuiApplication.primaryScreen()
        min_w = max(900, self.minimumSizeHint().width())
        min_h = max(600, self.minimumSizeHint().height())
        if screen is not None:
            avail = screen.availableGeometry()
            w = max(min(min_w, avail.width()), min(1360, max(920, avail.width() - 40)))
            h = max(min(min_h, avail.height()), min(840, max(620, avail.height() - 60)))
            self.resize(w, h)
        else:
            self.resize(max(min_w, 1280), max(min_h, 780))

    def _refresh_simavr_actions(self) -> None:
        """Кнопки I/O-верификации (simavr) активны только при найденном simavr.

        Без эмулятора они бесполезны и только вводят в заблуждение; основной
        путь верификации скетча — SimulIDE-мастер во вкладке Arduino.
        """
        available = bool(getattr(getattr(self, "toolchain", None), "simavr", None))
        tip = "" if available else (
            "Требуется simavr: не найден. Укажите путь в настройках "
            "тулчейна или используйте верификацию SimulIDE во вкладке Arduino.")
        for action in (getattr(self, "act_m_verify_io", None),
                       getattr(self, "act_t_verify_io", None)):
            if action is not None:
                action.setEnabled(available)
                action.setToolTip(tip)

    def _update_backend_status_label(self) -> None:
        state = "OK" if self._backend_ready else "нет утилит"
        mode = "RT" if self.backend.supports_assembly else "RO"
        prof = get_mcu_profile(self.current_mcu) or {}
        freq_txt = f" @ {self.current_f_cpu // 1_000_000} MHz" if (prof.get("architecture") == "avr" and self.current_f_cpu >= 1_000_000) else ""
        ai_prov = str(config.get("ai_provider", "offline")).strip().lower() or "offline"
        self.lbl_backend_status.setText(
            f"MCU: {self.current_mcu}{freq_txt} | Backend: {self.backend.backend_id} [{mode}] ({state}) | AI: {ai_prov}"
        )
        if not self._backend_ready and self._backend_missing:
            self.lbl_backend_status.setToolTip("Отсутствуют: " + ", ".join(self._backend_missing))
        else:
            self.lbl_backend_status.setToolTip(self.backend.display_name)
        self._refresh_simavr_actions()

    def _on_mcu_changed(self) -> None:
        new_mcu = str(self.mcu_selector.currentData() or "atmega328p")
        if new_mcu == self.current_mcu:
            return
        self.current_mcu = new_mcu
        prof = get_mcu_profile(new_mcu) or {}
        self.current_board_id = None
        self.current_f_cpu = int(prof.get("f_cpu", 16_000_000))
        self.analysis_db.mcu_type = new_mcu
        self.analysis_db.architecture = str(prof.get("architecture", "unknown"))
        self._select_backend()
        self._update_backend_status_label()
        self._update_skeleton_status()
        if self.current_project_dir:
            try:
                self.pm.update_board_settings(
                    mcu_type=new_mcu, f_cpu=self.current_f_cpu, clear_board=True
                )
            except (RuntimeError, OSError, ValueError) as exc:
                self.statusBar().showMessage(f"Не удалось сохранить МК в project.json: {exc}")
            if self.pm.get_original_firmware_path() is not None:
                self._reload_binary_inspector()

    def _set_mcu_selector(self, mcu_type: str) -> None:
        idx = self.mcu_selector.findData(mcu_type)
        if idx >= 0:
            self.mcu_selector.blockSignals(True)
            self.mcu_selector.setCurrentIndex(idx)
            self.mcu_selector.blockSignals(False)

    def _refresh_analysis_views(self) -> None:
        self.ai_dock.set_symbols(self.analysis_db.list_resolved_symbols())
        hist_len = len(self.analysis_db.history_summary(limit=500))
        self.ai_dock.set_history_state(self.analysis_db.can_undo, self.analysis_db.can_redo, hist_len)
        self.act_m_undo.setEnabled(self.analysis_db.can_undo)
        self.act_m_redo.setEnabled(self.analysis_db.can_redo)
        self.ai_dock.set_bugs(self.analysis_db.list_findings())
        self.ai_dock.set_xrefs(self.analysis_db.xrefs, name_resolver=self._resolve_addr_label)
        self.graph_widget.set_data(self.analysis_db, self._raw_asm_cache)
        if self._overlay_enabled:
            anchor_addr, anchor_line = self._current_asm_anchor()
            self.asm_editor.setPlainText(self._render_asm_overlay(self._raw_asm_cache))
            self._restore_asm_anchor(anchor_addr, anchor_line)
        self._sync_asm_bookmarks()

    def _resolve_addr_label(self, addr_hex: str) -> str:
        fn = self.analysis_db.functions.get(addr_hex)
        if fn is not None:
            rn = self.analysis_db.resolve_function_name(addr_hex)
            if isinstance(rn, dict) and rn.get("name"):
                return str(rn["name"])
            return fn.original_name
        # Ключи символов имеют вид `global:0x0100`, а не голый адрес.
        for kind in ("global", "variable", "label", "register"):
            key = f"{kind}:{addr_hex}"
            sym = self.analysis_db.symbols.get(key)
            if sym is not None:
                rs = self.analysis_db.resolve_symbol(key)
                if isinstance(rs, dict) and rs.get("name"):
                    return str(rs["name"])
                return sym.original_name
        return ""

    def _analysis_db_busy(self) -> bool:
        """Фоновый автоанализ/агент заменит AnalysisDB своим результатом, и правки пропадут."""
        if self.worker is not None and self.worker.isRunning():
            self.statusBar().showMessage("Дождитесь завершения фоновой задачи.")
            return True
        return False

    def _persist_analysis_db(self) -> None:
        if self.current_project_dir:
            try:
                self.pm.save_analysis_db(self.analysis_db)
            except Exception as exc:
                self.statusBar().showMessage(f"⚠ analysis_db.json не сохранён: {exc}")

    def _report_analysis_db_warning(self) -> None:
        if self.pm.analysis_db_warning:
            QMessageBox.warning(self, tr("title_analysis_db"), self.pm.analysis_db_warning)

    def _reset_agent_session(self) -> None:
        self.agent_history = []
        self.ai_dock.clear_agent_chat()

    def _reload_binary_inspector(self) -> None:
        orig_fw = self.pm.get_original_firmware_path() if self.current_project_dir else None
        if orig_fw is None or not orig_fw.is_file():
            self.binary_inspector = None
        else:
            try:
                self.binary_inspector = BinaryInspector.from_file(orig_fw, mcu_type=self.current_mcu)
            except Exception:
                self.binary_inspector = None
        self.strings_widget.set_inspector(self.binary_inspector)
        self.hex_entropy_widget.set_inspector(self.binary_inspector)

    def _bind_git_tracker(self) -> None:
        if self.current_project_dir and self.current_project_dir.is_dir():
            self.git_tracker = ProjectGitTracker(self.current_project_dir)
        else:
            self.git_tracker = None
        self.git_window.set_tracker(self.git_tracker)

    def _auto_commit(self, message: str) -> None:
        if not config.get("git_auto_commit", True):
            return
        if self.git_tracker is None or not self.git_tracker.is_initialized():
            return
        try:
            self.git_tracker.commit(message)
            self.git_widget.refresh()
        except Exception:
            pass

    def action_open_git_window(self) -> None:
        self.git_window.set_tracker(self.git_tracker)
        self.git_window.show()
        self.git_window.raise_()
        self.git_window.activateWindow()

    def action_open_git_terminal(self) -> None:
        self.git_window.set_tracker(self.git_tracker)
        self.git_window.open_terminal()

    def _jump_to_hex(self, address: int) -> None:
        if self.hex_entropy_widget.goto_address(address):
            self.ensure_main_page("hex")

    def _on_dock_run_agent(self, goal: str, read_only: bool) -> None:
        self.action_run_agent(goal, read_only=read_only, review=self.ai_dock.review_before_apply())

    def action_clear_agent_chat(self) -> None:
        self.agent_history = []
        self.statusBar().showMessage("История диалога AI-агента очищена.")

    def action_save_asm(self) -> None:
        if not self.current_project_dir:
            QMessageBox.warning(self, tr("title_attention"), tr("msg_create_or_open_project"))
            return
        try:
            self.pm.save_disasm(self._get_raw_asm())
        except Exception as exc:
            QMessageBox.critical(self, tr("title_asm_save_error"), str(exc))
            return
        self._auto_commit("Save ASM edits")
        self.statusBar().showMessage("ASM сохранён в проект.")

    # -- активный C++-редактор (legacy-страница reconstructed.cpp удалена) --

    _VARIANT_FILES = {
        "strict": "strict.cpp",
        "heuristic": "heuristic.cpp",
        "merged": "merged.cpp",
        "c_skeleton": "c_skeleton.c",
        "pseudo": "pseudo.c",
    }

    def _active_doc_editor(self):
        """Редактор текущей документ-вкладки дерева проекта или None."""
        tabs = getattr(self, "main_tabs", None)
        if tabs is None:
            return None
        widget = tabs.currentWidget()
        doc_path = str(widget.property("doc_path") or "") if widget is not None else ""
        if not doc_path:
            return None
        for entry in getattr(self, "_doc_editors", ()) or ():
            if isinstance(entry, dict) and entry.get("path") == doc_path:
                return entry.get("editor")
        return None

    def _active_cpp_editor(self):
        """Редактор C++ для compile/check/save/агента: текущий вариант →
        документ-вкладка → heuristic-пул (главная рабочая поверхность C++
        после удаления legacy-страницы reconstructed.cpp)."""
        variant, editor = (None, None)
        current_variant = getattr(self, "_current_variant_editor", None)
        if callable(current_variant):
            try:
                variant, editor = current_variant()
            except Exception:
                variant, editor = None, None
        if editor is not None:
            return variant, editor
        doc_editor = self._active_doc_editor()
        if doc_editor is not None:
            return None, doc_editor
        return None, getattr(self, "cpp_heuristic_editor", None)

    def _active_cpp_text(self) -> str:
        _variant, editor = self._active_cpp_editor()
        return editor.toPlainText() if editor is not None else ""

    def _save_path_for_active_cpp(self, editor) -> Path | None:
        """Куда сохранять текст активного C++: свой файл документ-вкладки,
        канонический файл трека или legacy reconstructed.cpp (фолбэк)."""
        if editor is None or not self.current_project_dir:
            return None
        for entry in getattr(self, "_doc_editors", ()) or ():
            if isinstance(entry, dict) and entry.get("editor") is editor:
                doc_path = entry.get("path")
                if doc_path:
                    return Path(doc_path)
                break
        variant, _current = (None, None)
        current_variant = getattr(self, "_current_variant_editor", None)
        if callable(current_variant):
            try:
                variant, _current = current_variant()
            except Exception:
                variant = None
        filename = self._VARIANT_FILES.get(variant or "")
        if filename:
            return self.pm.src_dir / filename if self.pm.src_dir else None
        return self.pm.src_dir / "reconstructed.cpp" if self.pm.src_dir else None

    def action_save_cpp(self) -> None:
        if not self.current_project_dir:
            QMessageBox.warning(self, tr("title_attention"), tr("msg_create_or_open_project"))
            return
        _variant, editor = self._active_cpp_editor()
        target = self._save_path_for_active_cpp(editor)
        if editor is None or target is None:
            QMessageBox.warning(self, tr("title_attention"), tr("msg_cpp_editor_empty"))
            return
        try:
            target.write_text(editor.toPlainText(), encoding="utf-8")
            self._refresh_project_files()
        except Exception as exc:
            QMessageBox.critical(self, tr("title_cpp_save_error"), str(exc))
            return
        self._auto_commit("Save C++ edits")
        self.statusBar().showMessage("C++ сохранён в проект.")

    def _save_all_editors_for_git(self) -> None:
        if not self.current_project_dir:
            return
        try:
            raw_asm = self._get_raw_asm()
            if raw_asm.strip():
                self.pm.save_disasm(raw_asm)
            cpp_code = self._active_cpp_text()
            if cpp_code.strip():
                self.pm.save_reconstructed_cpp(cpp_code)
            self.pm.save_analysis_db(self.analysis_db)
        except Exception:
            pass

    def _on_git_file_restored(self, rel_path: str) -> None:
        if not self.current_project_dir:
            return
        norm = rel_path.replace("\\", "/")
        if norm.endswith("firmware.asm") and self.pm.asm_dir:
            p = self.pm.asm_dir / "firmware.asm"
            if p.is_file():
                self._set_raw_asm(p.read_text(encoding="utf-8", errors="replace"))
        elif norm.endswith("reconstructed.cpp") and self.pm.src_dir:
            p = self.pm.src_dir / "reconstructed.cpp"
            if p.is_file():
                heur = getattr(self, "cpp_heuristic_editor", None)
                if heur is not None:
                    heur.setPlainText(p.read_text(encoding="utf-8", errors="replace"))
                self.ensure_main_page("cpp_heuristic")
        elif norm.endswith("analysis_db.json"):
            prof = get_mcu_profile(self.current_mcu) or {}
            self.analysis_db = self.pm.load_analysis_db(
                default_mcu=self.current_mcu,
                default_arch=str(prof.get("architecture", "unknown")),
            )
            self._refresh_analysis_views()
            self._report_analysis_db_warning()
        self.statusBar().showMessage(f"Файл восстановлен из Git: {rel_path}")

    def retranslate_ui(self) -> None:
        """Обновляет все видимые тексты главного окна и доков без перезапуска."""
        self.setWindowTitle(f"{tr('app_title')} · v{__version__}")

        self.file_menu.setTitle(tr("menu_file"))
        self.act_m_new.setText(tr("btn_new_project"))
        self.act_m_open_proj.setText(tr("btn_open_project"))
        if getattr(self, "menu_recent_projects", None) is not None:
            self.menu_recent_projects.setTitle(tr("menu_recent_projects"))
            self._refresh_recent_projects_menu()
        self.act_m_open_hex.setText(tr("btn_open_hex"))
        self.act_m_dump.setText(tr("btn_dump_mcu"))
        self.act_m_flash.setText(tr("btn_flash_mcu"))
        self.act_m_exit.setText(tr("menu_exit"))

        self.edit_menu.setTitle(tr("menu_edit"))
        self.act_m_undo.setText(tr("btn_undo_analysis"))
        self.act_m_redo.setText(tr("btn_redo_analysis"))
        self.act_m_clear_auto.setText(tr("btn_clear_auto"))

        self.tools_menu.setTitle(tr("menu_tools"))
        self.act_m_disasm.setText(tr("btn_disasm_verify"))
        self.act_m_static.setText(tr("btn_static_analyze"))
        self.act_m_reasm.setText(tr("btn_reasm_verify"))
        self.act_m_ai.setText(tr("btn_ai_reconstruct"))
        self.act_m_compile.setText(tr("btn_compile_cpp"))
        self.act_m_syntax.setText(tr("btn_check_syntax"))
        self.act_m_compile_current.setText(tr("btn_compile_current"))
        self.act_m_compile_current.setToolTip(tr("tip_compile_current"))
        self.act_m_build_all.setText(tr("btn_compile_all_variants"))
        self.act_m_run_variant.setText(tr("btn_run_variant"))
        self.act_m_dependencies.setText(tr("btn_dependencies"))
        self.act_m_profiler.setText(tr("btn_profiler"))
        self.act_m_verify_io.setText(tr("btn_verify_io"))
        self.act_m_import_sym.setText(tr("btn_import_symbols"))
        self.act_m_load_desc.setText(tr("btn_load_device_desc"))
        self.act_m_load_sigs.setText(tr("btn_load_signatures"))
        self.act_m_extract_sigs_current.setText(tr("btn_extract_signatures_current"))
        self.act_m_extract_sigs_elf.setText(tr("btn_extract_signatures_elf"))
        self.act_m_build_sig_corpus.setText(tr("btn_build_signature_corpus"))
        self.act_m_fw_diff.setText(tr("btn_firmware_diff"))
        self.act_m_rizin_import.setText(tr("btn_rizin_import"))
        self.act_m_git.setText(tr("btn_open_git"))
        self.act_m_git_term.setText(tr("btn_git_terminal"))

        self.act_m_settings.setText(tr("menu_settings"))
        self.act_m_help.setText(tr("menu_help"))
        self.act_m_about.setText(tr("menu_about"))

        self.act_t_disasm.setText(tr("tbtn_disasm"))
        self.act_t_static.setText(tr("tbtn_static"))
        self.act_t_reasm.setText(tr("tbtn_reasm"))
        self.act_t_ai.setText(tr("tbtn_ai"))
        self.act_t_compile.setText(tr("tbtn_compile"))
        self.act_t_compile_current.setText(tr("tbtn_compile_current"))
        self.act_t_compile_current.setToolTip(tr("tip_compile_current"))
        self.act_t_build_all.setText(tr("tbtn_compile_all"))
        self.act_t_build_all.setToolTip(tr("tip_compile_all_variants"))
        self.act_t_run_variant.setText(tr("tbtn_run"))
        self.act_t_run_variant.setToolTip(tr("tip_run_variant"))
        self.act_t_verify_io.setText(tr("tbtn_verify_io"))
        for _act, _tip_key in ((self.act_t_disasm, "btn_disasm_verify"),
                               (self.act_t_static, "btn_static_analyze"),
                               (self.act_t_reasm, "btn_reasm_verify"),
                               (self.act_t_ai, "btn_ai_reconstruct"),
                               (self.act_t_compile, "btn_compile_cpp"),
                               (self.act_t_verify_io, "btn_verify_io")):
            _act.setToolTip(tr(_tip_key))
        self.act_t_build_asm_skeleton.setText(tr("act_asm_skeleton"))
        self.act_t_build_ir_skeleton.setText(tr("act_ir_skeleton"))
        self.act_t_rizin_skeleton.setText(tr("act_rizin_skeleton"))
        self.act_t_arduino_generate.setText(tr("tbtn_arduino"))
        self.act_t_arduino_generate.setToolTip(tr("menu_arduino_generate"))
        self.act_t_cpp_strict.setText(tr("btn_cpp_strict_track"))
        self.act_t_cpp_strict.setToolTip(tr("tip_cpp_strict_track"))
        self.act_t_cpp_heuristic.setText(tr("btn_cpp_heuristic_track"))
        self.act_t_cpp_heuristic.setToolTip(tr("tip_cpp_heuristic_track"))
        self.act_t_pseudo_c.setText(tr("btn_pseudo_c_track"))
        self.act_t_pseudo_c.setToolTip(tr("tip_pseudo_c_track"))
        self.act_t_c_skeleton.setText(tr("btn_c_skeleton"))
        self.act_t_c_skeleton.setToolTip(tr("tip_c_skeleton_track"))
        self.act_t_cpp_merged.setText(tr("btn_merged_track"))
        self.act_t_cpp_merged.setToolTip(tr("tip_merged_track"))
        self.act_t_rebuild_project_folders.setText(tr("btn_rebuild_project_folders"))
        self.act_t_rebuild_project_folders.setToolTip(tr("tip_rebuild_project_folders"))
        self.act_t_git.setText(tr("btn_open_git"))

        self.lbl_tab_asm.setText(tr("tab_asm"))
        self.btn_save_asm.setText(tr("btn_save_asm"))
        self.btn_regen_asm.setText(tr("btn_regen_stage"))
        self.btn_regen_asm.setToolTip(tr("tip_regen_stage"))
        self.btn_asm_export.setText(tr("btn_export_renamed_asm"))
        self.chk_overlay.setText(tr("btn_overlay_annotations"))
        self.chk_substitute.setText(tr("chk_substitute_operands"))
        self.chk_hide_auto.setText(tr("chk_hide_auto"))
        self.cmb_verbosity.setItemText(0, tr("verbosity_compact"))
        self.cmb_verbosity.setItemText(1, tr("verbosity_verbose"))
        self._retranslate_right_tabs()
        self.act_m_build_skeletons.setText(tr("menu_build_skeletons"))
        self.act_m_build_ir_skeleton.setText(tr("act_ir_skeleton"))
        self.act_m_arduino_evidence.setText(tr("menu_arduino_evidence"))
        self.act_m_arduino_generate.setText(tr("menu_arduino_generate"))
        self.act_m_arduino_compile.setText(tr("menu_arduino_compile"))
        self.act_m_simulide_sketch.setText(tr("menu_arduino_simulide_sketch"))
        self.act_m_auto_reconstruct.setText(tr("menu_auto_reconstruct"))
        self.dock_debugger.setWindowTitle(tr("dock_debugger"))
        self.btn_toggle_debugger.setToolTip(tr("dock_debugger"))
        self.act_m_list_pins.setText(tr("menu_list_pins"))
        self.dock_ai.setWindowTitle(tr("dock_ai"))
        self.btn_toggle_terminal.setToolTip(tr("dock_terminal"))
        self.dock_cmd_terminal.setWindowTitle(tr("dock_cmd_terminal"))
        self.btn_toggle_cmd_terminal.setToolTip(tr("dock_cmd_terminal"))
        self.btn_toggle_problems.setToolTip(tr("dock_problems"))
        self.problems_dock.retranslate_ui()
        self.btn_toggle_ai.setToolTip(tr("dock_ai"))

        self.ai_dock.retranslate_ui()
        self.dock_terminal.retranslate_ui()
        self.statusBar().showMessage(tr("status_ready"))

    def _set_pipeline_enabled(self, enabled: bool) -> None:
        for act in self._pipeline_actions:
            act.setEnabled(enabled)
        # Подменю «Недавние проекты» пересобирается динамически — его
        # действия ведём отдельно (список ведёт _refresh_recent_projects_menu).
        for act in getattr(self, "_recent_menu_actions", []) or []:
            act.setEnabled(enabled)
        self.mcu_selector.setEnabled(enabled)
        self.ai_dock.set_agent_busy(not enabled)

    def _start_worker(self, action_name: str, progress_msg: str, **kwargs) -> bool:
        if self.worker is not None and self.worker.isRunning():
            QMessageBox.warning(
                self,
                tr("title_op_running"),
                tr("msg_wait_background_task"),
            )
            return False

        self._set_pipeline_enabled(False)
        # Единая точка TEMP-политики: все фоновые сборки/дизассемблирования
        # кладут временные файлы в проектный .tmp, а не в системный %TEMP%.
        kwargs.setdefault("temp_root", str(self.pm.ensure_temp_dir()))
        worker = PipelineWorker(action_name, progress_msg=progress_msg, **kwargs)
        worker.setParent(self)
        worker.progress.connect(self.statusBar().showMessage)
        worker.result_ready.connect(self._on_worker_finished)
        worker.error.connect(self._on_worker_error)
        worker.finished.connect(self._cleanup_worker)
        self.worker = worker
        worker.start()
        return True

    def _cleanup_worker(self) -> None:
        if self.worker is not None:
            self.worker.deleteLater()
            self.worker = None
        self._set_pipeline_enabled(True)
        if self._pending_disasm_after_dump:
            self._pending_disasm_after_dump = False
            self.action_disasm_verify()
        if self.worker is None:
            self._start_pending_pin_list()

    def apply_theme(self):
        theme_name = normalize_theme_name(str(config.get("theme", "dark")))
        self.setStyleSheet(get_theme_stylesheet(theme_name))
        self.asm_editor.apply_theme(theme_name)
        self.asm_highlighter.set_theme(theme_name)
        self._apply_skeleton_theme(theme_name)
        self.ai_dock.apply_theme(theme_name)
        self.dock_terminal.apply_theme(theme_name)
        self.graph_widget.apply_theme(theme_name)
        if getattr(self, "debug_monitor_widget", None) is not None:
            self.debug_monitor_widget.apply_theme(theme_name)

    def open_settings(self):
        prev_lang = config.get("language")
        prev_tc = (
            config.get("custom_toolchain_dir"),
            config.get("custom_avrdude_path"),
            config.get("custom_simavr_path"),
            config.get("custom_arduino_cli_path"),
            config.get("custom_arm_toolchain_dir"),
            config.get("custom_rizin_path"),
            config.get("custom_ghidra_dir"),
            config.get("preferred_backend"),
        )
        dlg = SettingsDialog(self)
        if dlg.exec():
            self.apply_theme()
            new_tc = (
                config.get("custom_toolchain_dir"),
                config.get("custom_avrdude_path"),
                config.get("custom_simavr_path"),
                config.get("custom_arduino_cli_path"),
                config.get("custom_arm_toolchain_dir"),
                config.get("custom_rizin_path"),
                config.get("custom_ghidra_dir"),
                config.get("preferred_backend"),
            )
            if new_tc != prev_tc:
                self.toolchain = self._discover_toolchain(force_refresh=True)
                self._init_services()
            else:
                self.orchestrator = self._build_orchestrator()

            if not self.current_project_dir:
                def_mcu = str(config.get("default_mcu", "atmega328p"))
                if def_mcu in MCU_PROFILES:
                    self.current_mcu = def_mcu
                    self.current_board_id = None
                    prof = get_mcu_profile(def_mcu) or {}
                    self.current_f_cpu = int(prof.get("f_cpu", 16_000_000))
                    self._set_mcu_selector(def_mcu)
                    self._select_backend()

            self._update_backend_status_label()
            self.ai_dock.agent_review_chk.setChecked(bool(config.get("agent_review_before_apply", True)))
            self.ai_dock.update_ai_mode_banner()
            self.dock_terminal.set_default_baudrate(int(config.get("default_baudrate", 115200)))

            new_verb = str(config.get("analysis_verbosity", "compact"))
            if new_verb in ("compact", "verbose"):
                v_idx = self.cmb_verbosity.findData(new_verb)
                if v_idx >= 0:
                    self.cmb_verbosity.setCurrentIndex(v_idx)
            self.chk_substitute.setChecked(bool(config.get("analysis_substitute_operands", False)))

            if config.get("language") != prev_lang:
                self.retranslate_ui()

            QMessageBox.information(self, "OK", tr("msg_settings_applied"))

    def open_help(self, doc_name=None):
        dlg = HelpDialog(self, initial_doc=doc_name)
        dlg.exec()

    def open_about(self):
        dlg = AboutDialog(self)
        dlg.exec()

    def action_new_project(self):
        name, ok = QInputDialog.getText(self, tr("btn_new_project"), "Имя проекта:")
        if not ok or not name.strip():
            return
        try:
            mcu = self.current_mcu or str(config.get("default_mcu", "atmega328p"))
            self.current_project_dir = self.pm.create_project(
                name, mcu, board_id=self.current_board_id, f_cpu=self.current_f_cpu
            )
            self._point_tempdir()
            self.current_mcu = mcu
        except (ValueError, FileExistsError, OSError) as exc:
            QMessageBox.warning(self, tr("title_project_create_failed"), str(exc))
            return

        prof = get_mcu_profile(self.current_mcu) or {}
        self.analysis_db = AnalysisDB(
            mcu_type=self.current_mcu,
            architecture=str(prof.get("architecture", "unknown")),
        )
        self.disasm_meta = None
        self.dock_terminal.clear_io_test_lines()
        self._set_raw_asm("")
        self._clear_skeletons()
        self._refresh_project_files()
        self.ai_dock.set_bugs([])
        self.ai_dock.set_notes("")
        self._reset_agent_session()
        self._reload_binary_inspector()
        self._bind_git_tracker()
        self._refresh_analysis_views()
        self._select_backend()
        self._update_backend_status_label()
        self._remember_current_project()
        self.statusBar().showMessage(f"Проект '{name.strip()}' создан ({self.current_mcu}).")
        QMessageBox.information(self, tr("title_done"), f"{tr('msg_proj_created')}\n{self.current_project_dir}")

    def action_open_project(self):
        selected = QFileDialog.getExistingDirectory(
            self, tr("btn_open_project"), str(self.pm.workspace_dir)
        )
        if not selected:
            return
        self._open_project_at(selected)

    def _open_project_at(self, selected: str, *, quiet: bool = False) -> bool:
        """Открыть проект по пути: диалог «Открыть проект», подменю недавних
        проектов и автовосстановление сессии при запуске. quiet=True —
        без модальных предупреждений об ошибке (стартовое восстановление:
        битый/исчезнувший проект просто убирается из сессии)."""
        if self.worker is not None and self.worker.isRunning():
            self.statusBar().showMessage("Дождитесь завершения фоновой задачи.")
            return False
        try:
            meta = self.pm.open_project(selected)
        except (FileNotFoundError, ValueError, OSError) as exc:
            if quiet:
                config.forget_project(str(selected))
                self._refresh_recent_projects_menu()
                self.statusBar().showMessage(
                    tr("recent_project_missing").format(selected))
            else:
                QMessageBox.warning(self, tr("title_project_open_failed"), str(exc))
            return False

        self.current_project_dir = self.pm.current_project_dir
        self._point_tempdir()
        self.dock_terminal.clear_io_test_lines()  # never carry test commands between projects
        proj_mcu = str(meta.get("target_mcu", self.current_mcu))
        if proj_mcu in MCU_PROFILES:
            self.current_mcu = proj_mcu
            self._set_mcu_selector(proj_mcu)
        prof = get_mcu_profile(self.current_mcu) or {}
        self.current_board_id = meta.get("board_id") or None
        saved_fcpu = meta.get("f_cpu")
        self.current_f_cpu = int(saved_fcpu) if saved_fcpu else int(prof.get("f_cpu", 16_000_000))
        self.analysis_db = self.pm.load_analysis_db(
            default_mcu=self.current_mcu,
            default_arch=str(prof.get("architecture", "unknown")),
        )
        self._select_backend()
        self._update_backend_status_label()

        self.disasm_meta = None
        asm_loaded = ""
        if self.pm.asm_dir:
            asm_file = self.pm.asm_dir / "firmware.asm"
            if asm_file.is_file():
                asm_loaded = asm_file.read_text(encoding="utf-8", errors="replace")
        self._set_raw_asm(asm_loaded)
        self._clear_skeletons()
        self._refresh_project_files()

        self._reset_agent_session()
        self._reload_binary_inspector()
        self._bind_git_tracker()
        self._refresh_analysis_views()
        self.statusBar().showMessage(f"Открыт проект '{meta.get('project_name', Path(selected).name)}'.")
        self._report_analysis_db_warning()
        self._remember_current_project()
        return True

    # --- сессия пользователя: недавние проекты, автовосстановление ---

    def _worker_is_running(self) -> bool:
        return self.worker is not None and self.worker.isRunning()

    def _remember_current_project(self) -> None:
        """Запомнить текущий проект в сессии (список недавних + последний)."""
        if self.current_project_dir:
            config.remember_project(str(self.current_project_dir))
            self._refresh_recent_projects_menu()

    def _refresh_recent_projects_menu(self) -> None:
        """Пересобрать подменю «Недавние проекты» из конфига сессии."""
        menu = getattr(self, "menu_recent_projects", None)
        if menu is None:
            return
        menu.clear()
        tracked: list = []
        paths = config.recent_project_list()
        if not paths:
            empty_act = menu.addAction(tr("recent_projects_empty"))
            empty_act.setEnabled(False)
        for path_str in paths:
            act = menu.addAction(
                Path(path_str).name or path_str,
                lambda _=False, p=path_str: self._open_recent_project(p))
            act.setToolTip(path_str)
            tracked.append(act)
        if paths:
            menu.addSeparator()
            tracked.append(menu.addAction(
                tr("recent_projects_clear"), self._clear_recent_projects))
        if self._worker_is_running():
            for act in tracked:
                act.setEnabled(False)
        self._recent_menu_actions = tracked

    def _open_recent_project(self, path_str: str) -> None:
        """Открыть проект из подменю недавних; исчезнувший — убрать из списка."""
        if not Path(path_str).is_dir():
            config.forget_project(path_str)
            self._refresh_recent_projects_menu()
            self.statusBar().showMessage(
                tr("recent_project_missing").format(path_str))
            return
        self._open_project_at(path_str)

    def _clear_recent_projects(self) -> None:
        config.clear_recent_projects()
        self._refresh_recent_projects_menu()

    def _restore_last_project_session(self) -> None:
        """Автовосстановление при запуске: открыть последний проект,
        если настройка включена, а каталог ещё существует."""
        if not bool(config.get("restore_last_project", True)):
            return
        last = config.last_opened_project()
        if not last:
            return
        if not Path(last).is_dir():
            config.prune_recent_projects()
            self._refresh_recent_projects_menu()
            return
        self._open_project_at(last, quiet=True)

    def action_open_hex(self):
        if not self.current_project_dir:
            self.action_new_project()
            if not self.current_project_dir:
                return

        file_path, _ = QFileDialog.getOpenFileName(
            self,
            tr("btn_open_hex"),
            "",
            "Intel HEX (*.hex *.ihex *.ihx);;Binary (*.bin);;All (*.*)",
        )
        if not file_path:
            return
        try:
            saved_path, sha256 = self.pm.save_original_firmware(Path(file_path))
        except (FileExistsError, FileNotFoundError, ValueError, RuntimeError, OSError) as exc:
            QMessageBox.warning(self, tr("title_firmware_import_error"), str(exc))
            return

        self.analysis_db.firmware_sha256 = sha256
        self._persist_analysis_db()
        self.disasm_meta = None
        self._reload_binary_inspector()
        self.statusBar().showMessage(f"Файл заблокирован: {saved_path.name}")
        QMessageBox.information(self, "Backup OK", f"{tr('msg_backup_ok')}\n{sha256}")

    def action_dump_mcu(self):
        if not self.current_project_dir:
            self.action_new_project()
            if not self.current_project_dir:
                return

        prof = get_mcu_profile(self.current_mcu) or {}
        if prof.get("architecture") != "avr":
            QMessageBox.information(
                self,
                tr("title_avr_only"),
                tr("msg_avrdude_read_avr_only").format(self.current_mcu),
            )
            return

        if self.pm.get_original_firmware_path() is not None:
            QMessageBox.warning(
                self,
                tr("title_attention"),
                tr("msg_original_already_saved"),
            )
            return

        if self.dock_terminal.serial_client.is_connected:
            QMessageBox.warning(
                self,
                tr("title_port_busy"),
                tr("msg_close_serial_before_avrdude"),
            )
            return

        dlg = DumpMcuDialog(
            self,
            default_mcu=self.current_mcu,
            avrdude_found=self.toolchain.avrdude is not None,
            default_board=self.current_board_id,
        )
        if not dlg.exec():
            return

        params = dlg.get_params()
        temp_root = self.pm.ensure_temp_dir()
        fd, raw_tmp = tempfile.mkstemp(prefix="mcu_dump_", suffix=".hex", dir=str(temp_root))
        os.close(fd)
        Path(raw_tmp).unlink(missing_ok=True)

        raw_tmp_eeprom = ""
        if params.get("dump_eeprom"):
            fd_e, raw_tmp_eeprom = tempfile.mkstemp(prefix="mcu_eeprom_", suffix=".hex", dir=str(temp_root))
            os.close(fd_e)
            Path(raw_tmp_eeprom).unlink(missing_ok=True)

        self._start_worker(
            "dump_mcu",
            tr("status_dump_progress"),
            hardware=self.hardware,
            temp_output=raw_tmp,
            temp_eeprom=raw_tmp_eeprom,
            **params,
        )

    def action_flash_mcu(self):
        prof = get_mcu_profile(self.current_mcu) or {}
        if prof.get("architecture") != "avr":
            QMessageBox.information(
                self,
                tr("title_avr_only"),
                tr("msg_avrdude_flash_avr_only").format(self.current_mcu),
            )
            return

        if self.dock_terminal.serial_client.is_connected:
            QMessageBox.warning(
                self,
                tr("title_port_busy"),
                tr("msg_close_serial_before_flash"),
            )
            return

        candidates: list[tuple[str, Path]] = []
        if self.current_project_dir:
            rec_hex, stale_reason = self._reconstructed_build_state()
            if rec_hex.is_file() and stale_reason is None:
                candidates.append(("Скомпилированный C++", rec_hex))
            for ext in (".hex", ".ihex", ".ihx", ".bin"):
                reasm = self.current_project_dir / "disasm" / f"reasm{ext}"
                if reasm.is_file():
                    candidates.append(("Пересобранный ASM", reasm))
                    break
            orig = self.pm.get_original_firmware_path()
            if orig is not None and orig.is_file():
                candidates.append(("Оригинал из backup (откат)", orig))
            if rec_hex.is_file() and stale_reason is not None:
                # Устаревшая сборка доступна, но не выбирается по умолчанию.
                candidates.append(("Скомпилированный C++ — УСТАРЕЛ", rec_hex))

        dlg = FlashMcuDialog(
            self,
            default_mcu=self.current_mcu,
            default_board=self.current_board_id,
            avrdude_found=self.toolchain.avrdude is not None,
            candidates=candidates,
        )
        if not dlg.exec():
            return

        params = dlg.get_params()
        self._start_worker(
            "flash_mcu",
            tr("status_flash_progress"),
            hardware=self.hardware,
            **params,
        )

    def action_disasm_verify(self):
        if not self.current_project_dir:
            QMessageBox.warning(self, tr("title_attention"), tr("msg_create_project_open_hex"))
            return

        orig_fw = self.pm.get_original_firmware_path()
        if orig_fw is None:
            QMessageBox.warning(self, tr("title_attention"), tr("msg_original_not_found"))
            return

        self._select_backend()
        self._update_backend_status_label()

        asm_out = self.current_project_dir / "disasm" / "firmware.asm"
        reasm_ext = orig_fw.suffix.lower() if orig_fw.suffix.lower() in (".hex", ".ihex", ".ihx", ".bin") else ".bin"
        reasm_out = self.current_project_dir / "disasm" / f"reasm{reasm_ext}"

        self._start_worker(
            "disasm_verify",
            tr("status_disasm_progress"),
            backend=self.backend,
            orig_hex=orig_fw,
            asm_out=asm_out,
            reasm_hex=reasm_out,
            mcu_type=self.current_mcu,
        )

    def action_reasm_verify(self):
        if not self.current_project_dir:
            QMessageBox.warning(self, tr("title_attention"), tr("msg_create_or_open_project"))
            return
        if not self.backend.supports_assembly:
            QMessageBox.information(
                self,
                tr("title_readonly"),
                tr("msg_backend_no_rebuild").format(self.backend.display_name),
            )
            return
        orig_fw = self.pm.get_original_firmware_path()
        if orig_fw is None:
            QMessageBox.warning(self, tr("title_attention"), tr("msg_original_not_found"))
            return
        asm_text = self._get_raw_asm()
        if not asm_text.strip():
            QMessageBox.warning(self, tr("title_attention"), tr("msg_asm_editor_empty"))
            return

        try:
            asm_file = self.pm.save_disasm(asm_text)
        except Exception as exc:
            QMessageBox.critical(self, tr("title_save_error"), str(exc))
            return

        reasm_ext = orig_fw.suffix.lower() if orig_fw.suffix.lower() in (".hex", ".ihex", ".ihx", ".bin") else ".bin"
        reasm_out = self.current_project_dir / "disasm" / f"reasm{reasm_ext}"
        segments = self.disasm_meta.get("segments") if isinstance(self.disasm_meta, dict) else None

        self._start_worker(
            "reasm_verify",
            tr("status_reasm_progress"),
            backend=self.backend,
            orig_hex=orig_fw,
            asm_file=asm_file,
            reasm_hex=reasm_out,
            mcu_type=self.current_mcu,
            segments=segments,
        )

    def action_ai_reconstruct(self):
        if str(config.get("ai_provider", "offline")).strip().lower() == "offline":
            QMessageBox.information(
                self,
                tr("title_offline_mode"),
                tr("msg_offline_ai_hint"),
            )
            return
        if not self.disasm_meta:
            raw = self._get_raw_asm()
            if not raw.strip():
                QMessageBox.warning(self, tr("title_attention"), tr("msg_disassemble_run_first"))
                return
            self.disasm_meta = {
                "asm_text": raw,
                "functions": [
                    {
                        "name": fn.original_name,
                        "address": fn.address,
                        "address_hex": fn.address_hex,
                        "callers": list(fn.callers),
                        "callees": list(fn.callees),
                    }
                    for fn in self.analysis_db.functions.values()
                ],
                "entry_points": [
                    {"name": fn.original_name, "address": fn.address, "address_hex": fn.address_hex}
                    for fn in self.analysis_db.functions.values()
                    if fn.is_entry
                ],
            }

        if self._active_cpp_text().strip():
            answer = QMessageBox.question(
                self,
                tr("title_replace_cpp_code"),
                tr("msg_ai_replace_continue").format(self._cpp_backup_hint('ai')),
            )
            if answer != QMessageBox.StandardButton.Yes:
                return

        self._start_worker(
            "ai_reconstruct",
            tr("status_ai_progress"),
            orchestrator=self.orchestrator,
            disasm_meta=self.disasm_meta,
            mcu_type=self.current_mcu,
        )

    def action_run_agent(self, goal: str, read_only: bool = False, review: bool = False):
        agent = self._build_firmware_agent()
        if str(getattr(agent.orchestrator, "provider", "offline")).strip().lower() == "offline":
            self.ai_dock.append_agent_log(
                "ℹ AI отключён (режим offline). Запустите «Автоанализ (без AI)» или включите Ollama/API в Настройках."
            )
            self.statusBar().showMessage("AI-агент отключён в режиме offline.")
            return
        raw_asm = self._get_raw_asm()
        if not raw_asm.strip() and not self.analysis_db.functions and self.binary_inspector is None:
            QMessageBox.warning(self, tr("title_attention"), tr("msg_disassemble_first"))
            return

        # Передаём в фоновый поток изолированную копию AnalysisDB (исключаем гонки данных)
        working_db = AnalysisDB.from_dict(self.analysis_db.to_dict())
        mode_tag = "RO" if read_only else ("RW+review" if review else "RW[ai]")
        self.ai_dock.append_agent_log(f"\n>>> [{mode_tag}] {goal}")

        started = self._start_worker(
            "agent_run",
            tr("status_agent_progress"),
            agent=agent,
            working_db=working_db,
            goal=goal,
            raw_asm=raw_asm,
            cpp_code=self._active_cpp_text(),
            mcu_type=self.current_mcu,
            read_only=read_only,
            inspector=self.binary_inspector,
            conversation_history=list(self.agent_history),
            review=bool(review),
        )
        if started:
            self.ai_dock.agent_input.clear()

    def action_stop_agent(self):
        if self.worker is not None and self.worker.isRunning():
            self.worker.request_cancel()
            self.statusBar().showMessage("Остановка внутреннего AI-агента...")

    def action_undo_analysis(self):
        if self.worker is not None and self.worker.isRunning():
            return
        undone = self.analysis_db.undo()
        if undone:
            self._persist_analysis_db()
            self._refresh_analysis_views()
            self.statusBar().showMessage(f"Отменено: {undone['label']} ({undone['ops_count']} изм.)")

    def action_redo_analysis(self):
        if self.worker is not None and self.worker.isRunning():
            return
        redone = self.analysis_db.redo()
        if redone:
            self._persist_analysis_db()
            self._refresh_analysis_views()
            self.statusBar().showMessage(f"Повторено: {redone['label']} ({redone['ops_count']} изм.)")

    def action_promote_symbol(self, symbol_key: str):
        if self.worker is not None and self.worker.isRunning():
            return
        try:
            self.analysis_db.promote_symbol(symbol_key, from_layer=None, to_layer="user")
        except KeyError as exc:
            QMessageBox.information(self, tr("title_confirmation"), str(exc))
            return
        self._persist_analysis_db()
        self._refresh_analysis_views()
        self.statusBar().showMessage(f"Символ {symbol_key} подтверждён в слой user.")

    # --- Статический автоанализ (без AI, всегда запускается по кнопке) ---

    def action_analyze_reachability(self) -> None:
        """Show conservative reachable ASM regions from reset and named ISR roots."""
        raw_asm = self._get_raw_asm()
        if not raw_asm.strip():
            QMessageBox.information(self, tr("title_reachability_area"), tr("msg_load_or_disasm_first"))
            return
        profile = get_mcu_profile(self.current_mcu) or {}
        if str(profile.get("architecture", "")).lower() != "avr":
            QMessageBox.information(
                self,
                tr("title_reachability_area"),
                tr("msg_pass_avr_asm_only"),
            )
            return

        def resolved_name(address: str, fn) -> str:
            resolved = self.analysis_db.resolve_function_name(address)
            return str(resolved.get("name") or fn.original_name)

        reset_candidates = []
        interrupt_roots = []
        for address, fn in self.analysis_db.functions.items():
            name = resolved_name(address, fn)
            normalized = name.lower()
            try:
                addr = int(address, 16)
            except (TypeError, ValueError):
                continue
            if normalized in {"reset_handler", "__init", "main", "setup"}:
                priority = {"reset_handler": 0, "__init": 1, "main": 2, "setup": 3}[normalized]
                reset_candidates.append((priority, addr, name))
            if name.startswith(("ISR_", "__vector_")):
                interrupt_roots.append((addr, name))

        if not reset_candidates:
            QMessageBox.warning(
                self,
                tr("title_reachability_area"),
                tr("msg_no_entry_point"),
            )
            return

        _priority, reset_addr, reset_name = min(reset_candidates)
        roots = [(reset_addr, reset_name)] + sorted(set(interrupt_roots))
        lines = [
            "Консервативный отчёт по ASM. Это область возможного выполнения, не доказательство эквивалентности.",
            "Условные ветви без доказанного значения проходят по обоим направлениям.",
            "ISR показаны как отдельные корни; это не доказывает, что прерывание включено на reset-пути.",
            "",
        ]
        for root_addr, root_name in roots:
            report = analyze_asm_reachability(
                raw_asm,
                [root_addr],
                mcu_type=self.current_mcu,
                f_cpu=self.current_f_cpu,
            )
            lines.append(f"{root_name} @ 0x{root_addr:04X}: {len(report.reachable_addresses)} инструкций")
            if report.natural_loops:
                lines.append("  Циклы-кандидаты по доминаторам (кандидаты на будущую структуризацию):")
                lines.extend(
                    f"    header {loop['header']}, latch {loop['latch']}: "
                    f"{len(loop['body_blocks'])} блоков; {', '.join(loop['backedge_kinds'])}"
                    for loop in report.natural_loops
                )
            if report.control_flow_edges:
                edge_counts: dict[str, int] = {}
                for _source, _target, edge_kind in report.control_flow_edges:
                    edge_counts[edge_kind] = edge_counts.get(edge_kind, 0) + 1
                lines.append(
                    "  CFG-переходы: " + ", ".join(
                        f"{kind}×{count}" for kind, count in sorted(edge_counts.items())
                    )
                )
            if report.mnemonic_counts:
                profile_text = ", ".join(
                    f"{mnemonic}×{count}"
                    for mnemonic, count in sorted(
                        report.mnemonic_counts.items(), key=lambda pair: (-pair[1], pair[0])
                    )
                )
                lines.append(f"  Инвентаризация мнемоник: {profile_text}")
            if report.translation_requirement_counts:
                lines.append("  Предварительная карта семантики для будущего ASM→C++ (перевод не выполнялся; семейства могут пересекаться):")
                for family, members in sorted(report.translation_requirement_counts.items()):
                    summary = ", ".join(f"{name}×{count}" for name, count in sorted(members.items()))
                    lines.append(f"    {family}: {summary}")
            if report.peripheral_access_counts:
                lines.append("  Прямые обращения к регистрам периферии:")
                lines.extend(
                    f"    {name}: {count}"
                    for name, count in sorted(report.peripheral_access_counts.items())
                )
            if report.sram_access_counts:
                sram_text = ", ".join(
                    f"0x{addr:04X}×{count}"
                    for addr, count in sorted(report.sram_access_counts.items())
                )
                lines.append(f"  Прямые обращения к SRAM: {sram_text}")
            if report.sram_access_map:
                lines.append("  Карта SRAM (R/W; включает разрешённые указатели и выведенные диапазоны):")
                lines.extend(
                    f"    0x{addr:04X}: R={access.get('read', 0)}, W={access.get('write', 0)}"
                    for addr, access in sorted(report.sram_access_map.items())
                )
            if report.indirect_memory_accesses:
                lines.append(
                    f"  Непрямые обращения через указатели: {report.indirect_memory_accesses}; "
                    f"разрешено {report.indirect_memory_accesses - report.unresolved_indirect_memory_accesses}, "
                    f"не разрешено {report.unresolved_indirect_memory_accesses}"
                )
            if report.resolved_indirect_access_counts:
                lines.append("  Разрешённые обращения через указатели:")
                lines.extend(
                    f"    {name}: {count}"
                    for name, count in sorted(report.resolved_indirect_access_counts.items())
                )
            if report.inferred_pointer_ranges:
                lines.append("  Диапазоны адресов, выведенные из простого цикла указателя:")
                lines.extend(
                    f"    0x{address:04X}: {description}"
                    for address, description in sorted(report.inferred_pointer_ranges.items())
                )
            if report.unresolved_indirect_access_details:
                lines.append("  Неразрешённые косвенные обращения (инструкция и причина):")
                lines.extend(
                    f"    0x{address:04X}: {detail}"
                    for address, detail in sorted(report.unresolved_indirect_access_details.items())
                )
            if report.truncated:
                lines.append("  ВНИМАНИЕ: анализ остановлен по лимиту; результат неполный.")
            entries = sorted(report.function_names.items())
            if entries:
                lines.append("  Точки входа функций/блоков:")
                lines.extend(f"    0x{addr:04X}  {name}" for addr, name in entries)
            if report.resolved_branches:
                lines.append("  Условия, разрешённые анализом констант:")
                lines.extend(
                    f"    0x{addr:04X}: {proof}"
                    for addr, proof in sorted(report.resolved_branches.items())
                )
            if report.nonreturning_calls:
                lines.append("  Вызовы без достижимого возврата:")
                lines.extend(
                    f"    0x{addr:04X} -> 0x{target:04X}"
                    for addr, target in sorted(report.nonreturning_calls.items())
                )
            if report.unresolved_transfers:
                unresolved = ", ".join(
                    f"0x{addr:04X} ({mnemonic})"
                    for addr, mnemonic in sorted(report.unresolved_transfers.items())
                )
                lines.append(f"  Неразрешённые переходы: {unresolved}")
            lines.append("")

        QMessageBox.information(self, tr("title_asm_reachability"), "\n".join(lines))
        self.statusBar().showMessage("Область достижимости ASM рассчитана; переходы по векторам анализируются отдельно.")

    def action_static_analyze(self) -> None:
        raw_asm = self._get_raw_asm()
        if not raw_asm.strip():
            QMessageBox.warning(self, tr("title_attention"), tr("msg_disassemble_first"))
            return
        working_db = AnalysisDB.from_dict(self.analysis_db.to_dict())
        tc_bin = self.toolchain.avr_gcc.parent if self.toolchain and self.toolchain.avr_gcc else None
        self._start_worker(
            "static_analyze",
            tr("status_static_progress"),
            working_db=working_db,
            raw_asm=raw_asm,
            mcu_type=self.current_mcu,
            board_id=self.current_board_id,
            f_cpu=self.current_f_cpu,
            toolchain_bin_dir=tc_bin,
            inspector=self.binary_inspector,
            device_desc=self._device_desc,
            signature_db=self._signature_db,
        )

    def action_clear_auto_layer(self) -> None:
        if self.worker is not None and self.worker.isRunning():
            return
        removed = self.analysis_db.clear_layer("auto")
        if removed == 0:
            self.statusBar().showMessage("В слое [AUTO] нет записей для очистки.")
            return
        self._persist_analysis_db()
        self._refresh_analysis_views()
        self.statusBar().showMessage(f"Слой [AUTO] очищен (удалено записей: {removed}). Можно отменить через Undo.")

    def action_import_symbols(self) -> None:
        if self.worker is not None and self.worker.isRunning():
            return
        path, _ = QFileDialog.getOpenFileName(
            self,
            "Импорт символов (.elf / .map / .sym)",
            "",
            "Symbols (*.elf *.axf *.out *.map *.sym *.syms *.nm);;All (*.*)",
        )
        if not path:
            return
        try:
            fmt, syms = import_symbols_file(path, mcu_type=self.current_mcu)
            rep = apply_imported_symbols(self.analysis_db, syms, source_name=Path(path).name, fmt=fmt)
        except Exception as exc:
            QMessageBox.critical(self, tr("title_symbol_import_error"), str(exc))
            return
        self._persist_analysis_db()
        self._refresh_analysis_views()
        self._auto_commit(f"Import symbols ({fmt}) [imported]")
        self.statusBar().showMessage(
            f"Импортировано ({fmt.upper()}): ф-ций={rep.functions_applied}, "
            f"переменных={rep.variables_applied}, меток={rep.labels_applied}."
        )
        QMessageBox.information(self, tr("title_import_symbols"), rep.format_summary())

    def action_load_device_desc(self) -> None:
        path, _ = QFileDialog.getOpenFileName(
            self,
            "Загрузить описание МК (ATDF / SVD)",
            "",
            "Device Descriptions (*.atdf *.svd *.xml);;All (*.*)",
        )
        if not path:
            return
        try:
            desc = load_device_description(path)
        except Exception as exc:
            QMessageBox.critical(self, tr("title_atdf_load_error"), str(exc))
            return
        self._device_desc = desc
        config.set("device_desc_path", str(Path(path)))
        summary = desc.format_summary()
        self.statusBar().showMessage(f"{summary} (будет использовано при Автоанализе)")
        QMessageBox.information(
            self,
            tr("msg_device_desc_loaded"),
            tr("msg_run_autoanalysis_registers").format(summary),
        )

    def action_load_signatures(self) -> None:
        path, _ = QFileDialog.getOpenFileName(
            self,
            "Загрузить пользовательские сигнатуры (.json)",
            "",
            "JSON Signatures (*.json);;All (*.*)",
        )
        if not path:
            return
        try:
            sdb = SignatureDatabase.from_json_file(path, include_builtin=True)
        except Exception as exc:
            QMessageBox.critical(self, tr("title_signature_load_error"), str(exc))
            return
        self._signature_db = sdb
        msg = f"Загружено сигнатур (включая встроенные): {len(sdb.rules)} ({Path(path).name})."
        self.statusBar().showMessage(msg)
        QMessageBox.information(self, tr("msg_signatures_loaded"), msg)

    def _restore_persisted_databases(self) -> None:
        """Восстановить описание МК и автоизвлечённую базу сигнатур при старте.

        Описание МК: путь из настроек (`device_desc_path`, пишется при ручной
        загрузке). Сигнатуры: `signatures_custom.json` в папке настроек
        приложения, если файл существует (его пополняет извлечение ниже).
        Битые файлы молча игнорируются — встроенные правила остаются.
        """
        try:
            desc_path = str(config.get("device_desc_path", "") or "")
            if desc_path and Path(desc_path).is_file():
                self._device_desc = load_device_description(desc_path)
        except Exception:
            self._device_desc = None
        try:
            from core.analysis.signature_extractor import get_custom_signature_db_path

            custom = get_custom_signature_db_path()
            if custom.is_file():
                self._signature_db = SignatureDatabase.from_json_file(
                    custom, include_builtin=True)
        except Exception:
            self._signature_db = None

    def action_extract_signatures_current(self) -> None:
        """Выучить сигнатуры из текущей прошивки по уже известным именам функций.

        Имена берутся из AnalysisDB без слоя [AUTO] (imported/user/original):
        из догадок сигнатур учить нельзя — это круг. Голой прошивке без
        импортированных символов извлекать нечего: инструкции есть, имён нет.
        """
        raw_asm = self._get_raw_asm()
        if not raw_asm.strip():
            QMessageBox.warning(self, tr("title_attention"), tr("msg_disassemble_first"))
            return
        names_by_addr: dict[int, str] = {}
        for fn in self.analysis_db.functions.values():
            resolved = self.analysis_db.resolve_function_name(
                fn.address_hex, hidden_layers=("auto",))
            names_by_addr[int(fn.address)] = str(resolved.get("name") or "")
        if not names_by_addr:
            QMessageBox.warning(
                self, tr("title_signature_extract_error"),
                "В базе анализа пока нет функций. Сначала выполните дизассемблирование "
                "и при необходимости импортируйте символы (.elf/.map/.sym).")
            return
        prof = get_mcu_profile(self.current_mcu) or {}
        src_name = "текущая прошивка"
        if self.current_project_dir is not None:
            src_name = f"проект {Path(self.current_project_dir).name}"
        self._start_worker(
            "extract_signatures_current",
            "Извлечение сигнатур из текущей прошивки…",
            raw_asm=raw_asm,
            mcu_type=self.current_mcu,
            f_cpu=self.current_f_cpu,
            arch=str(prof.get("architecture", "avr")),
            names_by_addr=names_by_addr,
            source=src_name,
        )

    def action_extract_signatures_elf(self) -> None:
        """Выучить сигнатуры из ELF с символами (своя сборка .ino через arduino-cli,
        Arduino IDE build-артефакт *.ino.elf и т.п.)."""
        path, _ = QFileDialog.getOpenFileName(
            self,
            "Извлечь сигнатуры из ELF с символами",
            "",
            "ELF (*.elf *.axf *.out);;All (*.*)",
        )
        if not path:
            return
        prof = get_mcu_profile(self.current_mcu) or {}
        tc_bin = self.toolchain.avr_gcc.parent if self.toolchain and self.toolchain.avr_gcc else None
        self._start_worker(
            "extract_signatures_elf",
            "Извлечение сигнатур из ELF…",
            elf_path=path,
            mcu_type=self.current_mcu,
            f_cpu=self.current_f_cpu,
            arch=str(prof.get("architecture", "avr")),
            toolchain_bin_dir=str(tc_bin) if tc_bin else None,
        )

    def action_build_signature_corpus(self) -> None:
        """Пакетно: сгенерировать каталог учебных скетчей, скомпилировать каждый
        офлайн и выучить сигнатуры из ELF в пользовательскую базу.

        Длинная операция (десятки сборок arduino-cli подряд) — поэтому только
        по явному подтверждению и в фоне; прогресс — по именам скетчей.
        """
        from core.analysis.signature_corpus import ARDUINO_AVR_CORPUS

        total = len(ARDUINO_AVR_CORPUS)
        answer = QMessageBox.question(
            self,
            tr("title_signature_corpus"),
            f"Собрать корпус сигнатур: сгенерировать {total} учебных скетчей "
            "(по одному на штатную функцию Arduino/avr-libc), последовательно "
            "скомпилировать каждый локальным arduino-cli и извлечь сигнатуры "
            "из ELF в пользовательскую базу (config/signatures_custom.json)?\n\n"
            "Это долгая фоновая операция: каждая сборка занимает секунды. "
            "Сеть не используется. Продолжить?",
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
            QMessageBox.StandardButton.No,
        )
        if answer != QMessageBox.StandardButton.Yes:
            return
        from core.arduino_compiler import board_for_mcu, fqbn_for_board

        board_id = self.current_board_id or ""
        if not board_id:
            candidates = board_for_mcu(self.current_mcu)
            board_id = candidates[0] if candidates else ""
        fqbn = fqbn_for_board(board_id) if board_id else None
        if not fqbn:
            # Тупикового предупреждения больше нет: предлагаем выбрать плату
            # (пресет с FQBN или ручной FQBN); выбор пресета сохранится в проект.
            fqbn = self._ensure_board_fqbn()
            board_id = getattr(self, "current_board_id", "") or board_id
        if not fqbn:
            QMessageBox.warning(
                self, tr("title_signature_corpus"),
                f"Для платы {board_id or self.current_mcu!r} нет известного FQBN. "
                "Пакетная сборка корпуса требует плату из пресетов IDE "
                "(например, Uno/Mega).")
            return
        prof = get_mcu_profile(self.current_mcu) or {}
        tc_bin = self.toolchain.avr_gcc.parent if self.toolchain and self.toolchain.avr_gcc else None
        self._start_worker(
            "build_signature_corpus",
            "Сборка корпуса сигнатур…",
            fqbn=fqbn,
            board_id=board_id,
            mcu_type=self.current_mcu,
            f_cpu=self.current_f_cpu,
            arch=str(prof.get("architecture", "avr")),
            toolchain_bin_dir=str(tc_bin) if tc_bin else None,
        )

    def action_firmware_diff(self) -> None:
        if self._analysis_db_busy():
            return
        from core.analysis.avr_hardware_defs import AVR_SRAM_BOUNDS

        orig_fw = self.pm.get_original_firmware_path() if self.current_project_dir else None
        raw_asm = self._get_raw_asm()
        sram_start = AVR_SRAM_BOUNDS.get((self.current_mcu or "").lower(), (0x0100, 0))[0]
        dlg = FirmwareDiffDialog(
            target_bin_path=orig_fw,
            target_asm=raw_asm,
            target_db=self.analysis_db,
            sram_start=sram_start,
            parent=self,
        )
        dlg.address_selected.connect(self._jump_to_asm_target)

        def _on_apply(fn_report: FunctionDiffReport) -> None:
            counts = apply_subtraction_to_db(self.analysis_db, fn_report, propagate_names=True)
            self._persist_analysis_db()
            self._refresh_analysis_views()
            self._auto_commit(f"Firmware diff subtraction ({fn_report.base_label}) [auto]")
            QMessageBox.information(
                dlg,
                tr("msg_tags_applied"),
                tr("msg_symbol_import_summary").format(counts['base_exact'], counts['renamed'], counts['modified'], counts['user_code']),
            )

        dlg.apply_requested.connect(_on_apply)
        try:
            dlg.exec()
        finally:
            dlg.deleteLater()

    # --- Интерактивные инструменты ASM и C++ ---

    def _open_active_find(self, replace: bool = False) -> None:
        fw = self.focusWidget()
        for editor, bar in (
            (self.asm_skeleton_editor, self.asm_skeleton_find_bar),
            (self.ir_skeleton_editor, self.ir_skeleton_find_bar),
            (getattr(self, "cpp_strict_editor", None), getattr(self, "cpp_strict_find_bar", None)),
            (getattr(self, "cpp_heuristic_editor", None), getattr(self, "cpp_heuristic_find_bar", None)),
            (getattr(self, "merged_cpp_editor", None), getattr(self, "merged_cpp_find_bar", None)),
            (getattr(self, "c_skeleton_editor", None), getattr(self, "c_skeleton_find_bar", None)),
            (getattr(self, "pseudo_c_editor", None), getattr(self, "pseudo_c_find_bar", None)),
        ):
            if editor is None or bar is None:
                continue
            if fw is editor or (fw is not None and bar.isAncestorOf(fw)):
                bar.open_bar(replace=replace)
                return
        if replace and self.asm_editor.isReadOnly():
            self.ensure_main_page("cpp_heuristic")
            heur_bar = getattr(self, "cpp_heuristic_find_bar", None)
            if heur_bar is not None:
                heur_bar.open_bar(replace=True)
        else:
            self.ensure_main_page("asm")
            self.asm_find_bar.open_bar(replace=False)

    def _open_active_goto(self) -> None:
        fw = self.focusWidget()
        cpp_editors = {getattr(self, name, None) for name in (
            "cpp_strict_editor", "cpp_heuristic_editor", "merged_cpp_editor",
            "c_skeleton_editor", "pseudo_c_editor")}
        cpp_editors.discard(None)
        is_cpp = fw is not None and fw in cpp_editors
        if not is_cpp and fw is not None and fw is self._active_doc_editor():
            tabs = getattr(self, "main_tabs", None)
            doc_path = ""
            if tabs is not None and tabs.currentWidget() is not None:
                doc_path = str(tabs.currentWidget().property("doc_path") or "")
            is_cpp = doc_path.lower().endswith((".cpp", ".c", ".h", ".hpp", ".ino"))
        self._open_goto_dialog(is_cpp=is_cpp)

    def _open_goto_dialog(self, is_cpp: bool = False) -> None:
        prompt = "Номер строки или имя функции:" if is_cpp else "Номер строки, адрес (0x004A) или имя метки/функции:"
        text, ok = QInputDialog.getText(self, "Перейти к...", prompt)
        if not ok or not text.strip():
            return
        target = text.strip()
        if target.isdigit():
            editor = self._active_cpp_editor()[1] if is_cpp else self.asm_editor
            if editor is None:
                editor = self.asm_editor
            if not is_cpp:
                self._push_asm_nav(self.asm_editor.textCursor().blockNumber() + 1)
                self.ensure_main_page("asm")
            editor.goto_line(int(target))
            return
        if is_cpp:
            self._goto_cpp_symbol(target)
        else:
            self._jump_to_asm_target(target)

    def action_rizin_import(self) -> None:
        orig_fw = self.pm.get_original_firmware_path() if self.current_project_dir else None
        if orig_fw is None or not orig_fw.is_file():
            QMessageBox.warning(self, tr("title_attention"), tr("msg_open_project_with_firmware"))
            return
        ans = QMessageBox.question(
            self,
            tr("title_rizin_import"),
            tr("msg_rizin_import_question"),
            QMessageBox.StandardButton.Yes
            | QMessageBox.StandardButton.No
            | QMessageBox.StandardButton.Cancel,
            QMessageBox.StandardButton.No,
        )
        if ans == QMessageBox.StandardButton.Cancel:
            return
        self._start_worker(
            "rizin_import",
            "Импорт анализа Rizin (aflj / afvj / axj)...",
            firmware_path=orig_fw,
            mcu_type=self.current_mcu,
            include_decompile=(ans == QMessageBox.StandardButton.Yes),
            custom_rizin_path=config.get("custom_rizin_path") or None,
        )

    def _goto_cpp_symbol(self, token: str) -> None:
        _variant, editor = self._active_cpp_editor()
        if editor is None:
            return
        line_no = find_cpp_definition(editor.toPlainText(), token)
        if line_no is None:
            self.statusBar().showMessage(f"Определение «{token}» в C++ не найдено.")
            return
        editor.goto_line(line_no)
        self.statusBar().showMessage(f"C++: {token} → строка {line_no}")

    def action_check_cpp_syntax(self) -> None:
        variant, editor = self._active_cpp_editor()
        if variant is not None:
            self.action_check_current_syntax()
            return
        code = editor.toPlainText() if editor is not None else ""
        if not code.strip():
            QMessageBox.warning(self, tr("title_attention"), tr("msg_cpp_editor_empty"))
            return
        sketch_include: tuple[str, ...] = ()
        if self.current_project_dir:
            _sd = self.current_project_dir / "reconstructed_src"
            if _sd.is_dir():
                sketch_include = (str(_sd),)
        self._start_worker(
            "check_syntax",
            "Проверка синтаксиса C++ (avr-g++ -fsyntax-only)...",
            compiler=self.compiler,
            cpp_code=code,
            mcu_type=self.current_mcu,
            f_cpu=self.current_f_cpu,
            include_dirs=sketch_include,
            variant="cpp",
        )

    def action_compile_cpp(self):
        variant, editor = self._active_cpp_editor()
        if variant is not None:
            # Трековый вариант открытой вкладки — общий путь (build/<variant>.hex).
            self.action_compile_current_variant()
            return
        code = editor.toPlainText() if editor is not None else ""
        if not code.strip():
            return

        if "// RECONSTRUCTION_STATUS: ANALYSIS_SKELETON_NONFUNCTIONAL" in code:
            answer = QMessageBox.warning(
                self,
                tr("title_analysis_skeleton_compile"),
                tr("msg_skeleton_compile_warning"),
                QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
                QMessageBox.StandardButton.No,
            )
            if answer != QMessageBox.StandardButton.Yes:
                return
        if not self.current_project_dir:
            QMessageBox.warning(self, tr("title_attention"), tr("msg_create_or_open_project"))
            return

        prof = get_mcu_profile(self.current_mcu) or {}
        if prof.get("architecture") != "avr":
            QMessageBox.information(
                self,
                tr("title_compile_cpp"),
                tr("msg_cpp_compile_avr_only").format(self.current_mcu),
            )
            return

        try:
            self.pm.save_reconstructed_cpp(code)
        except Exception as exc:
            QMessageBox.critical(self, "Build Error", str(exc))
            return

        out_hex = self.current_project_dir / "reconstructed_src" / "reconstructed.hex"
        self._start_worker(
            "compile_cpp",
            tr("status_compile_progress"),
            compiler=self.compiler,
            cpp_code=code,
            output_hex=out_hex,
            mcu_type=self.current_mcu,
            f_cpu=self.current_f_cpu,
            variant="cpp",
            include_dirs=(str(out_hex.parent),),
        )

    def _simulide_setup(self, *, force_prompt: bool = False):
        """Get an explicit circuit and MCU. SR2 has no PICSimLab-style I/O API."""
        from core.emulator.simulide_controller import list_mcus, SimulIDEError

        from core.emulator.simulide_inspector import discover_circuits

        selection = (self.current_project_dir / "verification" / "simulide" / "selection.json"
                     if self.current_project_dir else None)
        saved = {}
        if selection and selection.is_file():
            try:
                saved = json.loads(selection.read_text(encoding="utf-8"))
                if not isinstance(saved, dict):
                    saved = {}
            except (OSError, ValueError):
                saved = {}
        circuit = str(saved.get("circuit", "") or "") if not force_prompt else ""
        if force_prompt:
            circuit, _ = QFileDialog.getOpenFileName(
                self, "Выберите другую схему SimulIDE", "", "SimulIDE circuit (*.sim1 *.simu)")
            if not circuit:
                return None
        if not Path(circuit).is_file():
            candidates = discover_circuits(self.current_project_dir) if self.current_project_dir else []
            if len(candidates) == 1:
                circuit = str(candidates[0])
            elif len(candidates) > 1:
                choice, ok = QInputDialog.getItem(
                    self, "Схемы проекта", "Выберите сохранённую схему:",
                    [str(path) for path in candidates], 0, False)
                if not ok:
                    return None
                circuit = choice
            else:
                circuit = str(config.get("simulide_circuit_path", "") or "")
                if not Path(circuit).is_file():
                    from core.emulator.simulide_inspector import discover_example_circuits
                    examples = discover_example_circuits(str(config.get("custom_simulide_path", "") or ""))
                    if examples:
                        paths = [str(path) for path in examples]
                        choice, ok = QInputDialog.getItem(
                            self, "Примеры SimulIDE",
                            "Это демонстрационные схемы, НЕ схема вашей платы. Выберите пример или свой файл:",
                            paths + ["Обзор своего файла…"], 0, False)
                        if not ok:
                            return None
                        circuit = choice if choice in paths else ""
                    if not circuit:
                        circuit, _ = QFileDialog.getOpenFileName(
                            self, "Выберите схему SimulIDE с вашим MCU и LED", "",
                            "SimulIDE circuit (*.sim1 *.simu)")
                        if not circuit:
                            return None
                    config.update({"simulide_circuit_path": circuit})
        try:
            mcus = list_mcus(circuit)
        except SimulIDEError as exc:
            QMessageBox.warning(self, "SimulIDE", str(exc))
            return None
        ids = [item["CircId"] for item in mcus if item["CircId"]]
        if not ids:
            QMessageBox.warning(self, "SimulIDE", tr("msg_no_mcu_in_circuit"))
            return None
        selected = str(saved.get("mcu", "") or "") if saved.get("circuit") == circuit else ""
        if selected not in ids:
            if len(ids) == 1:
                selected = ids[0]
            else:
                selected, ok = QInputDialog.getItem(self, "SimulIDE", "Выберите MCU схемы:", ids, 0, False)
                if not ok:
                    return None
        if selection:
            try:
                selection.parent.mkdir(parents=True, exist_ok=True)
                selection.write_text(json.dumps({"circuit": str(Path(circuit).resolve()),
                                                 "mcu": selected}, ensure_ascii=False, indent=2) + "\n",
                                     encoding="utf-8")
            except OSError as exc:
                QMessageBox.warning(self, "SimulIDE", tr("msg_circuit_choice_save_failed").format(exc))
        return circuit, selected

    def _simulide_executable(self):
        executable = str(config.get("custom_simulide_path", "") or "").strip()
        if not Path(executable).is_file():
            executable, _ = QFileDialog.getOpenFileName(
                self, "Выберите simulide.exe", "", "SimulIDE executable (simulide.exe simulide);;All files (*.*)")
            if executable:
                config.update({"custom_simulide_path": executable})
        return executable

    def action_select_simulide_circuit(self):
        self._simulide_setup(force_prompt=True)

    def action_show_simulide_mcus(self):
        setup = self._simulide_setup()
        if setup:
            report_path = (self.current_project_dir / "verification" / "simulide" / "circuit_inventory.json"
                           if self.current_project_dir else None)
            self._start_worker("simulide_inventory", "Анализ схемы SimulIDE…",
                               circuit=setup[0], report_path=report_path)

    def action_compare_simulide(self):
        """Prepare two identical circuit copies; manual observation is required."""
        if not self.current_project_dir:
            QMessageBox.warning(self, "SimulIDE", tr("msg_open_project_first"))
            return
        original = self.pm.get_original_firmware_path()
        reconstructed, stale_reason = self._reconstructed_build_state()
        if not original or stale_reason is not None:
            QMessageBox.warning(self, "SimulIDE", stale_reason or "Нужен исходный HEX проекта.")
            return
        setup = self._simulide_setup()
        if not setup:
            return
        reasm = self.current_project_dir / "disasm" / "reasm.hex"
        self._start_worker(
            "simulide_compare", "Подготовка схем SimulIDE…",
            circuit=setup[0], circ_id=setup[1], mcu_type=self.current_mcu,
            f_cpu=self.current_f_cpu,
            original_hex=original, reconstructed_hex=reconstructed,
            reasm_hex=reasm if reasm.is_file() else None,
            output_dir=self.current_project_dir / "verification" / "simulide")

    def action_auto_verify_simulide(self, *, edit: bool = False):
        """Execute an explicit repeatable scenario with a capable external runner."""
        if not self.current_project_dir:
            QMessageBox.warning(self, "SimulIDE I/O", tr("msg_open_project_first"))
            return
        original = self.pm.get_original_firmware_path()
        reconstructed, stale_reason = self._reconstructed_build_state()
        if not original or stale_reason is not None:
            QMessageBox.warning(self, "SimulIDE I/O", stale_reason or "Нужен исходный HEX проекта.")
            return
        setup = self._simulide_setup()
        if not setup:
            return
        runner = str(config.get("simulide_automation_runner", "") or "")
        if not Path(runner).is_file():
            QMessageBox.warning(self, tr("title_simulide_managed_not_configured"),
                tr("msg_simulide_stock_not_runner"))
            return
        scenario_path = self.current_project_dir / "verification" / "simulide" / "auto_scenario.json"
        example = {"duration_s": 2.0, "tolerance_s": 0.01, "inputs": [], "channels": {}}
        if scenario_path.is_file():
            try:
                example = json.loads(scenario_path.read_text(encoding="utf-8"))
            except (ValueError, OSError) as exc:
                QMessageBox.warning(self, "SimulIDE I/O", tr("msg_scenario_error").format(exc))
                return
        if edit or not scenario_path.is_file():
            text, ok = QInputDialog.getMultiLineText(
                self, "Сценарий автоматического I/O-теста",
                "Для SR2: вход — подключённый Voltage Source -outPin; каналы — точные pinid. "
                "Для UART0 добавьте в схему SerialTerm и поле serial: terminal_id, baudrate, "
                "inputs [{time_s, text}], capture_from_s, required_outputs. "
                "UART подключается к MCU RX/TX, а не к физическому COM-порту. "
                "При командах, добавленных кнопкой «В I/O-тест» в панели терминала, "
                "строки и времена из JSON заменяются расписанием после наблюдаемого startup-маркера:",
                json.dumps(example, ensure_ascii=False, indent=2))
            if not ok:
                return
            try:
                example = json.loads(text)
            except ValueError as exc:
                QMessageBox.warning(self, "SimulIDE I/O", tr("msg_invalid_json").format(exc))
                return
        try:
            from core.emulator.simulide_inspector import inspect_circuit
            from core.emulator.simulide_automation import validate_scenario
            scenario = validate_scenario(example, inspect_circuit(setup[0]), setup[1])
            if edit or not scenario_path.is_file():
                scenario_path.parent.mkdir(parents=True, exist_ok=True)
                scenario_path.write_text(json.dumps(scenario, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
        except (ValueError, OSError) as exc:
            QMessageBox.warning(self, "SimulIDE I/O", tr("msg_invalid_scenario").format(exc))
            return
        draft = self.dock_terminal.io_test_lines
        if draft:
            marker, ok = QInputDialog.getText(
                self, "Наблюдаемый startup-маркер",
                "Введите точный ASCII-фрагмент, который обе прошивки выводят ДО команд. "
                "RXEN0 и этот маркер проверяются отдельно; время готовности не предполагается:")
            if not ok:
                return
            self._start_worker(
                "simulide_auto_verify_terminal", "Проверка терминальных строк после startup…",
                runner=runner, circuit=setup[0], circ_id=setup[1], mcu_type=self.current_mcu,
                original_hex=original, reconstructed_hex=reconstructed, scenario=scenario,
                commands=draft, marker=marker, output_dir=self.current_project_dir / "verification" / "simulide")
            return
        self._start_worker(
            "simulide_auto_verify", "Автоматическая проверка I/O в управляемой SimulIDE…",
            runner=runner, circuit=setup[0], circ_id=setup[1], mcu_type=self.current_mcu,
            original_hex=original, reconstructed_hex=reconstructed, scenario=scenario,
            output_dir=self.current_project_dir / "verification" / "simulide")

    def action_verify_sketch_simulide(self):
        """R7: SimulIDE-пары оригинал vs HEX сгенерированного скетча.

        Сценарий собирается мастером только из evidence.json и выбранной
        схемы пользователя (канал не выдумывается, схема не правится);
        цифровые входы/UART-строки берутся из необязательных JSON-файлов
        рядом со сценариями, если пользователь их положил.
        """
        if not self.current_project_dir:
            QMessageBox.warning(self, tr("title_simulide_sketch_verify"), tr("msg_open_project_first"))
            return
        original = self.pm.get_original_firmware_path()
        if original is None:
            QMessageBox.warning(self, tr("title_simulide_sketch_verify"), tr("msg_original_not_found"))
            return
        from core.arduino_compiler import stale_sketch_reason
        from core.mcu_profiles import board_fqbn

        sketch_dir = self.pm.get_sketch_dir(self.current_project_dir.name)
        output_dir = self.current_project_dir / "verification" / "arduino" / "output"
        original_sha = str(self.pm.get_metadata().get("sha256") or "")
        fqbn = board_fqbn(self.current_board_id or "") or None
        candidate = None
        newest_reason = "HEX скетча не найден."
        hexes = sorted(output_dir.glob("*.hex"), key=lambda p: p.stat().st_mtime, reverse=True) \
            if output_dir.is_dir() else []
        for hex_path in hexes:
            reason = stale_sketch_reason(hex_path, sketch_dir, fqbn=fqbn,
                                         original_sha256=original_sha or None)
            if reason is None:
                candidate = hex_path
                break
            newest_reason = reason
        if candidate is None:
            QMessageBox.warning(
                self, tr("title_simulide_sketch_verify"),
                tr("msg_no_fresh_sketch_hex").format(newest_reason))
            return
        evidence_path = (sketch_dir / "evidence.json") if sketch_dir else None
        if evidence_path is None or not evidence_path.is_file():
            QMessageBox.warning(
                self, tr("title_simulide_sketch_verify"),
                tr("msg_no_evidence_json"))
            return
        try:
            from core.analysis.arduino_evidence import EvidenceBundle
            evidence = EvidenceBundle.from_dict(
                json.loads(evidence_path.read_text(encoding="utf-8")))
        except (ValueError, OSError) as exc:
            QMessageBox.warning(self, tr("title_simulide_sketch_verify"), tr("msg_evidence_unreadable").format(exc))
            return
        if evidence.firmware_sha256 and original_sha and evidence.firmware_sha256 != original_sha:
            QMessageBox.warning(
                self, tr("title_simulide_sketch_verify"),
                tr("msg_evidence_sha_mismatch"))
            return
        setup = self._simulide_setup()
        if not setup:
            return
        runner = str(config.get("simulide_automation_runner", "") or "")
        if not Path(runner).is_file():
            QMessageBox.warning(self, tr("title_simulide_managed_not_configured"),
                tr("msg_simulide_stock_not_runner"))
            return
        sim_dir = self.current_project_dir / "verification" / "simulide"
        input_events: list = []
        serial_inputs = None
        required_outputs = None
        try:
            inputs_file = sim_dir / "sketch_inputs.json"
            if inputs_file.is_file():
                loaded = json.loads(inputs_file.read_text(encoding="utf-8"))
                input_events = loaded if isinstance(loaded, list) else []
            serial_file = sim_dir / "sketch_serial_inputs.json"
            if serial_file.is_file():
                loaded = json.loads(serial_file.read_text(encoding="utf-8"))
                if isinstance(loaded, dict):
                    serial_inputs = loaded.get("inputs") or None
                    required_outputs = loaded.get("required_outputs") or None
                elif isinstance(loaded, list):
                    serial_inputs = loaded or None
        except (ValueError, OSError) as exc:
            QMessageBox.warning(self, tr("title_simulide_sketch_verify"), tr("msg_inputs_json_unreadable").format(exc))
            return
        try:
            from core.emulator.simulide_inspector import inspect_circuit
            from core.emulator.simulide_sketch_verify import (
                SketchVerifyError, build_scenario_from_evidence)
            scenario, proposal = build_scenario_from_evidence(
                evidence, inspect_circuit(setup[0]), setup[1],
                duration_s=2.0, tolerance_s=0.01,
                input_events=input_events, serial_inputs=serial_inputs,
                required_outputs=required_outputs)
        except (SketchVerifyError, ValueError, OSError) as exc:
            QMessageBox.warning(self, tr("title_simulide_sketch_verify"),
                                tr("msg_scenario_not_built").format(exc))
            return
        lines = [
            f"Оригинал: {original.name}",
            f"Кандидат: {candidate.name} (свежий, по манифесту сборки)",
            f"Схема: {Path(setup[0]).name}, MCU {setup[1]}",
            f"Каналов ({len(proposal['channels'])}): {', '.join(sorted(proposal['channels']))}",
        ]
        lines += [f"Пропущен пин {s['pin']}: {s['why']}" for s in proposal["skipped_pins"]]
        lines += [f"· {note}" for note in proposal["notes"]]
        if proposal.get("serial"):
            lines.append(f"UART: SerialTerm {proposal['serial']['terminal_id']} @ {proposal['serial']['baudrate']}")
        lines.append("Длительность 2 с, допуск фронта 10 мс. Схема не изменяется; "
                     "цифровые входы — только из sketch_inputs.json (Voltage Source), "
                     "UART-строки — только из sketch_serial_inputs.json, если они заданы.")
        answer = QMessageBox.question(
            self, tr("title_simulide_sketch_verify"), "\n".join(lines),
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
            QMessageBox.StandardButton.No)
        if answer != QMessageBox.StandardButton.Yes:
            return
        self._start_worker(
            "simulide_sketch_verify", "Проверка скетча в управляемой SimulIDE…",
            runner=runner, circuit=setup[0], circ_id=setup[1], mcu_type=self.current_mcu,
            original_hex=str(original), candidate_hex=str(candidate),
            scenario=scenario, proposal=proposal,
            output_dir=str(sim_dir / "sketch"),
            project_dir=str(self.current_project_dir))

    def action_compare_simulide_vcd(self):
        """Compare recorded channels without assuming pin names or board type."""
        if not self.current_project_dir:
            QMessageBox.warning(self, "SimulIDE", tr("msg_open_project_first"))
            return
        original, _ = QFileDialog.getOpenFileName(self, "VCD исходной прошивки", "", "VCD (*.vcd)")
        if not original:
            return
        reconstructed, _ = QFileDialog.getOpenFileName(self, "VCD восстановленной прошивки", "", "VCD (*.vcd)")
        if not reconstructed:
            return
        tolerance_ms, ok = QInputDialog.getDouble(
            self, "Допуск по времени", "Допуск для каждого фронта, мс:",
            10.0, 0.0, 60000.0, 3)
        if not ok:
            return
        self._start_worker(
            "simulide_vcd_compare", "Сравнение цифровых каналов VCD…",
            original_vcd=original, reconstructed_vcd=reconstructed,
            tolerance_s=tolerance_ms / 1000,
            report_path=self.current_project_dir / "verification" / "simulide" / "vcd_comparison.json")

    def action_compare_simulide_traces(self):
        """Compare user-supplied pin captures; never claim to control SR2."""
        if not self.current_project_dir:
            QMessageBox.warning(self, "SimulIDE", tr("msg_open_project_first"))
            return
        original, _ = QFileDialog.getOpenFileName(
            self, "Трасса исходного HEX (time_s,level)", "", "CSV (*.csv)")
        if not original:
            return
        reconstructed, _ = QFileDialog.getOpenFileName(
            self, "Трасса восстановленного HEX (time_s,level)", "", "CSV (*.csv)")
        if not reconstructed:
            return
        tolerance_ms, ok = QInputDialog.getDouble(
            self, "Допуск по времени", "Допуск для каждого фронта, мс:",
            10.0, 0.0, 60000.0, 3)
        if not ok:
            return
        self._start_worker(
            "simulide_traces", "Сравнение цифровых трасс…",
            original_csv=original, reconstructed_csv=reconstructed,
            tolerance_s=tolerance_ms / 1000,
            report_path=self.current_project_dir / "verification" / "simulide" / "digital_trace_report.json")

    def action_run_simulide(self):
        """Prepare an isolated circuit and open it in the external simulator."""
        default_hex = ""
        rec_hex, stale_reason = None, None
        if self.current_project_dir:
            rec_hex, stale_reason = self._reconstructed_build_state()
            if stale_reason is None:
                default_hex = str(rec_hex)
            else:
                original = self.pm.get_original_firmware_path()
                if original:
                    default_hex = str(original)
        firmware_path, _ = QFileDialog.getOpenFileName(
            self, "Выберите HEX для SimulIDE", default_hex,
            "Firmware (*.hex *.ihx);;All files (*.*)")
        if not firmware_path:
            return
        if stale_reason is not None and rec_hex and Path(firmware_path).resolve() == rec_hex.resolve():
            answer = QMessageBox.question(
                self, "SimulIDE", tr("msg_open_stale_hex_anyway").format(stale_reason),
                QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
                QMessageBox.StandardButton.No)
            if answer != QMessageBox.StandardButton.Yes:
                return
        setup = self._simulide_setup()
        if not setup:
            return
        executable = self._simulide_executable()
        if not executable:
            return
        if self.current_project_dir:
            output_dir = self.current_project_dir / "verification" / "simulide"
        else:
            simulide_tmp = self.pm.ensure_temp_dir() / "verification" / "simulide"
            simulide_tmp.mkdir(parents=True, exist_ok=True)
            output_dir = Path(tempfile.mkdtemp(prefix="simulide-ide-", dir=str(simulide_tmp)))
        self._start_worker(
            "simulide_run", "Подготовка схемы и запуск SimulIDE…",
            circuit=setup[0], circ_id=setup[1], executable=executable,
            firmware_path=firmware_path, mcu_type=self.current_mcu,
            f_cpu=self.current_f_cpu, output_dir=output_dir)

    def _reconstructed_build_state(self) -> tuple[Path, str | None]:
        """Путь к reconstructed.hex и причина, по которой он не соответствует коду C++."""
        hex_path = self.current_project_dir / "reconstructed_src" / "reconstructed.hex"
        source = self._active_cpp_text() if callable(getattr(self, "_active_cpp_text", None)) else ""
        if not source.strip():
            # Голые экземпляры (тесты с фейковым self): прямой фолбэк по редакторам.
            _editor = getattr(self, "cpp_heuristic_editor", None) or getattr(self, "cpp_editor", None)
            if _editor is not None:
                source = _editor.toPlainText()
        if not source.strip():
            return hex_path, "Редактор C++ пуст: нельзя подтвердить актуальность HEX. Создайте и скомпилируйте C++."
        return hex_path, stale_build_reason(hex_path, source,
                                             mcu_type=self.current_mcu, f_cpu=self.current_f_cpu)

    def action_verify_io(self):
        if not self.current_project_dir:
            QMessageBox.warning(self, tr("title_attention"), tr("msg_create_or_open_project"))
            return

        orig_fw = self.pm.get_original_firmware_path()
        if orig_fw is None:
            QMessageBox.warning(self, tr("title_attention"), tr("msg_original_not_found"))
            return

        rec_hex, stale_reason = self._reconstructed_build_state()
        if stale_reason is not None:
            QMessageBox.warning(self, tr("title_attention"), stale_reason)
            return

        self._start_worker(
            "verify_io",
            tr("status_io_progress"),
            verifier=self.verifier,
            orig_hex=orig_fw,
            rec_hex=rec_hex,
            mcu_type=self.current_mcu,
            f_cpu=self.current_f_cpu,
        )

    def _toggle_terminal_dock(self):
        if self.dock_terminal.isVisible():
            self.dock_terminal.hide()
        else:
            self.dock_terminal.show()
            self.dock_terminal.raise_()

    def _toggle_cmd_terminal_dock(self):
        if self.dock_cmd_terminal.isVisible():
            self.dock_cmd_terminal.hide()
        else:
            self.dock_cmd_terminal.show()
            self.dock_cmd_terminal.raise_()
            if not self.dock_cmd_terminal.is_running():
                self.dock_cmd_terminal.start_shell()

    def _toggle_problems_dock(self):
        if self.problems_dock.isVisible():
            self.problems_dock.hide()
        else:
            self.problems_dock.show()
            self.problems_dock.raise_()

    def _toggle_debugger_dock(self):
        if self.dock_debugger.isVisible():
            self.dock_debugger.hide()
        else:
            self.dock_debugger.show()
            self.dock_debugger.raise_()

    def _toggle_ai_dock(self):
        if self.dock_ai.isVisible():
            self.dock_ai.hide()
        else:
            self.dock_ai.show()
            self.dock_ai.raise_()

    def closeEvent(self, event):
        """Останавливает фоновые потоки и закрывает COM-порт до уничтожения окна."""
        try:
            self.dock_terminal.shutdown()
        except Exception:
            pass
        try:
            if getattr(self, "dock_cmd_terminal", None) is not None:
                self.dock_cmd_terminal.stop_shell()
        except Exception:
            pass
        try:
            if getattr(self, "git_window", None) is not None:
                self.git_window.close()
        except Exception:
            pass

        self._pending_pin_list = None
        tempfile.tempdir = None  # проектный .tmp мог исчезнуть вместе с проектом
        if self.worker is not None and self.worker.isRunning():
            self.worker.request_cancel()
            if not self.worker.wait(2000):
                self.worker.terminate()
                self.worker.wait(500)

        super().closeEvent(event)
