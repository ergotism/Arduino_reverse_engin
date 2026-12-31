"""Построение главного меню окна (выделено из MainWindow._init_menu).

Механика та же: функция получает окно и создаёт меню/действия на нём;
атрибуты act_m_* и _pipeline_actions живут на самом окне, поэтому
retranslate_ui и остальные методы MainWindow работают без изменений.
"""
from __future__ import annotations

from PySide6.QtGui import QKeySequence

from core.i18n import tr
from gui.ir_tabs_mixin import IR_SKELETON_TAB


def build_menus(win) -> None:
    menu = win.menuBar()

    win.file_menu = menu.addMenu(tr("menu_file"))
    win.act_m_new = win.file_menu.addAction(tr("btn_new_project"), win.action_new_project)
    win.act_m_open_proj = win.file_menu.addAction(tr("btn_open_project"), win.action_open_project)
    # Недавние проекты (сессия): наполнение — MainWindow._refresh_recent_projects_menu
    # (вызывается при построении меню, после открытия/сброса списка и retranslate).
    win.menu_recent_projects = win.file_menu.addMenu(tr("menu_recent_projects"))
    win._recent_menu_actions = []
    win._refresh_recent_projects_menu()
    win.act_m_open_hex = win.file_menu.addAction(tr("btn_open_hex"), win.action_open_hex)
    win.act_m_dump = win.file_menu.addAction(tr("btn_dump_mcu"), win.action_dump_mcu)
    win.act_m_flash = win.file_menu.addAction(tr("btn_flash_mcu"), win.action_flash_mcu)
    win.file_menu.addSeparator()
    win.act_m_exit = win.file_menu.addAction(tr("menu_exit"), win.close)

    win.edit_menu = menu.addMenu(tr("menu_edit"))
    win.act_m_undo = win.edit_menu.addAction(tr("btn_undo_analysis"), win.action_undo_analysis)
    win.act_m_undo.setShortcut(QKeySequence("Ctrl+Alt+Z"))
    win.act_m_undo.setEnabled(False)
    win.act_m_redo = win.edit_menu.addAction(tr("btn_redo_analysis"), win.action_redo_analysis)
    win.act_m_redo.setShortcut(QKeySequence("Ctrl+Alt+Y"))
    win.act_m_redo.setEnabled(False)
    win.edit_menu.addSeparator()
    win.act_m_find = win.edit_menu.addAction("Найти в редакторе", lambda: win._open_active_find(False))
    win.act_m_replace = win.edit_menu.addAction("Найти и заменить (C++)", lambda: win._open_active_find(True))
    win.act_m_goto = win.edit_menu.addAction("Перейти к строке / адресу...", win._open_active_goto)
    win.edit_menu.addSeparator()
    win.act_m_clear_auto = win.edit_menu.addAction(tr("btn_clear_auto"), win.action_clear_auto_layer)

    win.tools_menu = menu.addMenu(tr("menu_tools"))
    win.act_m_disasm = win.tools_menu.addAction(tr("btn_disasm_verify"), win.action_disasm_verify)
    win.act_m_static = win.tools_menu.addAction(tr("btn_static_analyze"), win.action_static_analyze)
    win.act_m_reachability = win.tools_menu.addAction(
        "Область достижимости ASM…", win.action_analyze_reachability
    )
    win.act_m_build_skeletons = win.tools_menu.addAction(
        tr("menu_build_skeletons"), lambda: win.action_build_skeletons()
    )
    win.act_m_build_ir_skeleton = win.tools_menu.addAction(
        tr("act_ir_skeleton"), lambda: win.action_build_skeletons(IR_SKELETON_TAB)
    )
    win.act_m_arduino_evidence = win.tools_menu.addAction(
        tr("menu_arduino_evidence"), win.action_arduino_evidence)
    win.act_m_arduino_generate = win.tools_menu.addAction(
        tr("menu_arduino_generate"), win.action_arduino_generate)
    win.act_m_arduino_compile = win.tools_menu.addAction(
        tr("menu_arduino_compile"), win.action_arduino_compile)
    win.act_m_auto_reconstruct = win.tools_menu.addAction(
        tr("menu_auto_reconstruct"), win.action_auto_reconstruct)
    win.tools_menu.addSeparator()
    win.act_m_list_pins = win.tools_menu.addAction(tr("menu_list_pins"), win.action_list_pins)
    win.act_m_reasm = win.tools_menu.addAction(tr("btn_reasm_verify"), win.action_reasm_verify)
    win.act_m_ai = win.tools_menu.addAction(tr("btn_ai_reconstruct"), win.action_ai_reconstruct)
    win.act_m_compile = win.tools_menu.addAction(tr("btn_compile_cpp"), win.action_compile_cpp)
    win.act_m_syntax = win.tools_menu.addAction(tr("btn_check_syntax"), win.action_check_cpp_syntax)
    win.act_m_compile_current = win.tools_menu.addAction(
        tr("btn_compile_current"), win.action_compile_current_variant)
    win.act_m_compile_current.setToolTip(tr("tip_compile_current"))
    win.act_m_build_all = win.tools_menu.addAction(
        tr("btn_compile_all_variants"), win.action_build_all_variants)
    win.act_m_build_all.setToolTip(tr("tip_compile_all_variants"))
    win.act_m_run_variant = win.tools_menu.addAction(
        tr("btn_run_variant"), win.action_run_current_variant)
    win.act_m_run_variant.setToolTip(tr("tip_run_variant"))
    win.act_m_dependencies = win.tools_menu.addAction(
        tr("btn_dependencies"), win.action_show_dependencies)
    win.act_m_profiler = win.tools_menu.addAction(
        tr("btn_profiler"), win.action_show_profiler)
    win.act_m_verify_io = win.tools_menu.addAction(tr("btn_verify_io"), win.action_verify_io)
    win.act_m_simulide = win.tools_menu.addAction("Открыть HEX в SimulIDE…", win.action_run_simulide)
    win.act_m_simulide_inventory = win.tools_menu.addAction("Показать конфигурацию схемы SimulIDE…", win.action_show_simulide_mcus)
    win.act_m_simulide_select = win.tools_menu.addAction("Выбрать другую схему SimulIDE…", win.action_select_simulide_circuit)
    win.act_m_simulide_compare = win.tools_menu.addAction("Подготовить схемы для сравнения в SimulIDE…", win.action_compare_simulide)
    win.act_m_simulide_traces = win.tools_menu.addAction("Сравнить цифровые трассы (CSV)…", win.action_compare_simulide_traces)
    win.act_m_simulide_vcd = win.tools_menu.addAction("Сравнить каналы SimulIDE (VCD)…", win.action_compare_simulide_vcd)
    win.act_m_simulide_auto = win.tools_menu.addAction("Автотест I/O (управляемая SimulIDE)…", win.action_auto_verify_simulide)
    win.act_m_simulide_auto_edit = win.tools_menu.addAction(
        "Изменить сценарий I/O и запустить…", lambda: win.action_auto_verify_simulide(edit=True))
    win.act_m_simulide_sketch = win.tools_menu.addAction(
        tr("menu_arduino_simulide_sketch"), win.action_verify_sketch_simulide)
    win.tools_menu.addSeparator()
    win.act_m_import_sym = win.tools_menu.addAction(tr("btn_import_symbols"), win.action_import_symbols)
    win.act_m_load_desc = win.tools_menu.addAction(tr("btn_load_device_desc"), win.action_load_device_desc)
    win.act_m_load_sigs = win.tools_menu.addAction(tr("btn_load_signatures"), win.action_load_signatures)
    win.act_m_extract_sigs_current = win.tools_menu.addAction(
        tr("btn_extract_signatures_current"), win.action_extract_signatures_current)
    win.act_m_extract_sigs_elf = win.tools_menu.addAction(
        tr("btn_extract_signatures_elf"), win.action_extract_signatures_elf)
    win.act_m_build_sig_corpus = win.tools_menu.addAction(
        tr("btn_build_signature_corpus"), win.action_build_signature_corpus)
    win.act_m_fw_diff = win.tools_menu.addAction(tr("btn_firmware_diff"), win.action_firmware_diff)
    win.act_m_rizin_import = win.tools_menu.addAction(tr("btn_rizin_import"), win.action_rizin_import)
    win.tools_menu.addSeparator()
    win.act_m_git = win.tools_menu.addAction(tr("btn_open_git"), win.action_open_git_window)
    win.act_m_git.setShortcut(QKeySequence("Ctrl+Shift+G"))
    win.act_m_git_term = win.tools_menu.addAction(tr("btn_git_terminal"), win.action_open_git_terminal)

    # Смена проекта во время фоновой задачи записала бы её результат не в тот проект.
    win._pipeline_actions.extend([
        win.act_m_new,
        win.act_m_open_proj,
        win.act_m_open_hex,
        win.act_m_dump,
        win.act_m_flash,
        win.act_m_disasm,
        win.act_m_static,
        win.act_m_list_pins,
        win.act_m_reasm,
        win.act_m_ai,
        win.act_m_compile,
        win.act_m_syntax,
        win.act_m_compile_current,
        win.act_m_build_all,
        win.act_m_run_variant,
        win.act_m_verify_io,
        win.act_m_simulide,
        win.act_m_simulide_inventory,
        win.act_m_simulide_select,
        win.act_m_simulide_compare,
        win.act_m_simulide_traces,
        win.act_m_simulide_vcd,
        win.act_m_simulide_auto,
        win.act_m_simulide_auto_edit,
        win.act_m_simulide_sketch,
    ])

    win.act_m_settings = menu.addAction(tr("menu_settings"), win.open_settings)
    win.act_m_help = menu.addAction(tr("menu_help"), win.open_help)
    win.act_m_help.setShortcut("F1")
    win.act_m_about = menu.addAction(tr("menu_about"), win.open_about)
    # Отдельного пункта «Справочник модулей» в меню больше нет: MODULE_REFERENCE.md
    # открывается вкладкой внутри «Справки» (все документы docs/ — там).
