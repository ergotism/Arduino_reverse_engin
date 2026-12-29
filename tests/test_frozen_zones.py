"""Ревизия «застывших» зон: TEMP-политика бэкендов/сборщиков и i18n замороженных виджетов."""
from __future__ import annotations

import os
import types
from pathlib import Path

import pytest


def test_backend_temp_dir_honors_temp_root(tmp_path: Path) -> None:
    from core.backends.base_backend import BaseBackend

    class _FakeBackend(BaseBackend):
        backend_id = "fake"

        def check_tools(self, mcu_type=None):
            return True, []

        def disassemble(self, input_firmware, output_asm=None, mcu_type="atmega328p"):
            return {}

        def assemble(self, asm_path, output_path, mcu_type="atmega328p", segments=None):
            return {}

        def round_trip_verify(self, original_firmware, asm_output, reassembled_output,
                              mcu_type="atmega328p"):
            return {}

    backend = _FakeBackend()
    assert backend.temp_root is None
    with backend._temp_dir("probe-") as created:
        # Без temp_root — системный TEMP (прежнее поведение для инструментов).
        assert Path(created).is_dir()
    root = tmp_path / "proj" / ".tmp"
    backend.temp_root = root
    with backend._temp_dir("probe-") as created:
        assert Path(created).parent == root
    assert root.is_dir()  # корень создан помощником


def test_cpp_compiler_temp_parent_helper(tmp_path: Path) -> None:
    from core.cpp_compiler import _temp_parent

    assert _temp_parent(None) is None
    target = tmp_path / "nested" / ".tmp"
    assert _temp_parent(target) == str(target)
    assert target.is_dir()


def test_variant_build_forwards_temp_root(tmp_path: Path) -> None:
    from core.variant_build import build_all_variants

    sketch = tmp_path / "sketch"
    sketch.mkdir()
    (sketch / "native.cpp").write_text("int main(){return 0;}\n", encoding="utf-8")
    seen: dict = {}

    class FakeCompiler:
        def compile_cpp(self, code, output_hex, **kwargs):
            seen.update(kwargs)
            Path(output_hex).parent.mkdir(parents=True, exist_ok=True)
            Path(output_hex).write_text(":100000000C9434000000000000000000\n",
                                         encoding="utf-8")
            return {"success": True, "stage": "ok", "diagnostics": []}

    report = build_all_variants(
        sketch, tmp_path / "build", cpp_compiler=FakeCompiler(),
        temp_root=str(tmp_path / ".tmp"))
    assert report["summary"]["ok"] == 1
    assert seen.get("temp_root") == str(tmp_path / ".tmp")


def test_dead_setting_removed_and_new_i18n_keys_parity() -> None:
    from core.config_manager import DEFAULT_SETTINGS
    from core.i18n import TRANSLATIONS

    assert "arduino_core_version" not in DEFAULT_SETTINGS
    ru, en = TRANSLATIONS["ru"], TRANSLATIONS["en"]
    prefixes = ("dbg_", "agent_", "theme_dark", "theme_midnight_blue",
                "theme_matrix", "theme_light", "btn_select_all",
                "btn_unselect_all", "btn_reject_all")
    for key in ru:
        if key.startswith(prefixes):
            assert key in en and en[key], f"нет EN для {key}"
            assert ru[key], f"пустой RU для {key}"


def test_init_ui_is_decomposed_into_builders() -> None:
    """Страж против возврата 434-строчного год-метода _init_ui."""
    import ast

    tree = ast.parse(Path("gui/main_window.py").read_text(encoding="utf-8"))
    main_cls = next(n for n in ast.walk(tree)
                    if isinstance(n, ast.ClassDef) and n.name == "MainWindow")
    methods = {n.name: n for n in main_cls.body if isinstance(n, ast.FunctionDef)}
    for helper in ("_build_asm_page", "_build_docks", "_build_toolbars"):
        assert helper in methods, f"нет помощника {helper}"
    # Legacy-страница reconstructed.cpp удалена (PR 3/3 ревизии):
    # ни метода-билдера, ни pool-атрибута cpp_editor быть не должно.
    assert "_build_cpp_page" not in methods
    src = Path("gui/main_window.py").read_text(encoding="utf-8")
    assert "self.cpp_editor" not in src
    ui = methods["_init_ui"]
    span = ui.end_lineno - ui.lineno + 1
    assert span <= 40, f"_init_ui снова разросся: {span} строк"


def test_agent_and_debug_widgets_render_english(tmp_path: Path, monkeypatch) -> None:
    os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
    try:
        from PySide6.QtWidgets import QApplication
        from gui.widgets.agent_review_dialog import AgentReviewDialog
        from gui.widgets.debug_monitor_dock import DebugMonitorDockWidget
    except ImportError as exc:  # libGL и т.п.
        pytest.skip(f"Qt недоступен: {exc}")
    QApplication.instance() or QApplication([])
    fake_config = types.SimpleNamespace(
        get=lambda key, default=None: "en" if key == "language" else default)
    monkeypatch.setattr("core.i18n.config", fake_config)

    dlg = AgentReviewDialog([], None)
    try:
        assert dlg.windowTitle() == "AI Agent Change Review"
        assert dlg.btn_apply.text() == "Apply selected (0)"
        assert dlg.chk_promote.text().startswith("Pin straight into the user layer")
    finally:
        dlg.close()
        dlg.deleteLater()

    dock = DebugMonitorDockWidget(theme_name="dark")
    try:
        assert dock.btn_reset.text() == "⟲ Reset"
        assert dock.btn_step.text() == "Step →"
        assert "Debugger:" in dock.lbl_status.text()
    finally:
        dock.close()
        dock.deleteLater()
