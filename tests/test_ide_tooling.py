"""IDE-инструментарий: диагностика компилятора, сборка всех вариантов,
хост-ранер, профайлер, зависимости и подсветка проблем в редакторе."""
from __future__ import annotations

import os
import sys
import types
from pathlib import Path

import pytest

ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from core.cpp_compiler import parse_gcc_diagnostics  # noqa: E402
from core.dependencies import classify_header, dependency_report  # noqa: E402
from core.host_runner import run_variant_host  # noqa: E402
from core.profiler import profile_program, summarize_builds  # noqa: E402
from core.variant_build import build_all_variants, discover_variants  # noqa: E402


# ---------------------------------------------------------------- diagnostics

def test_parse_gcc_diagnostics() -> None:
    text = (
        "In file included from x.cpp:1:\n"
        "reconstructed.cpp:12:5: error: 'foo' was not declared in this scope\n"
        "strict.cpp:3: warning: unused variable 'y' [-Wunused-variable]\n"
        "merged.cpp:7:9: fatal error: avr/io.h: No such file or directory\n"
        "undefined reference to `crash'\n"
    )
    diags = parse_gcc_diagnostics(text)
    assert [d["severity"] for d in diags] == ["error", "warning", "fatal error"]
    assert diags[0]["line"] == 12 and diags[0]["column"] == 5
    assert diags[1]["file"] == "strict.cpp" and diags[1]["column"] == 0
    assert parse_gcc_diagnostics("") == []


# --------------------------------------------------------------- variant build

class _FakeCppCompiler:
    """compile_cpp() повторяет контракт CppCompiler при отсутствующем avr-g++."""

    def compile_cpp(self, code, output_hex, **kwargs):
        return {"success": False, "stage": "tools", "diagnostics": [],
                "error": "avr-gcc / avr-g++ не найден в системе."}


class _FakeArduinoCompiler:
    def __init__(self, success: bool = True):
        self.success = success
        self.calls: list[tuple] = []

    def compile_sketch(self, sketch_dir, fqbn, out_dir, **kwargs):
        self.calls.append((Path(sketch_dir), fqbn, Path(out_dir)))
        hex_path = Path(out_dir) / "sketch.hex"
        hex_path.parent.mkdir(parents=True, exist_ok=True)
        hex_path.write_text(":00000001FF\n", encoding="utf-8")
        return {
            "success": self.success,
            "stage": "ok" if self.success else "compilation",
            "hex_path": str(hex_path), "elf_path": "",
            "flash_used": 1234 if self.success else None,
            "flash_size": 32768, "error": "" if self.success else "boom",
            "manifest": "", "command": [],
        }


def _sketch_dir(tmp_path: Path, *, with_sketch: bool = True) -> Path:
    sketch = tmp_path / "sketch" / "demo"
    sketch.mkdir(parents=True)
    if with_sketch:
        (sketch / "demo.ino").write_text(
            "void setup(void) {}\nvoid loop(void) {}\n", encoding="utf-8")
    (sketch / "strict.cpp").write_text(
        "#include <stdint.h>\nint main(void) { return 0; }\n", encoding="utf-8")
    (sketch / "pseudo.c").write_text("// pseudo-c: do not build\n", encoding="utf-8")
    return sketch


def test_discover_variants_skips_pseudo(tmp_path: Path) -> None:
    sketch = _sketch_dir(tmp_path)
    variants = discover_variants(sketch)
    names = [v.name for v in variants]
    assert "strict" in names and "sketch_ready" in names
    assert "pseudo" not in names
    assert all(v.path.exists() for v in variants)


def test_build_all_variants_reports_tools_and_sketch_outcome(tmp_path: Path) -> None:
    sketch = _sketch_dir(tmp_path)
    fake_arduino = _FakeArduinoCompiler(success=True)
    build_dir = tmp_path / "build"
    report = build_all_variants(
        sketch, build_dir, cpp_compiler=_FakeCppCompiler(),
        arduino_compiler=fake_arduino, mcu_type="atmega328p",
        f_cpu=16_000_000, board_id="uno", fqbn="arduino:avr:uno")
    by_name = {v["name"]: v for v in report["variants"]}
    assert by_name["strict"]["success"] is False
    assert by_name["strict"]["stage"] == "tools"
    assert by_name["sketch_ready"]["success"] is True
    assert report["summary"]["ok"] == 1 and report["summary"]["total"] == 2
    assert fake_arduino.calls[0][1] == "arduino:avr:uno"
    assert any("pseudo.c не собирается" in n for n in report["notes"])
    assert (build_dir / "sketch_ready" / "sketch.hex").is_file()


def test_build_all_variants_no_sources(tmp_path: Path) -> None:
    empty = tmp_path / "empty"
    empty.mkdir()
    report = build_all_variants(empty, tmp_path / "build")
    assert report["variants"] == []
    assert any("нет вариантов для сборки" in n for n in report["notes"])


# ------------------------------------------------------------------ host runner

def test_host_runner_own_main() -> None:
    res = run_variant_host(
        '#include <cstdio>\nint main(void) { std::printf("hi\\n"); return 0; }\n')
    assert res["compiled"] and res["ran"] and res["mode"] == "own_main"
    assert res["exit_code"] == 0 and "hi" in res["stdout"]


def test_host_runner_sketch_mode() -> None:
    res = run_variant_host("void setup(void) {}\nvoid loop(void) {}\n")
    assert res["compiled"] and res["ran"] and res["mode"] == "sketch"
    assert res["exit_code"] == 0 and not res["timed_out"]


def test_host_runner_timeout_and_empty() -> None:
    res = run_variant_host(
        "void setup(void) {}\nvoid loop(void) { for (;;) {} }\n", timeout_s=1.0)
    assert res["timed_out"] is True
    empty = run_variant_host("")
    assert empty["compiled"] is False and "пуст" in empty["error"]


# --------------------------------------------------------------------- profiler

def _timer_program():
    from core.analysis.ir_program import build_ir_program

    asm = (ROOT_DIR / "tests" / "fixtures" / "ir_timer_table.asm").read_text(
        encoding="utf-8")
    return build_ir_program(asm, mcu_type="atmega328p", f_cpu=16_000_000)


def test_profiler_static_program() -> None:
    prog = _timer_program()
    prof = profile_program(prog)
    assert prof["functions"] == len(prog.functions) > 0
    assert prof["instructions"] > 0
    assert prof["flash_bytes_estimate"] > 0
    assert prof["top_functions"]  # отсортированы по размеру


def test_summarize_builds() -> None:
    report = {
        "variants": [
            {"name": "strict", "success": True, "flash_used": 100,
             "ram_static_used": 5, "elapsed_s": 1.5, "diagnostics": []},
        ],
        "summary": {"total": 1, "ok": 1, "failed": 0},
    }
    summary = summarize_builds(build_report=report)
    assert summary["variants"][0]["name"] == "strict"
    assert summary["variants"][0]["flash_used"] == 100


# ----------------------------------------------------------------- dependencies

def test_dependency_report_categories() -> None:
    fake_tools = types.SimpleNamespace(
        avr_gcc=None, avr_gpp=None, avr_objcopy=None, avr_objdump=None,
        arduino_cli=None)
    fake_arduino = types.SimpleNamespace(installed_cores=lambda: ["arduino:avr"])
    report = dependency_report(
        {"strict": "#include <avr/io.h>\n#include \"mylib/local.h\"\n"
                   "#include <Arduino.h>\n"},
        toolchain=fake_tools, arduino_compiler=fake_arduino,
        fqbn="arduino:avr:uno")
    cats = {e["header"]: e["category"] for e in report["includes"]}
    assert cats["avr/io.h"] == "avr-libc"
    assert cats["mylib/local.h"] == "unknown"
    assert cats["Arduino.h"] == "arduino-core"
    assert report["arduino"]["core_installed"] is True
    assert report["missing_headers"] == ["mylib/local.h"]


def test_classify_header() -> None:
    assert classify_header("avr/interrupt.h")["category"] == "avr-libc"
    assert classify_header("Wire.h")["library"] == "Wire"
    assert classify_header("something/odd.h")["category"] == "unknown"


def test_library_discovery_in_fake_arduino15(tmp_path: Path) -> None:
    """Установленные библиотеки находятся по заголовку в Arduino15/libraries:
    src/ — include-каталог, корень библиотеки — тоже; пути наружу не ищутся."""
    from core.dependencies import (
        find_header_include_dir,
        find_include_dirs,
        library_search_roots,
    )

    libs = tmp_path / "Arduino15" / "libraries"
    (libs / "Servo" / "src").mkdir(parents=True)
    (libs / "Servo" / "src" / "Servo.h").write_text("#pragma once\n", encoding="utf-8")
    (libs / "FooLib").mkdir()
    (libs / "FooLib" / "Foo.h").write_text("", encoding="utf-8")
    roots = library_search_roots([tmp_path / "Arduino15"])
    assert find_header_include_dir("Servo.h", roots) == (libs / "Servo" / "src").resolve()
    assert find_header_include_dir("Foo.h", roots) == (libs / "FooLib").resolve()
    assert find_header_include_dir("Nope.h", roots) is None
    assert find_header_include_dir("../Servo.h", roots) is None
    assert find_include_dirs(["Servo.h", "Nope.h"], roots) == {
        "Servo.h": (libs / "Servo" / "src").resolve()}


def test_dependency_report_missing_libraries(tmp_path: Path) -> None:
    """Отчёт: установленность библиотек, install-подсказки и missing_libraries
    для кнопки установки; unknown-заголовок остаётся в missing_headers."""
    libs = tmp_path / "libraries"
    (libs / "Servo" / "src").mkdir(parents=True)
    (libs / "Servo" / "src" / "Servo.h").write_text("", encoding="utf-8")
    fake_tools = types.SimpleNamespace(
        avr_gcc=None, avr_gpp=None, avr_objcopy=None, avr_objdump=None,
        arduino_cli=None, arduino_ide_dir=None, arduino15_dir=None)
    fake_arduino = types.SimpleNamespace(installed_cores=lambda: ["arduino:avr"])
    report = dependency_report(
        {"heuristic": "#include <Servo.h>\n#include <LiquidCrystal.h>\n"
                      "#include <avr/io.h>\n#include <mylib/local.h>\n"},
        toolchain=fake_tools, arduino_compiler=fake_arduino,
        fqbn="arduino:avr:uno", library_roots=[libs])
    by_header = {e["header"]: e for e in report["includes"]}
    assert by_header["Servo.h"]["installed"] is True
    assert by_header["Servo.h"]["include_dir"]
    assert by_header["LiquidCrystal.h"]["installed"] is False
    assert by_header["LiquidCrystal.h"]["install_hint"] == "arduino-cli lib install LiquidCrystal"
    assert by_header["avr/io.h"]["installed"] is True
    assert by_header["mylib/local.h"]["installed"] is False
    assert report["missing_libraries"] == ["LiquidCrystal"]
    assert report["missing_headers"] == ["mylib/local.h"]


def test_missing_include_hint_and_sanitize() -> None:
    from core.dependencies import missing_include_hint, sanitize_library_names

    hint = missing_include_hint("x.cpp:1: fatal error: Servo.h: No such file or directory")
    assert hint is not None and hint["library"] == "Servo"
    assert hint["install_hint"] == "arduino-cli lib install Servo"
    core_hint = missing_include_hint("fatal error: Arduino.h: No such file or directory")
    assert core_hint is not None and "core install arduino:avr" in core_hint["install_hint"]
    assert missing_include_hint("error: 'foo' was not declared in this scope") is None
    assert sanitize_library_names(
        ["Servo", "bad name", "../evil", "LiquidCrystal", "Servo", ""]) == [
            "Servo", "LiquidCrystal"]


def test_cpp_compiler_library_include_dirs_and_foreign_guard(
        tmp_path: Path, monkeypatch) -> None:
    """CppCompiler: -I каталоги установленных библиотек + каталог проекта
    разрешены охранником чужих include; чужие файлы вне них — по-прежнему нет."""
    import core.dependencies as deps
    from core.cpp_compiler import CppCompiler

    libs = tmp_path / "libraries"
    src = libs / "Servo" / "src"
    src.mkdir(parents=True)
    (src / "Servo.h").write_text("#pragma once\n", encoding="utf-8")
    proj = tmp_path / "proj"
    proj.mkdir()
    (proj / "mylib.h").write_text("#pragma once\n", encoding="utf-8")
    monkeypatch.setattr(deps, "library_search_roots", lambda roots=None: [libs])

    comp = CppCompiler.__new__(CppCompiler)
    comp._include_dir_cache = {}
    comp._lib_dirs_cache = {}
    dirs = comp._library_include_dirs('#include <Servo.h>\n#include "mylib.h"\n', [proj])
    assert src.resolve() in dirs and proj.resolve() in dirs

    tc_dir = tmp_path / "tc"
    tc_dir.mkdir()
    comp._include_dir_cache[("fake-g++", "atmega328p")] = [tc_dir.resolve()]
    work = tmp_path / "work"
    work.mkdir()
    err_ok = f". {src / 'Servo.h'}\n. {proj / 'mylib.h'}\n"
    err_bad = f". {src / 'Servo.h'}\n. /etc/passwd.h\n"
    assert comp._foreign_include(
        "fake-g++", "atmega328p", work, err_ok, extra_allowed=dirs) is None
    assert comp._foreign_include(
        "fake-g++", "atmega328p", work, err_bad, extra_allowed=dirs) == "/etc/passwd.h"


def test_terminal_decode_fallbacks() -> None:
    """Вывод оболочки: UTF-8 как есть; CP866 русской консоли не превращается
    в кашу; на Windows PowerShell стартует с UTF-8-инициализацией."""
    try:
        from gui.widgets.terminal_dock import decode_terminal_output, default_shell
    except ImportError as exc:  # libGL и т.п.
        pytest.skip(f"Qt недоступен: {exc}")
    assert decode_terminal_output("Привет, мир!".encode("utf-8")) == "Привет, мир!"
    assert decode_terminal_output("Привет, мир!".encode("cp866")) == "Привет, мир!"
    assert decode_terminal_output(b"plain ascii\n") == "plain ascii\n"
    assert decode_terminal_output(b"") == ""
    if sys.platform == "win32":
        prog, args = default_shell()
        if Path(prog).name.lower().startswith(("pwsh", "powershell")):
            assert "-NoExit" in args and any("OutputEncoding" in a for a in args)


def test_worker_elf_disasm_dispatches_avr_backend(monkeypatch) -> None:
    """ELF-секции: AVR дизассемблирует AvrBackend (Generic AVR не умеет),
    прочие архитектуры — GenericObjdumpBackend."""
    try:
        import core.backends.avr_backend as avr_mod
        import core.backends.objdump_backend as gen_mod
        from gui.pipeline_worker import PipelineWorker
    except ImportError as exc:  # libGL и т.п.
        pytest.skip(f"Qt недоступен: {exc}")
    calls: list = []

    class _FakeAvr:
        def __init__(self, custom_bin_dir=None, **_kw):
            calls.append(("avr", custom_bin_dir))

        def disassemble(self, _path, mcu_type=None):
            return {"asm_text": "AVR-ASM"}

    class _FakeGen:
        def __init__(self, search_dirs=None, **_kw):
            calls.append(("gen", search_dirs))

        def disassemble(self, _path, mcu_type=None):
            return {"asm_text": "GEN-ASM"}

    monkeypatch.setattr(avr_mod, "AVRBackend", _FakeAvr)
    monkeypatch.setattr(gen_mod, "GenericObjdumpBackend", _FakeGen)
    worker = PipelineWorker.__new__(PipelineWorker)
    section = types.SimpleNamespace(data=b"\x00\x00", addr=0)
    out = worker._disassemble_sections_objdump([section], "atmega328p", search_dirs=None)
    assert out == "AVR-ASM" and calls[-1][0] == "avr"
    out = worker._disassemble_sections_objdump([section], "stm32f103c8", search_dirs=None)
    assert out == "GEN-ASM" and calls[-1][0] == "gen"


# --------------------------------------------------------------------- logging

def test_setup_logging_to_file_and_idempotent(tmp_path: Path) -> None:
    import logging

    from core import log_setup

    log_file = tmp_path / "logs" / "test.log"
    root = logging.getLogger()
    handlers_before = len(root.handlers)
    path = log_setup.setup_logging(log_file, level="DEBUG")
    assert path == log_file
    logging.getLogger("test_ide_tooling").info("привет-лог %s", "мир")
    for handler in root.handlers:
        handler.flush()
    assert "привет-лог мир" in log_file.read_text(encoding="utf-8")
    # идемпотентно: второй вызов не меняет путь и не плодит обработчики
    again = log_setup.setup_logging(tmp_path / "other.log", level="INFO")
    assert again == log_file
    assert len(root.handlers) == handlers_before + 1
    assert log_setup.get_log_path() == log_file


# ------------------------------------------------- arduino diagnostics / dread

_FAIL_CLI = r'''
import sys
args = sys.argv[1:]
if args[:1] == ["version"]:
    print("arduino-cli  Version: 1.6.1 Commit: deadbeef")
elif args[:2] == ["core", "list"]:
    print("ID             Installed Latest Name")
    print("arduino:avr    1.8.8     1.8.8  Arduino AVR Boards")
elif args[:1] == ["compile"]:
    sys.stderr.write(
        "my_sketch.ino: In function 'void loop()':\n"
        "my_sketch.ino:11:5: error: 'foo' was not declared in this scope\n"
        "my_sketch.ino:12:1: warning: unused variable 'bar' [-Wunused-variable]\n"
        "Error during build: exit status 1\n")
    sys.exit(1)
else:
    print("unexpected", args, file=sys.stderr); sys.exit(9)
'''


def test_arduino_compile_failure_has_structured_diagnostics(tmp_path: Path) -> None:
    from core.arduino_compiler import ArduinoCliCompiler

    cli = tmp_path / "arduino-cli"
    cli.write_text("#!/usr/bin/env python3\n" + _FAIL_CLI, encoding="utf-8")
    cli.chmod(cli.stat().st_mode | 0o111)
    sketch = tmp_path / "my_sketch"
    sketch.mkdir()
    (sketch / "my_sketch.ino").write_text(
        "void setup(void) {}\nvoid loop(void) {}\n", encoding="utf-8")
    compiler = ArduinoCliCompiler(custom_arduino_cli_path=cli)
    result = compiler.compile_sketch(sketch, "arduino:avr:uno", tmp_path / "out")
    assert result["success"] is False
    assert result["stage"] == "compilation"
    diags = result["diagnostics"]
    assert [(d["line"], d["severity"]) for d in diags] == [(11, "error"), (12, "warning")]
    assert diags[0]["file"] == "my_sketch.ino" and diags[0]["column"] == 5


def test_dread_host_syntax_check_timeout(monkeypatch) -> None:
    import subprocess

    import core.verification.dread as dread

    def _raise_timeout(*_args, **_kwargs):
        raise subprocess.TimeoutExpired(cmd="g++", timeout=60)

    monkeypatch.setattr(dread.subprocess, "run", _raise_timeout)
    ok, message = dread.host_syntax_check("int main(void) { return 0; }\n")
    assert ok is False and "таймаут" in message


# ------------------------------------------------------- editor diagnostics (Qt)

def test_editor_diagnostics_highlight_and_clear() -> None:
    os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
    pytest.importorskip("PySide6")
    try:
        from PySide6.QtWidgets import QApplication
        from gui.widgets.code_editor import CodeEditor
        from gui.worker_results import WorkerResultsMixin
    except ImportError as exc:  # libGL и т.п.
        pytest.skip(f"Qt недоступен: {exc}")
    QApplication.instance() or QApplication([])
    editor = CodeEditor()
    editor.setPlainText("int a;\nint b;\nint c;\n")
    editor.set_diagnostics([
        {"line": 2, "severity": "error", "message": "x"},
        {"line": 2, "severity": "warning", "message": "y"},  # error побеждает
        {"line": 99, "severity": "error", "message": "out of range line ignored for render"},
    ])
    assert editor.diagnostics_count() == 2
    assert editor._diagnostics[1] == "error"
    # WorkerResultsMixin маршрутизирует по имени варианта в его редактор
    fake_self = object.__new__(WorkerResultsMixin)
    fake_self.cpp_heuristic_editor = editor
    WorkerResultsMixin._apply_variant_diagnostics(
        fake_self, "heuristic",
        [{"line": 1, "severity": "warning", "message": "w"}])
    assert editor._diagnostics == {0: "warning"}
    # Правка текста сбрасывает диагностики (они относились к прежнему тексту)
    cleared: list[int] = []
    editor.diagnostics_cleared.connect(lambda: cleared.append(1))
    editor.set_diagnostics([{"line": 1, "severity": "error", "message": "x"}])
    editor.setPlainText("int a;\n")
    assert editor.diagnostics_count() == 0
    assert cleared == [1]  # док «Проблемы» чистит вариант по этому сигналу
    editor.deleteLater()


def test_problems_dock_lifecycle_and_goto() -> None:
    os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
    pytest.importorskip("PySide6")
    try:
        from PySide6.QtWidgets import QApplication
        from gui.widgets.problems_dock import ProblemsDockWidget
    except ImportError as exc:
        pytest.skip(f"Qt недоступен: {exc}")
    QApplication.instance() or QApplication([])
    dock = ProblemsDockWidget()
    try:
        assert dock.diagnostics_count() == 0 and not dock.has_errors()
        dock.set_variant_diagnostics("strict", [
            {"line": 5, "severity": "warning", "message": "w", "column": 2},
            {"line": 3, "severity": "error", "message": "e", "column": 1},
        ])
        assert dock.diagnostics_count() == 2 and dock.has_errors()
        assert dock.table.rowCount() == 2
        # ошибки сортируются первыми
        assert dock._items[0]["line"] == 3
        # замена варианта пустым списком убирает его записи
        dock.set_variant_diagnostics("strict", [])
        assert dock.diagnostics_count() == 0
        # sketch_ready нормализуется в sketch
        dock.set_variant_diagnostics("sketch_ready", [
            {"line": 7, "severity": "error", "message": "boom"}])
        dock.set_variant_diagnostics("heuristic", [
            {"line": 2, "severity": "note", "message": "n"}])
        assert dock.diagnostics_count() == 2
        dock.clear_variant("sketch")
        assert dock.diagnostics_count() == 1
        # goto испускается с вариантом и строкой выбранной записи
        seen: list[tuple] = []
        dock.goto_requested.connect(lambda v, ln: seen.append((v, ln)))
        dock._activate_row(0)
        assert seen == [("heuristic", 2)]
        dock.clear_all()
        assert dock.diagnostics_count() == 0
    finally:
        dock.deleteLater()


def test_problems_dock_columns_stretch_to_width() -> None:
    """Колонки заполняют ширину дока сразу, включая пустую таблицу.

    Регрессия: без Stretch у колонки сообщения таблица не тянулась по
    ширине — resizeColumnsToContents() при пустом содержимом схлопывал
    колонки под заголовки, и остаток ширины дока оставался пустым.
    """
    os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
    pytest.importorskip("PySide6")
    try:
        from PySide6.QtWidgets import QApplication, QHeaderView
        from gui.widgets.problems_dock import ProblemsDockWidget
    except ImportError as exc:
        pytest.skip(f"Qt недоступен: {exc}")
    QApplication.instance() or QApplication([])
    dock = ProblemsDockWidget()
    try:
        hv = dock.table.horizontalHeader()
        for col in (0, 1, 2):
            assert hv.sectionResizeMode(col) == \
                QHeaderView.ResizeMode.ResizeToContents
        assert hv.sectionResizeMode(3) == QHeaderView.ResizeMode.Stretch
        assert hv.stretchLastSection()

        def _columns_fill_viewport() -> bool:
            QApplication.processEvents()
            viewport_w = dock.table.viewport().width()
            total = sum(dock.table.columnWidth(c) for c in range(4))
            return total >= viewport_w - 4

        dock.show()
        dock.resize(1000, 300)
        # Пустая таблица (док ещё не открывали с данными) уже растянута.
        assert _columns_fill_viewport()
        dock.set_variant_diagnostics("strict", [
            {"line": 5, "severity": "error", "column": 2,
             "message": "undefined reference to `foo'"}])
        assert _columns_fill_viewport()
        # Сообщение забирает остаток ширины, а не равную с остальными долю.
        assert dock.table.columnWidth(3) > dock.table.columnWidth(0)
    finally:
        dock.hide()
        dock.deleteLater()


def test_main_window_ide_tooling_wiring(tmp_path: Path) -> None:
    """Offscreen: новые действия/док терминала есть; карта вкладка→вариант."""
    os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
    try:
        from PySide6.QtWidgets import QApplication
        from gui.main_window import MainWindow
    except ImportError as exc:  # libGL и т.п.
        pytest.skip(f"Qt недоступен: {exc}")
    QApplication.instance() or QApplication([])
    win = MainWindow(workspace_dir=tmp_path)
    try:
        for attr in ("act_m_compile_current", "act_m_build_all",
                     "act_m_run_variant", "act_m_dependencies", "act_m_profiler",
                     "act_t_compile_current", "act_t_build_all", "act_t_run_variant"):
            assert getattr(win, attr, None) is not None, attr
        assert win.dock_cmd_terminal is not None
        assert win.btn_toggle_cmd_terminal is not None
        assert win.problems_dock is not None
        assert win.btn_toggle_problems is not None
        # Без открытых вкладок вариантов текущий вариант не определён → legacy cpp
        variant, _editor = win._current_variant_editor()
        assert variant is None
        # диагностики варианта попадают и в редактор, и в док «Проблемы»
        win._apply_variant_diagnostics("heuristic", [
            {"line": 1, "severity": "error", "message": "boom"}])
        assert win.problems_dock.diagnostics_count() == 1
        win._goto_problem("heuristic", 1)  # открывает вкладку и ставит курсор
        variant, _editor = win._current_variant_editor()
        assert variant == "heuristic"
        # Док терминала не запущен сам по себе (старт — по кнопке/тогглу)
        assert not win.dock_cmd_terminal.is_running()
    finally:
        win.close()
        win.deleteLater()


def test_current_variant_editor_recognizes_doc_tabs(tmp_path: Path) -> None:
    """Регрессия: вариант, открытый документом из дерева проекта
    (heuristic.cpp -> _open_file_tab), а не трековой кнопкой (pool-страница),
    обязан распознаваться текущим вариантом для запуска/компиляции;
    переход по «Проблемам» остаётся на документ-вкладке. Файлы вне каталога
    скетча вариантом не являются."""
    os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
    try:
        from PySide6.QtWidgets import QApplication
        from gui.main_window import MainWindow
    except ImportError as exc:  # libGL и т.п.
        pytest.skip(f"Qt недоступен: {exc}")
    QApplication.instance() or QApplication([])
    proj = tmp_path / "proj"
    sketch_dir = proj / "reconstructed_src"
    sketch_dir.mkdir(parents=True)
    (sketch_dir / "heuristic.cpp").write_text("void loop() {}\n", encoding="utf-8")
    (sketch_dir / "proj.ino").write_text("void setup() {}\n", encoding="utf-8")
    (proj / "proj.ino").write_text("void setup() {}\n", encoding="utf-8")
    (proj / "other.cpp").write_text("int x;\n", encoding="utf-8")
    win = MainWindow(workspace_dir=tmp_path)
    try:
        win.current_project_dir = proj
        # Документ дерева: heuristic.cpp — текущий вариант heuristic
        win._open_file_tab(sketch_dir / "heuristic.cpp")
        variant, editor = win._current_variant_editor()
        assert variant == "heuristic"
        doc_entries = [e for e in win._doc_editors
                       if str(e.get("path", "")).endswith("heuristic.cpp")]
        assert doc_entries and editor is doc_entries[0]["editor"]
        assert win._variant_editor("heuristic") is editor
        # Переход по проблеме не покидает документ-вкладку, pool не открывается
        page_before = win.main_tabs.currentWidget()
        win._goto_problem("heuristic", 1)
        assert win.main_tabs.currentWidget() is page_before
        assert "cpp_heuristic" not in win._open_pages
        # Канонический скетч проекта в каталоге скетча — вариант sketch
        win._open_file_tab(sketch_dir / "proj.ino")
        variant, _editor = win._current_variant_editor()
        assert variant == "sketch"
        # Произвольный .cpp вне каталога скетча вариантом не является
        win._open_file_tab(proj / "other.cpp")
        variant, editor = win._current_variant_editor()
        assert variant is None and editor is None
        # .ino вне каталога скетча — тоже не вариант
        win._open_file_tab(proj / "proj.ino")
        variant, _editor = win._current_variant_editor()
        assert variant is None
    finally:
        win.close()
        win.deleteLater()


def _doc_tab_buttons(win, suffix: str) -> list[str]:
    """Тексты кнопок открытой документ-вкладки по суффиксу её пути."""
    from PySide6.QtWidgets import QPushButton

    entry = next(e for e in win._doc_editors
                 if str(e.get("path", "")).endswith(suffix))
    page = win.main_tabs.widget(int(entry["tab_index"]))
    return [b.text() for b in page.findChildren(QPushButton)]


def test_doc_tabs_carry_kind_functionality(tmp_path: Path) -> None:
    """Функционал представления — на его вкладке-файле, не только из тулбара:
    скетч (.ino) — собрать/сгенерировать/проверить; IR-скелет
    (ir_skeleton.txt, read-only) — построить + треки + перегенерация;
    трек C++ (heuristic.cpp) — перегенерация/текущий вариант; обычный
    файл — только «Сохранить»."""
    os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
    try:
        from PySide6.QtWidgets import QApplication
        from gui.main_window import MainWindow
    except ImportError as exc:  # libGL и т.п.
        pytest.skip(f"Qt недоступен: {exc}")
    QApplication.instance() or QApplication([])
    from core.i18n import tr

    proj = tmp_path / "proj"
    sketch_dir = proj / "reconstructed_src"
    sketch_dir.mkdir(parents=True)
    (sketch_dir / "proj.ino").write_text("void setup() {}\n", encoding="utf-8")
    (sketch_dir / "ir_skeleton.txt").write_text(";; IR\n", encoding="utf-8")
    (sketch_dir / "heuristic.cpp").write_text("void loop() {}\n", encoding="utf-8")
    (proj / "plain.cpp").write_text("int x;\n", encoding="utf-8")
    win = MainWindow(workspace_dir=tmp_path)
    try:
        win.current_project_dir = proj
        # Скетч: редактируемая вкладка со своим функционалом + «Сохранить»
        win._open_file_tab(sketch_dir / "proj.ino")
        texts = _doc_tab_buttons(win, "proj.ino")
        assert tr("btn_arduino_compile") in texts
        assert tr("btn_arduino_generate") in texts
        assert tr("btn_verify_current") in texts
        assert tr("btn_save_file") in texts
        # IR-скелет: read-only документ-вкладка с полным набором pool-страницы
        win._open_document_tab(sketch_dir / "ir_skeleton.txt")
        texts = _doc_tab_buttons(win, "ir_skeleton.txt")
        assert tr("btn_build_skeletons") in texts
        assert tr("btn_cpp_strict_track") in texts
        assert tr("btn_pseudo_c_track") in texts
        assert tr("btn_merged_track") in texts
        assert tr("btn_regen_stage") in texts
        assert tr("btn_save_file") not in texts
        # Трек C++: перегенерация + действия текущего варианта
        win._open_file_tab(sketch_dir / "heuristic.cpp")
        texts = _doc_tab_buttons(win, "heuristic.cpp")
        assert tr("btn_regen_stage") in texts
        assert tr("tbtn_compile_current") in texts
        # Обычный файл вне стадий: только «Сохранить», без функционала треков
        win._open_file_tab(proj / "plain.cpp")
        assert _doc_tab_buttons(win, "plain.cpp") == [tr("btn_save_file")]
    finally:
        win.close()
        win.deleteLater()


def test_recent_projects_menu_and_restore_session(
        tmp_path: Path, monkeypatch) -> None:
    """Сессия: недавние проекты в меню «Файл», автовосстановление последнего,
    очистка списка и уборка исчезнувших проектов."""
    os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
    try:
        from PySide6.QtWidgets import QApplication
        from gui.main_window import MainWindow
    except ImportError as exc:  # libGL и т.п.
        pytest.skip(f"Qt недоступен: {exc}")
    QApplication.instance() or QApplication([])
    import copy as _copy

    from core.config_manager import DEFAULT_SETTINGS, config

    monkeypatch.setattr(config, "config_path", tmp_path / "settings.json")
    monkeypatch.setattr(config, "settings", _copy.deepcopy(DEFAULT_SETTINGS))
    win = MainWindow(workspace_dir=tmp_path)
    try:
        proj_a = win.pm.create_project("Alpha", "atmega328p")
        proj_b = win.pm.create_project("Beta", "atmega328p")
        win.current_project_dir = proj_a
        win._remember_current_project()
        win.current_project_dir = proj_b
        win._remember_current_project()
        assert config.last_opened_project() == str(proj_b)
        win._refresh_recent_projects_menu()
        labels = [a.text() for a in win.menu_recent_projects.actions() if a.text()]
        assert labels[0] == Path(proj_b).name
        assert Path(proj_a).name in labels
        # Очистка списка через меню
        win._clear_recent_projects()
        assert config.recent_project_list() == []
        assert config.last_opened_project() == ""
        # Исчезнувший проект убирается из недавних при попытке открыть
        ghost = tmp_path / "Ghost"
        config.remember_project(ghost)
        win._open_recent_project(str(ghost))
        assert str(ghost) not in config.recent_project_list()
        # Автовосстановление: последний существующий проект открывается
        config.remember_project(proj_a)
        win.current_project_dir = None
        win._restore_last_project_session()
        assert win.current_project_dir is not None
        assert Path(win.current_project_dir).resolve() == Path(proj_a).resolve()
        # Флаг выключен — восстановление ничего не открывает
        config.set("restore_last_project", False)
        win.current_project_dir = None
        win._restore_last_project_session()
        assert win.current_project_dir is None
    finally:
        win.close()
        win.deleteLater()


def test_about_dialog_and_window_title_carry_version(tmp_path: Path) -> None:
    """Версия из core.version видна в заголовке окна и в «О программе»."""
    os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
    try:
        from PySide6.QtWidgets import QApplication, QLabel
        from gui.main_window import MainWindow
        from gui.widgets.about_dialog import AboutDialog
    except ImportError as exc:  # libGL и т.п.
        pytest.skip(f"Qt недоступен: {exc}")
    QApplication.instance() or QApplication([])
    from core.version import __version__

    win = MainWindow(workspace_dir=tmp_path)
    try:
        assert __version__ in win.windowTitle()
        assert win.act_m_about is not None
        dlg = AboutDialog(win)
        try:
            texts = [w.text() for w in dlg.findChildren(QLabel)]
            assert any(__version__ in t for t in texts)
        finally:
            dlg.close()
            dlg.deleteLater()
    finally:
        win.close()
        win.deleteLater()


# ----------------------------------------------------------------------- logging

def test_log_setup_writes_file_and_is_idempotent(tmp_path: Path, monkeypatch) -> None:
    import logging

    import core.log_setup as log_setup

    monkeypatch.setattr(log_setup, "_CONFIGURED_PATH", None)
    root = logging.getLogger()
    before_level = root.level
    added: list[logging.Handler] = []
    log_path = tmp_path / "logs" / "mcu_ide.log"
    def _our_handlers() -> list[logging.Handler]:
        # у pytest есть собственный FileHandler(/dev/null) — фильтруем по пути
        return [h for h in root.handlers
                if isinstance(h, logging.FileHandler)
                and getattr(h, "baseFilename", "") == str(log_path)]

    try:
        returned = log_setup.setup_logging(log_path, level="DEBUG")
        added = _our_handlers()
        assert returned == log_path and len(added) == 1
        logging.getLogger("test_ide_tooling").info("привет-лог")
        for handler in added:
            handler.flush()
        assert "привет-лог" in log_path.read_text(encoding="utf-8")

        again = log_setup.setup_logging(tmp_path / "other.log", level="WARNING")
        assert again == log_path  # первый путь выигрывает
        assert root.level == logging.WARNING
        assert len(_our_handlers()) == 1  # без дублей
    finally:
        for handler in added:
            root.removeHandler(handler)
            handler.close()
        root.setLevel(before_level)


# --------------------------------------------------------------------- packaging

def test_serial_transport_qt_free_and_read_chunks() -> None:
    """core-транспорт не требует Qt: конфиг, список портов, цикл чтения."""
    import threading

    from core.terminal.serial_transport import (
        SerialConfig,
        list_available_ports,
        read_chunks,
    )

    assert SerialConfig(port="COM1").baudrate == 115200
    assert isinstance(list_available_ports(), list)

    class _FakeSer:
        is_open = True

        def __init__(self) -> None:
            self._reads = 0

        @property
        def in_waiting(self) -> int:
            return 3 if self._reads == 0 else 0

        def read(self, _n: int) -> bytes:
            self._reads += 1
            return b"abc"

    stop = threading.Event()
    threading.Timer(0.2, stop.set).start()
    chunks = list(read_chunks(_FakeSer(), stop))
    assert chunks == [b"abc"]


def test_register_built_hex_writes_registry(tmp_path: Path) -> None:
    """GUI-сборки (legacy compile / arduino) регистрируют HEX в реестре."""
    import json

    try:
        from gui.worker_results import WorkerResultsMixin
    except ImportError as exc:
        pytest.skip(f"Qt недоступен: {exc}")
    hex_path = tmp_path / "build" / "strict.hex"
    hex_path.parent.mkdir(parents=True)
    hex_path.write_text(":00000001FF\n", encoding="utf-8")
    win = object.__new__(WorkerResultsMixin)
    win.current_project_dir = tmp_path
    win.current_mcu = "atmega328p"
    WorkerResultsMixin._register_built_hex(
        win, hex_path, generator="compile_cpp", variant="strict")
    data = json.loads((tmp_path / "artifacts.json").read_text(encoding="utf-8"))
    kinds = [a.get("kind") for a in data.get("artifacts", [])]
    assert "hex_build" in kinds


def test_pyproject_metadata_and_requirements_in_sync() -> None:
    import re

    tomllib = pytest.importorskip("tomllib")
    data = tomllib.loads((ROOT_DIR / "pyproject.toml").read_text(encoding="utf-8"))
    project = data["project"]
    assert project["name"] == "mcu-reconstruction-ide"
    assert project["dependencies"]
    dep_names = {re.split(r"[<>=!~ ]", d)[0].lower() for d in project["dependencies"]}
    req_names = set()
    for line in (ROOT_DIR / "requirements.txt").read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if line and not line.startswith("#"):
            req_names.add(re.split(r"[<>=!~ ]", line)[0].lower())
    assert dep_names == req_names


# ------------------------------------------------- плата/FQBN и хост-компилятор

def test_boards_with_fqbn_and_suggest() -> None:
    from core.mcu_profiles import boards_with_fqbn, suggest_board_id_for_mcu

    presets = boards_with_fqbn()
    assert presets and all(fqbn for _bid, _name, fqbn in presets)
    ids = {bid for bid, _n, _f in presets}
    assert "uno_r3" in ids and "attiny85_16mhz" not in ids
    assert suggest_board_id_for_mcu("atmega328p") == "uno_r3"
    assert suggest_board_id_for_mcu("attiny85") is None  # пресет есть, FQBN нет
    assert suggest_board_id_for_mcu(None) is None
    assert suggest_board_id_for_mcu("no-such-mcu") is None


def test_find_host_compiler_search_order(tmp_path: Path, monkeypatch) -> None:
    """Хост-компилятор: PATH → каталог тулчейна из настроек (ToolchainFinder)
    → стандартные места MinGW/MSYS2/Git; avr-g++ сюда не попадает."""
    import core.host_runner as hr
    from core.toolchain_finder import ToolchainFinder

    monkeypatch.setattr(hr.shutil, "which", lambda _name: None)
    monkeypatch.setattr(
        ToolchainFinder, "find_tool",
        classmethod(lambda cls, _n, _d=None: None))
    bindir = tmp_path / "bin"
    bindir.mkdir()
    suffix = ".exe" if sys.platform == "win32" else ""
    (bindir / f"g++{suffix}").write_text("", encoding="utf-8")
    monkeypatch.setattr(hr, "_host_compiler_candidates", lambda: [bindir])
    found = hr.find_host_compiler()
    assert found is not None and Path(found).name == f"g++{suffix}"
    # PATH выигрывает у стандартных мест
    monkeypatch.setattr(
        hr.shutil, "which",
        lambda name: "/from/path/g++" if name == "g++" else None)
    assert hr.find_host_compiler() == "/from/path/g++"
    # каталог тулчейна из настроек — второй после PATH
    monkeypatch.setattr(hr.shutil, "which", lambda _name: None)
    monkeypatch.setattr(
        ToolchainFinder, "find_tool",
        classmethod(lambda cls, name, _d=None:
                    Path("/settings/bin/g++") if name == "g++" else None))
    assert hr.find_host_compiler() == str(Path("/settings/bin/g++"))


def test_ensure_board_fqbn_offscreen(tmp_path: Path, monkeypatch) -> None:
    """Без выбранной платы _ensure_board_fqbn: prompt=False → None; диалог
    (подменён) применяет пресет в current_board_id, ручной FQBN — в настройки."""
    os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
    try:
        from PySide6.QtWidgets import QApplication
        from gui.main_window import MainWindow
    except ImportError as exc:  # libGL и т.п.
        pytest.skip(f"Qt недоступен: {exc}")
    QApplication.instance() or QApplication([])
    from core.config_manager import config as app_config

    store: dict = {}
    monkeypatch.setattr(
        app_config, "get", lambda key, default=None: store.get(key, default))
    monkeypatch.setattr(
        app_config, "set", lambda key, value: store.__setitem__(key, value) or True)
    win = MainWindow(workspace_dir=tmp_path)
    try:
        win.current_board_id = None
        assert win._ensure_board_fqbn(prompt=False) is None
        win._pick_board_fqbn = lambda: ("uno_r3", "arduino:avr:uno")  # type: ignore[method-assign]
        assert win._ensure_board_fqbn() == "arduino:avr:uno"
        assert win.current_board_id == "uno_r3"
        assert win._ensure_board_fqbn(prompt=False) == "arduino:avr:uno"
        # Ручной FQBN: платы нет, значение — из настроек приложения
        win.current_board_id = None
        win._pick_board_fqbn = lambda: (None, "arduino:avr:customboard")  # type: ignore[method-assign]
        assert win._ensure_board_fqbn() == "arduino:avr:customboard"
        assert store.get("arduino_custom_fqbn") == "arduino:avr:customboard"
        win._pick_board_fqbn = lambda: None  # type: ignore[method-assign]
        assert win._ensure_board_fqbn(prompt=False) == "arduino:avr:customboard"
    finally:
        win.close()
        win.deleteLater()


def test_discover_toolchain_honors_custom_arduino_cli_path(
        tmp_path: Path, monkeypatch) -> None:
    """Настройки → путь к arduino-cli обязан попадать в снимок тулчейна
    (диалог «Зависимости» показывает именно его), а не только в ArduinoCliCompiler."""
    os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
    try:
        from PySide6.QtWidgets import QApplication
        from gui.main_window import MainWindow
    except ImportError as exc:  # libGL и т.п.
        pytest.skip(f"Qt недоступен: {exc}")
    QApplication.instance() or QApplication([])
    cli_name = "arduino-cli.exe" if sys.platform == "win32" else "arduino-cli"
    fake_cli = tmp_path / cli_name
    fake_cli.write_text("", encoding="utf-8")
    try:
        fake_cli.chmod(0o755)
    except OSError:
        pass
    from core.config_manager import config as app_config
    from core.toolchain_finder import ToolchainFinder

    monkeypatch.setattr(
        app_config, "get",
        lambda key, default=None:
            str(fake_cli) if key == "custom_arduino_cli_path" else default)
    ToolchainFinder.clear_cache()
    try:
        paths = MainWindow._discover_toolchain(force_refresh=True)
        assert paths.arduino_cli == fake_cli.resolve()
    finally:
        ToolchainFinder.clear_cache()
