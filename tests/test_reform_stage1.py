"""Реформа R1–R6: артефакты/STALE, офлайн Arduino, evidence→скетч, конвейер,
отладчик/монитор, IR-графы. GUI-часть пропускается без QtWidgets (libGL)."""
import os
import stat
from dataclasses import dataclass, field
from pathlib import Path
from types import SimpleNamespace

import pytest

from core.analysis.arduino_emitter import emit_sketch
from core.analysis.arduino_evidence import (
    CERT_HINT, CERT_PIN_EXPLORER, EvidenceBundle, build_evidence, scan_ubrr_baud,
)
from core.analysis.flow_graphs import (
    build_cfg_blocks, build_interrupt_graph, build_ir_call_graph,
)
from core.analysis.ir_program import build_ir_program
from core.analysis.pin_usage import analyze_pins
from core.arduino_compiler import (
    ArduinoCliCompiler, fqbn_for_board, stale_sketch_reason,
)
from core.artifacts import (
    ArtifactRegistry, VERDICT_FAIL, VERDICT_NOT_VERIFIED, VERDICT_PASS,
    VERDICT_STALE, combine_verdicts, sha256_text,
)
from core.debugger import STOP_BREAKPOINT, STOP_STEP_OVER, STOP_UNSUPPORTED, AvrDebugger
from core.mcu_profiles import board_fqbn
from core.pipeline import PipelineOptions, ReconstructionPipeline
from core.system_monitor import SystemMonitor
from core.toolchain_finder import ToolchainPaths

FIXTURE = Path(__file__).parent / "fixtures" / "ir_timer_table.asm"
RESET, ISR, PICK, MAIN = 0x006C, 0x0094, 0x00B6, 0x00C4


def _program():
    return build_ir_program(FIXTURE.read_text(encoding="utf-8"),
                            mcu_type="atmega328p", f_cpu=16_000_000)


def _evidence(**kwargs):
    kwargs.setdefault("board_id", "uno_r3")
    prog = _program()
    pins = analyze_pins(prog, FIXTURE.read_text(encoding="utf-8"), kwargs["board_id"])
    return build_evidence(prog, FIXTURE.read_text(encoding="utf-8"),
                          pin_report=pins, **kwargs)


# --- пресеты / FQBN ------------------------------------------------------------

def test_p0_presets_have_fqbn():
    expected = {
        "uno_r3": "arduino:avr:uno",
        "nano_new": "arduino:avr:nano:cpu=atmega328",
        "nano_old": "arduino:avr:nano:cpu=atmega328old",
        "pro_mini_5v": "arduino:avr:pro:cpu=16MHzatmega328",
        "pro_mini_3v3": "arduino:avr:pro:cpu=8MHzatmega328",
        "mega_2560": "arduino:avr:mega:cpu=atmega2560",
    }
    for board_id, fqbn in expected.items():
        assert board_fqbn(board_id) == fqbn
        assert fqbn_for_board(board_id) == fqbn
    assert board_fqbn("attiny85_8mhz") is None  # нет официального core — честный None
    assert board_fqbn("nope") is None


# --- ArduinoCliCompiler с fake-исполняемым файлом -------------------------------

FAKE_CLI = r'''
import json, sys
from pathlib import Path
args = sys.argv[1:]
if args[:1] == ["version"]:
    print("arduino-cli  Version: 1.6.1 Commit: deadbeef")
elif args[:2] == ["core", "list"]:
    print("ID             Installed Latest Name")
    print("arduino:avr    1.8.8     1.8.8  Arduino AVR Boards")
elif args[:1] == ["compile"]:
    out = Path(args[args.index("--output-dir") + 1]); out.mkdir(parents=True, exist_ok=True)
    sketch = Path(args[-1])
    (out / "argv.json").write_text(json.dumps(args))
    hex_text = ":020000040000FA\n:00000001FF\n"
    (out / f"{sketch.name}.ino.hex").write_text(hex_text)
    (out / f"{sketch.name}.ino.elf").write_bytes(b"\x7fELF-fake")
else:
    print("unexpected", args, file=sys.stderr); sys.exit(9)
'''


@pytest.fixture()
def fake_cli(tmp_path):
    script = tmp_path / "arduino-cli"
    script.write_text("#!/usr/bin/env python3\n" + FAKE_CLI, encoding="utf-8")
    script.chmod(script.stat().st_mode | stat.S_IEXEC)
    return script


@pytest.fixture()
def sketch_dir(tmp_path):
    root = tmp_path / "my_sketch"
    root.mkdir()
    (root / "my_sketch.ino").write_text("void setup() {}\nvoid loop() {}\n", encoding="utf-8")
    return root


def test_arduino_compile_offline_argv_and_manifest(fake_cli, sketch_dir, tmp_path):
    compiler = ArduinoCliCompiler(custom_arduino_cli_path=fake_cli)
    assert compiler.check_tools()
    assert compiler.cli_version() == "1.6.1"
    assert compiler.core_installed("arduino:avr")
    out = tmp_path / "out"
    result = compiler.compile_sketch(sketch_dir, "arduino:avr:uno", out,
                                     original_sha256="abc123", board_id="uno_r3")
    assert result["success"], result
    argv = (out / "argv.json").read_text(encoding="utf-8")
    import json as _json
    argv_list = _json.loads(argv)
    assert argv_list[0] == "compile"
    assert "--fqbn" in argv_list and "arduino:avr:uno" in argv_list
    # NFR-1: ни одной сетевой подкоманды в команде сборки
    joined = " ".join(argv_list)
    for forbidden in ("update-index", "install", "search", "download"):
        assert forbidden not in joined
    assert stale_sketch_reason(result["hex_path"], sketch_dir,
                               fqbn="arduino:avr:uno", original_sha256="abc123") is None
    # правка скетча -> STALE
    (sketch_dir / "my_sketch.ino").write_text("void setup() {}\nvoid loop() { }\n", encoding="utf-8")
    assert "изменились после сборки" in stale_sketch_reason(result["hex_path"], sketch_dir)
    # другая плата/FQBN -> STALE
    (sketch_dir / "my_sketch.ino").write_text("void setup() {}\nvoid loop() {}\n", encoding="utf-8")
    assert stale_sketch_reason(result["hex_path"], sketch_dir, fqbn="arduino:avr:mega:cpu=atmega2560")


def test_arduino_compile_safety_blocks_before_tool(fake_cli, sketch_dir, tmp_path):
    (sketch_dir / "my_sketch.ino").write_text('#include "../evil.h"\nvoid setup(){}\n', encoding="utf-8")
    compiler = ArduinoCliCompiler(custom_arduino_cli_path=fake_cli)
    result = compiler.compile_sketch(sketch_dir, "arduino:avr:uno", tmp_path / "out")
    assert not result["success"]
    assert result["stage"] == "security_check"
    assert not (tmp_path / "out" / "argv.json").exists()  # тулчейн даже не запускался


def test_arduino_doctor_hint_when_cli_missing(tmp_path):
    compiler = ArduinoCliCompiler(custom_arduino_cli_path=tmp_path / "absent" / "arduino-cli")
    assert not compiler.check_tools()
    hint = compiler.doctor_hint("arduino:avr:uno")
    assert "1.6.1" in hint and "core install" in hint  # инструкция человеку, не сетевой вызов IDE


def test_sketch_dir_name_must_match_ino(fake_cli, tmp_path):
    root = tmp_path / "wrong_name"
    root.mkdir()
    (root / "other.ino").write_text("void setup(){}\n", encoding="utf-8")
    compiler = ArduinoCliCompiler(custom_arduino_cli_path=fake_cli)
    result = compiler.compile_sketch(root, "arduino:avr:uno", tmp_path / "out")
    assert not result["success"] and "wrong_name.ino" in result["error"]


def test_flat_storage_compile_stages_named_sketch_dir(fake_cli, tmp_path):
    import json as _json

    root = tmp_path / "proj" / "reconstructed_src"
    root.mkdir(parents=True)
    (root / "demo.ino").write_text("void setup() {}\nvoid loop() {}\n", encoding="utf-8")
    (root / "native.cpp").write_text("// native\n", encoding="utf-8")
    (root / "strict.cpp").write_text("// вариант, в сборку скетча не входит\n", encoding="utf-8")
    staging = tmp_path / "proj" / ".tmp" / "sketch-build"
    compiler = ArduinoCliCompiler(custom_arduino_cli_path=fake_cli)
    out = tmp_path / "out"
    result = compiler.compile_sketch(root, "arduino:avr:uno", out,
                                     board_id="uno_r3", staging_parent=staging)
    assert result["success"], result
    argv = _json.loads((out / "argv.json").read_text(encoding="utf-8"))
    staged = staging / "demo"
    assert Path(argv[-1]) == staged
    assert sorted(p.name for p in staged.iterdir()) == ["demo.ino", "native.cpp"]
    assert set(result["manifest"]["source_sha256"]) == {"demo.ino", "native.cpp"}
    # плоское хранилище против манифеста: не stale, пока не тронули native.cpp
    assert stale_sketch_reason(result["hex_path"], root, fqbn="arduino:avr:uno") is None
    (root / "native.cpp").write_text("// изменился\n", encoding="utf-8")
    assert "изменились после сборки" in stale_sketch_reason(result["hex_path"], root)


# --- реестр артефактов -----------------------------------------------------------

def test_registry_stale_and_verdicts(tmp_path):
    registry = ArtifactRegistry(tmp_path)
    target = tmp_path / "sketch.ino"
    target.write_text("void setup(){}\n", encoding="utf-8")
    inputs = {"asm": sha256_text("asm-v1")}
    artifact = registry.register_file("sketch_ino", target, inputs=inputs)
    registry.record_verification(artifact.id, "build", VERDICT_PASS, inputs=inputs)
    assert registry.verdict_for(artifact.id, "build", inputs) == VERDICT_PASS
    changed = {"asm": sha256_text("asm-v2")}
    assert registry.verdict_for(artifact.id, "build", changed) == VERDICT_STALE
    assert registry.stale_reason(artifact.id, changed)
    assert registry.stale_reason(artifact.id, inputs) is None
    registry.save()
    loaded = ArtifactRegistry.load(tmp_path)
    assert loaded.get(artifact.id) is not None
    assert loaded.by_kind("sketch_ino")[0].sha256 == artifact.sha256


def test_combine_verdicts_fail_closed():
    assert combine_verdicts(["PASS", "FAIL"]) == VERDICT_FAIL
    assert combine_verdicts(["PASS"], required=2) == VERDICT_NOT_VERIFIED
    assert combine_verdicts(["BUILD_OK", "PASS"], required=2) == VERDICT_PASS


# --- EvidenceBundle ----------------------------------------------------------------

def test_evidence_from_fixture_pins_and_board():
    evidence = _evidence()
    assert evidence.board_candidates[0]["board_id"] == "uno_r3"
    assert evidence.board_candidates[0]["confidence"] == 0.9
    pin_modes = [c for c in evidence.generating_api_calls() if c["api"] == "pinMode"]
    assert {c["pin"] for c in pin_modes} == {8, 9, 10, 11}
    assert all(c["certainty"] == CERT_PIN_EXPLORER for c in pin_modes)
    assert evidence.arduino_core["present"] is False  # без сигнатур/имён Core не выдумываем
    assert evidence.vectors and evidence.vectors[0]["name"] == "TIMER2_COMPA"


def test_evidence_board_conflict_blocks_generation():
    evidence = _evidence(board_id="mega_2560")  # mega-пресет при atmega328p прошивке
    assert evidence.conflicts
    result = emit_sketch(evidence, project_name="demo")
    assert result.problems  # конфликт назван
    assert "pinMode(8" not in (result.ino_code or "")  # API-подстановок при конфликте нет


def test_evidence_core_from_trusted_names_and_signatures():
    evidence = _evidence(trusted_function_names={MAIN: "loop"},
                         signature_matches=[{"name": "millis", "address": "0x0100", "confidence": 0.9}])
    assert evidence.arduino_core["present"] is True
    assert evidence.arduino_core["loop"] == "0x00C4"
    assert any(c["api"] == "millis" for c in evidence.generating_api_calls())


def _stub_program_with_ubrr(ubrr_low: int, ubrr_high: int = 0):
    records = {}
    addresses = []
    specs = [
        ("ldi", ["r24", f"0x{ubrr_high:02X}"]),
        ("sts", ["0x00C4", "r24"]),
        ("ldi", ["r24", str(ubrr_low)]),
        ("sts", ["0x00C5", "r24"]),
        ("ret", []),
    ]
    base = 0x0100
    for i, (mnemonic, operands) in enumerate(specs):
        addr = base + 2 * i
        addresses.append(addr)
        records[addr] = {"address": f"0x{addr:04X}", "mnemonic": mnemonic,
                         "operands": operands, "size_bytes": 2, "successors": []}
    function = SimpleNamespace(entry=base, name="uart_init", addresses=addresses,
                               is_reset=False, is_isr=False, callees=set(), callers=set(),
                               indirect={}, tail_calls={})
    return SimpleNamespace(mcu_type="atmega328p", f_cpu=16_000_000, reset_address=0,
                           functions={base: function}, vectors=[], records=records,
                           flash={}, problems=[])


def test_ubrr_scan_proves_serial_begin_9600():
    prog = _stub_program_with_ubrr(103)  # 16e6/(16*104) ≈ 9615 -> 9600
    candidates = scan_ubrr_baud(prog)  # type: ignore[arg-type]
    assert candidates and candidates[0]["baud"] == 9600
    evidence = build_evidence(prog, "", mcu_type="atmega328p", f_cpu=16_000_000)  # type: ignore[arg-type]
    begin = [c for c in evidence.api_calls if c["api"] == "Serial.begin"]
    assert begin and begin[0]["baud"] == 9600 and begin[0]["certainty"] == "pattern"


# --- Arduino-emitter ------------------------------------------------------------------

def test_emitter_only_proven_calls_and_partial_status():
    evidence = _evidence()
    evidence.api_calls.append({"api": "tone", "certainty": CERT_HINT, "sites": ["0x0100"]})
    result = emit_sketch(evidence, project_name="demo", wrap_without_core=True)
    assert result.ino_code is not None
    assert "pinMode(8, OUTPUT)" in result.ino_code
    assert "tone(" not in result.ino_code
    assert "tone" not in result.used_api
    assert result.status == "PARTIAL"
    assert "PARTIAL_SKETCH" in result.ino_code
    assert "DDRB" in result.native_code  # D8..D11 на Uno = PB0..PB3


def test_emitter_pinmode_analog_label_a0_generated():
    # A0 как цифровой пин: метка аналогового пина — валидный макрос варианта Uno
    evidence = _evidence()
    evidence.api_calls.append({
        "api": "pinMode", "certainty": CERT_PIN_EXPLORER, "mode": "INPUT_PULLUP",
        "pin": None, "pin_label": "A0", "port": "C", "bit": 0,
        "sites": ["0x0100"], "pattern_id": "pin_explorer:DDR-clear",
    })
    result = emit_sketch(evidence, project_name="demo", wrap_without_core=True)
    assert result.ino_code is not None
    assert "pinMode(A0, INPUT_PULLUP)" in result.ino_code
    assert not any("A0" in p for p in result.problems)


def test_emitter_pinmode_analog_label_unknown_mcu_skipped():
    # MCU вне известных вариантов Arduino — границу A<N> не выдумываем
    evidence = _evidence()
    evidence.mcu = "attiny85"
    evidence.board_id = ""
    evidence.api_calls.append({
        "api": "pinMode", "certainty": CERT_PIN_EXPLORER, "mode": "INPUT_PULLUP",
        "pin": None, "pin_label": "A0", "port": "C", "bit": 0,
        "sites": ["0x0100"], "pattern_id": "pin_explorer:DDR-clear",
    })
    result = emit_sketch(evidence, project_name="demo", wrap_without_core=True)
    assert result.ino_code is not None
    assert "pinMode(A0" not in result.ino_code
    assert any("A0" in p and "пропущен" in p for p in result.problems)


def test_emitter_refuses_ino_without_core_by_default():
    evidence = _evidence()
    result = emit_sketch(evidence, project_name="demo", wrap_without_core=False)
    assert result.ino_code is None
    assert result.native_code  # native артефакт всё равно честный
    assert any("Core не доказан" in p for p in result.problems)


def test_emitter_is_deterministic():
    evidence = _evidence()
    first = emit_sketch(evidence, project_name="demo", wrap_without_core=True)
    second = emit_sketch(evidence, project_name="demo", wrap_without_core=True)
    assert first.ino_code == second.ino_code
    assert first.native_code == second.native_code


# --- IR-графы ---------------------------------------------------------------------------

def test_interrupt_and_call_graphs_from_ir():
    program = _program()
    interrupts = build_interrupt_graph(program)
    assert any(n.role == "isr" for n in interrupts.nodes.values())
    assert any(e.kind == "isr" for e in interrupts.edges)
    calls = build_ir_call_graph(program)
    assert (f"fn_{MAIN:04X}", f"fn_{PICK:04X}") in {(e.src, e.dst) for e in calls.edges}


def test_cfg_blocks_have_loop_edges():
    cfg = build_cfg_blocks(_program(), MAIN)
    assert len(cfg["blocks"]) >= 2
    assert cfg["loop_edges"], cfg["edges"]


# --- отладчик и монитор ------------------------------------------------------------------

def test_debugger_breakpoint_and_coverage():
    debugger = AvrDebugger(_program(), start_entry=MAIN)
    debugger.set_breakpoint(0x00EA)
    stop = debugger.continue_run(max_steps=10_000)
    assert stop.reason == STOP_BREAKPOINT
    assert debugger.breakpoints[0x00EA].hit_count == 1
    coverage = debugger.coverage(MAIN)
    assert coverage["instructions_executed"] > 0
    assert coverage["instructions_total"] >= coverage["instructions_executed"]


def test_debugger_step_over_call_and_stack():
    debugger = AvrDebugger(_program(), start_entry=MAIN)
    stop = None
    for _ in range(200):
        record = _program().records.get(debugger.pc)
        if record and record["mnemonic"] in {"rcall", "call"}:
            depth_before = len(debugger.call_stack)
            stop = debugger.step_over()
            assert len(debugger.call_stack) == depth_before  # вызов не оставил кадр
            break
        stop = debugger.step()
        assert stop.reason != STOP_UNSUPPORTED, stop
    assert stop is not None and stop.reason in {STOP_STEP_OVER, "step"}


def test_debugger_unsupported_instruction_stops_honestly():
    function = SimpleNamespace(entry=0x0100, name="stub", addresses=[0x0100],
                               is_reset=False, is_isr=False)
    program = SimpleNamespace(
        mcu_type="atmega328p", f_cpu=16_000_000, reset_address=0x0100,
        functions={0x0100: function}, vectors=[], flash={},
        records={0x0100: {"address": "0x0100", "mnemonic": "mul",
                          "operands": ["r16", "r17"], "size_bytes": 2, "successors": []}},
    )
    debugger = AvrDebugger(program)  # type: ignore[arg-type]
    stop = debugger.step()
    assert stop.reason == STOP_UNSUPPORTED
    assert debugger.pc == 0x0100  # состояние не «проскочило» инструкцию молча


def test_system_monitor_snapshot_and_diff():
    debugger = AvrDebugger(_program(), start_entry=MAIN)
    monitor = SystemMonitor(debugger, watch_memory=(0x5F,))
    for _ in range(5):
        debugger.step()
        monitor.snapshot()
    assert len(monitor.history) >= 6
    diff = monitor.diff_latest()
    assert diff is not None and diff["steps_delta"] == 1
    assert "PC=" in monitor.render_text()


# --- последовательный конвейер --------------------------------------------------------------

def test_pipeline_sequential_report_and_artifacts(tmp_path):
    raw_asm = FIXTURE.read_text(encoding="utf-8")
    pipeline = ReconstructionPipeline(
        raw_asm, mcu_type="atmega328p", f_cpu=16_000_000, project_dir=tmp_path,
        options=PipelineOptions(project_name="demo", board_id="uno_r3",
                                wrap_sketch_without_core=True))
    report = pipeline.run()
    stages = [s.stage for s in report.stages]
    assert stages[:4] == ["ir_build", "pin_analysis", "evidence", "generate_sketch"]
    assert report.verdict == VERDICT_NOT_VERIFIED  # без SimulIDE PASS не обещаем
    sketch_dir = tmp_path / "reconstructed_src"
    assert (sketch_dir / "demo.ino").is_file()
    assert (sketch_dir / "native.cpp").is_file()
    assert (sketch_dir / "evidence.json").is_file()
    assert (tmp_path / "artifacts.json").is_file()
    assert (tmp_path / "verification" / "reconstruction_report.json").is_file()


def test_pipeline_uses_custom_signature_db(tmp_path):
    from core.analysis.signatures import FunctionSignatureRule, SignatureDatabase

    # pick() из фикстуры: andi/mov/ldi/subi/sbci/lpm/ret — своя сигнатура на эту последовательность
    rule = FunctionSignatureRule(
        name="my_pick", prototype="uint8_t my_pick(uint8_t)", category="custom",
        description="тестовая пользовательская сигнатура",
        mnemonic_seq=("andi r24, 0x03", "mov r30, r24", "ldi r31, 0x00",
                      "subi r30, *", "sbci r31, *", "lpm r24, z", "ret"),
        priority=40)
    raw_asm = FIXTURE.read_text(encoding="utf-8")
    opts = PipelineOptions(project_name="demo", board_id="uno_r3",
                           wrap_sketch_without_core=True,
                           signature_db=SignatureDatabase(rules=[rule]))
    pipeline = ReconstructionPipeline(
        raw_asm, mcu_type="atmega328p", f_cpu=16_000_000, project_dir=tmp_path, options=opts)
    pipeline.run()
    assert [m.rule.name for m in opts.signature_matches] == ["my_pick"]
    assert any("my_pick" in note for note in pipeline.evidence.notes)


def test_pipeline_stops_on_bad_asm(tmp_path):
    pipeline = ReconstructionPipeline(
        "это вообще не ASM", mcu_type="atmega328p", f_cpu=16_000_000, project_dir=tmp_path)
    report = pipeline.run()
    assert report.verdict == VERDICT_FAIL
    assert [s.stage for s in report.stages] == ["ir_build"]


def test_pipeline_with_fake_simulide_verifier(tmp_path):
    raw_asm = FIXTURE.read_text(encoding="utf-8")

    def verifier(original_hex, candidate_hex, evidence):
        return {"verdict": "PASS", "detail": "fake: каналы совпали"}

    pipeline = ReconstructionPipeline(
        raw_asm, mcu_type="atmega328p", f_cpu=16_000_000, project_dir=tmp_path,
        options=PipelineOptions(project_name="demo", board_id="uno_r3",
                                wrap_sketch_without_core=True,
                                simulide_verifier=verifier))
    report = pipeline.run()
    verify_stage = next(s for s in report.stages if s.stage == "verify_simulide")
    # HEX кандидата не собран -> верификатор честно не запускался
    assert verify_stage.status == "not_verified"


# --- GUI-оболочка (пропуск без QtWidgets) --------------------------------------------------------

def test_gui_arduino_tab_and_debug_dock(tmp_path):
    os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
    try:
        from PySide6.QtWidgets import QApplication
    except ImportError as exc:
        pytest.skip(f"QtWidgets недоступен в этой среде: {exc}")
    from gui.main_window import MainWindow

    app = QApplication.instance() or QApplication([])
    win = MainWindow(workspace_dir=tmp_path)
    try:
        # v2: стартовая placeholder-вкладка + постоянная вкладка графа
        assert win.main_tabs.count() == 2
        assert win._page_index("graph") >= 0
        assert win.arduino_editor is not None
        assert win.act_m_arduino_generate is not None
        assert win.act_m_auto_reconstruct is not None
        assert win.debug_monitor_widget is not None
        assert win.btn_arduino_generate is not None
        assert win.dock_files is not None
        # кнопки создания скелетов/C++ на тулбаре «Анализ и сборка»
        assert win.act_t_build_asm_skeleton is not None
        assert win.act_t_build_ir_skeleton is not None
        assert win.act_t_rizin_skeleton is not None
        assert win.act_t_cpp_strict is not None
        assert win.act_t_cpp_heuristic is not None
        assert win.act_t_pseudo_c is not None
        assert win.act_t_cpp_merged is not None
        # кнопки генерации — в отдельном ряду тулбара (не уезжают за край окна)
        assert win.toolbar_main.objectName() == "toolbar_main"
        assert win.act_t_static in win.toolbar_main.actions()
        assert win.act_t_reasm in win.toolbar_main.actions()
        assert win.act_t_ai in win.toolbar_main.actions()
        assert win.toolbar_generate.objectName() == "toolbar_generate"
        gen_texts = [a.text() for a in win.toolbar_generate.actions() if a.text()]
        assert len(gen_texts) == 10  # + C-скелет (c_skeleton-трек)
        # скетч и представления C++ всех трёх треков — в нижнем ряду «Скелеты и C++»
        assert win.act_t_arduino_generate in win.toolbar_generate.actions()
        assert win.act_t_cpp_strict in win.toolbar_generate.actions()
        assert win.act_t_cpp_heuristic in win.toolbar_generate.actions()
        assert win.act_t_pseudo_c in win.toolbar_generate.actions()
        # merged-трек DREAD — четвёртый C++-трек нижнего ряда
        assert win.act_t_cpp_merged in win.toolbar_generate.actions()
        assert win.act_t_c_skeleton in win.toolbar_generate.actions()
        # пересборка папок проекта — там же, в нижнем ряду
        assert win.act_t_rebuild_project_folders in win.toolbar_generate.actions()
        # кнопки перегенерации стадий на самих страницах стадий
        assert win.btn_regen_asm is not None
        assert win.btn_regen_asm_skeleton is not None
        assert win.btn_regen_ir_skeleton is not None
        assert win.btn_regen_cpp_strict is not None
        assert win.btn_regen_cpp_heuristic is not None
        assert win.btn_regen_pseudo_c is not None
        assert win.act_t_arduino_generate not in win.toolbar_pipeline.actions()
        assert win.act_m_build_ir_skeleton is not None
        assert win.arduino_overview is not None  # карта кода скетчей
        # верхняя панель: только модель МК, git и свёртка доков (без дублей меню «Файл»)
        assert win.mcu_selector is not None
        assert win.act_t_git is not None
        assert win.btn_toggle_terminal is not None
        assert win.btn_toggle_debugger is not None
        assert win.btn_toggle_ai is not None
        for removed in ("act_t_new", "act_t_open_proj", "act_t_open_hex",
                        "act_t_dump", "act_t_flash", "act_t_settings"):
            assert not hasattr(win, removed), removed
        # виджеты пула скрыты до первого открытия: иначе Strings/Hex висят
        # в (0,0) поверх menu bar и перехватывают клики/фокус
        for key in ("asm", "cpp", "arduino", "asm_skeleton", "ir_skeleton",
                    "strings", "hex", "notes"):
            assert win._page_specs[key][0].isHidden(), key
    finally:
        win.close()
        app.processEvents()


def test_gui_main_tabs_native_toggle_simavr_and_files(tmp_path):
    os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
    try:
        from PySide6.QtWidgets import QApplication
    except ImportError as exc:
        pytest.skip(f"QtWidgets недоступен в этой среде: {exc}")
    from gui.ir_tabs_mixin import MAIN_TAB_ARDUINO
    from gui.main_window import MainWindow

    app = QApplication.instance() or QApplication([])
    win = MainWindow(workspace_dir=tmp_path)
    try:
        # v2: вкладки по требованию — старт с placeholder, страницы открываются
        # по типу файла и закрываются крестиком (возврат к placeholder)
        assert win.main_tabs.count() == 2  # placeholder + постоянная вкладка графа
        assert win._page_index("asm") == -1
        graph_idx0 = win._page_index("graph")
        assert graph_idx0 >= 0
        asm_idx = win.ensure_main_page("asm")
        assert asm_idx >= 0
        assert win._page_index("asm") == asm_idx
        assert win.main_tabs.currentIndex() == asm_idx
        assert win.main_tabs.count() == 2  # граф + ASM (placeholder убран)
        win._on_main_tab_close(asm_idx)
        assert win._page_index("asm") == -1
        assert win.main_tabs.count() == 2  # placeholder вернулся рядом с графом
        # вкладка графа постоянная: закрытие игнорируется
        win._on_main_tab_close(win._page_index("graph"))
        assert win._page_index("graph") >= 0
        assert win.main_tabs.count() == 2

        # тумблер .ino/native.cpp сохраняет правки при переключении
        win._set_arduino_texts("// ino", "// native")
        assert win.arduino_editor.toPlainText() == "// ino"
        win._show_arduino_source("native")
        assert win.arduino_editor.toPlainText() == "// native"
        win.arduino_editor.setPlainText("// native edited")
        win._show_arduino_source("ino")
        assert win.arduino_editor.toPlainText() == "// ino"
        win._show_arduino_source("native")
        assert win.arduino_editor.toPlainText() == "// native edited"

        # simavr-кнопки отключены без simavr и включены с ним
        win.toolchain.simavr = None
        win._refresh_simavr_actions()
        assert not win.act_m_verify_io.isEnabled()
        assert not win.act_t_verify_io.isEnabled()
        win.toolchain.simavr = tmp_path / "simavr"
        win._refresh_simavr_actions()
        assert win.act_m_verify_io.isEnabled()
        assert win.act_t_verify_io.isEnabled()

        # дерево файлов: native.cpp — собственная файловая вкладка, json — документом
        proj = tmp_path / "proj"
        sketch_dir = proj / "reconstructed_src"
        sketch_dir.mkdir(parents=True)
        (sketch_dir / "native.cpp").write_text("// from disk native\n", encoding="utf-8")
        (sketch_dir / "evidence.json").write_text('{"k": 1}\n', encoding="utf-8")
        win.current_project_dir = proj
        win._refresh_project_files()
        assert win.dock_files.tree.topLevelItemCount() >= 1
        cnt_native0 = win.main_tabs.count()
        win._open_project_file(str(sketch_dir / "native.cpp"))
        assert win.main_tabs.count() == cnt_native0 + 1
        native_entry = next(e for e in win._doc_editors if e["path"].endswith("native.cpp"))
        assert "from disk native" in native_entry["editor"].toPlainText()
        assert win.main_tabs.currentIndex() == native_entry["tab_index"]

        before = win.main_tabs.count()
        win._open_project_file(str(sketch_dir / "evidence.json"))
        assert win.main_tabs.count() == before + 1
        doc_idx = win.main_tabs.currentIndex()
        win._on_main_tab_close(doc_idx)
        assert win.main_tabs.count() == before
        # файловая вкладка native.cpp закрывается отдельно от инструментальных страниц
        win._on_main_tab_close(native_entry["tab_index"])
        assert win.main_tabs.count() == before - 1
        assert all(not e["path"].endswith("native.cpp") for e in win._doc_editors)
    finally:
        win.close()
        app.processEvents()


# --- v2: файловые артефакты проекта и читаемый граф ---------------------------------------------

def test_layered_layout_wraps_wide_layer_vertically():
    from core.analysis.call_graph import (
        GraphData, GraphEdge, GraphNode, layout_layered_graph,
    )

    gd = GraphData(kind="call", title="wide")
    gd.nodes["root"] = GraphNode(node_id="root", title="root", role="entry")
    for i in range(40):
        nid = f"f{i}"
        gd.nodes[nid] = GraphNode(node_id=nid, title=f"f{i}")
        gd.edges.append(GraphEdge(src="root", dst=nid, kind="call"))
    layout_layered_graph(gd)
    ys = {round(gd.nodes[f"f{i}"].y, 1) for i in range(40)}
    assert len(ys) > 1  # широкий слой перенесён под-рядами вниз, а не вширь
    by_y: dict = {}
    for i in range(40):
        nd = gd.nodes[f"f{i}"]
        by_y.setdefault(round(nd.y, 1), []).append(nd.x + nd.width / 2.0)
    for centers in by_y.values():
        assert max(centers) - min(centers) <= 1500.0


def test_graph_edge_routes_orthogonal_and_clear_of_blocks():
    os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
    try:
        from PySide6.QtWidgets import QApplication
    except ImportError as exc:
        pytest.skip(f"QtWidgets недоступен в этой среде: {exc}")
    from core.analysis.call_graph import GraphData, GraphEdge, GraphNode
    from gui.widgets.graph_widget import GraphWidget

    app = QApplication.instance() or QApplication([])
    gd = GraphData(kind="call", title="ortho")
    def node(nid, x, y):
        return GraphNode(node_id=nid, title=nid, x=x, y=y, width=195.0, height=52.0)
    # e — препятствие на пути длинного ребра a->c (тот же ряд, что b)
    gd.nodes = {n.node_id: n for n in (
        node("a", 0.0, 0.0), node("b", 300.0, 140.0),
        node("e", 90.0, 140.0), node("c", 10.0, 280.0))}
    for src, dst, back in (("a", "b", False), ("b", "c", False), ("a", "c", False),
                           ("c", "a", True), ("b", "b", False)):
        gd.edges.append(GraphEdge(src=src, dst=dst, kind="call", is_back_edge=back))

    gw = GraphWidget(theme_name="dark")
    routes = gw._compute_edge_routes(gd)
    assert len(routes) == len(gd.edges) and all(r is not None for r in routes)

    def seg_hits_interior(p, q, nd):
        # прямоугольник узла, сжатый на 1px (граничные точки входа/выхода — не пересечение)
        x0, x1 = nd.x + 1.0, nd.x + nd.width - 1.0
        y0, y1 = nd.y + 1.0, nd.y + nd.height - 1.0
        if abs(p.x() - q.x()) < 0.01:  # вертикаль
            return x0 < p.x() < x1 and max(p.y(), q.y()) > y0 and min(p.y(), q.y()) < y1
        return y0 < p.y() < y1 and max(p.x(), q.x()) > x0 and min(p.x(), q.x()) < x1

    for route in routes:
        pts, _tip, _angle = route
        assert len(pts) >= 3
        for p, q in zip(pts, pts[1:]):
            assert abs(p.x() - q.x()) < 0.01 or abs(p.y() - q.y()) < 0.01
            for nd in gd.nodes.values():
                assert not seg_hits_interior(p, q, nd)
    gw.close()
    app.processEvents()


def test_project_manager_artifact_dirs_and_notes(tmp_path):
    from core.project_manager import ProjectManager

    pm = ProjectManager(workspace_dir=tmp_path / "ws")
    proj = pm.create_project("Demo", "atmega328p")
    assert pm.docs_dir == proj / "docs" and pm.docs_dir.is_dir()
    assert pm.notes_file == proj / "notes.md" and pm.notes_file.is_file()
    assert pm.strings_file == proj / "strings.txt"
    # повторное открытие существующего проекта не затирает заметки
    pm.notes_file.write_text("# мои заметки\n", encoding="utf-8")
    pm2 = ProjectManager(workspace_dir=tmp_path / "ws")
    pm2.open_project(proj)
    assert pm2.notes_file.read_text(encoding="utf-8") == "# мои заметки\n"


def test_project_manager_flat_src_migration_and_temp_dir(tmp_path):
    from core.project_manager import ProjectManager, migrate_legacy_sketch_dirs

    pm = ProjectManager(workspace_dir=tmp_path / "ws")
    proj = pm.create_project("Demo", "atmega328p")
    # плоская структура: скетч пишется прямо в reconstructed_src, без вложенных папок
    assert pm.get_sketch_dir("Demo") == proj / "reconstructed_src"
    pm.save_sketch("Demo", "void setup(){}\n", native_cpp="// native\n")
    assert (proj / "reconstructed_src" / "Demo.ino").is_file()
    assert (proj / "reconstructed_src" / "native.cpp").is_file()
    # временные данные проекта — в проектном .tmp, а не в системном %TEMP%
    assert pm.temp_dir == proj / ".tmp" and pm.temp_dir.is_dir()
    assert pm.ensure_temp_dir() == proj / ".tmp"
    # старая структура поднимается плоско; конфликт по имени ничего не затирает
    legacy = proj / "reconstructed_src" / "sketch" / "oldproj"
    legacy.mkdir(parents=True)
    (legacy / "strict.cpp").write_text("// old strict\n", encoding="utf-8")
    (legacy / "native.cpp").write_text("// конфликт\n", encoding="utf-8")
    remaining = migrate_legacy_sketch_dirs(proj / "reconstructed_src")
    assert (proj / "reconstructed_src" / "strict.cpp").read_text(encoding="utf-8") == "// old strict\n"
    assert remaining == [legacy]
    assert (legacy / "native.cpp").is_file()


def test_gui_file_driven_tabs_asm_strings_notes(tmp_path):
    os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
    try:
        from PySide6.QtWidgets import QApplication
    except ImportError as exc:
        pytest.skip(f"QtWidgets недоступен в этой среде: {exc}")
    from gui.main_window import MainWindow

    app = QApplication.instance() or QApplication([])
    win = MainWindow(workspace_dir=tmp_path)
    try:
        proj = tmp_path / "proj"
        (proj / "disasm").mkdir(parents=True)
        (proj / "disasm" / "listing.asm").write_text("; MARKER_ASM\n    nop\n", encoding="utf-8")
        (proj / "strings.txt").write_text("0x0100  ascii  5  .text  HELLO\n", encoding="utf-8")
        (proj / "notes.md").write_text("# MARKER_NOTES\n", encoding="utf-8")

        win.current_project_dir = proj
        win._refresh_project_files()
        # стартовая вкладка закрыта при открытом проекте (осталась только вкладка графа)
        assert win.main_tabs.count() == 1
        assert all(win.main_tabs.indexOf(w) < 0 for w in win._page_placeholders)
        # refresh подгрузил заметки и сгенерировал офлайн-документацию
        assert "MARKER_NOTES" in win.notes_editor.toPlainText()
        assert (proj / "docs" / "index.html").is_file()

        # .asm → собственная файловая вкладка (рабочий asm_editor не затирается)
        win._open_project_file(str(proj / "disasm" / "listing.asm"))
        asm_entry = next(e for e in win._doc_editors if e["path"].endswith("listing.asm"))
        assert "MARKER_ASM" in asm_entry["editor"].toPlainText()
        assert win.main_tabs.currentIndex() == asm_entry["tab_index"]
        assert "MARKER_ASM" not in win.asm_editor.toPlainText()

        # несколько cpp/ino одновременно: каждый файл — своя вкладка, правки независимы
        (proj / "disasm" / "a.cpp").write_text("// A\n", encoding="utf-8")
        (proj / "disasm" / "b.cpp").write_text("// B\n", encoding="utf-8")
        (proj / "disasm" / "sketchy.ino").write_text("// SKETCH\n", encoding="utf-8")
        cnt_multi0 = win.main_tabs.count()
        win._open_project_file(str(proj / "disasm" / "a.cpp"))
        win._open_project_file(str(proj / "disasm" / "b.cpp"))
        win._open_project_file(str(proj / "disasm" / "sketchy.ino"))
        assert win.main_tabs.count() == cnt_multi0 + 3
        e_a = next(e for e in win._doc_editors if e["path"].endswith("a.cpp"))
        e_b = next(e for e in win._doc_editors if e["path"].endswith("b.cpp"))
        assert e_a["editor"] is not e_b["editor"]
        e_a["editor"].setPlainText("// A edited\n")
        win._save_file_tab(e_a["editor"], proj / "disasm" / "a.cpp")
        assert (proj / "disasm" / "a.cpp").read_text(encoding="utf-8") == "// A edited\n"
        assert (proj / "disasm" / "b.cpp").read_text(encoding="utf-8") == "// B\n"
        # повторное открытие того же файла не плодит вторую вкладку
        win._open_project_file(str(proj / "disasm" / "b.cpp"))
        assert win.main_tabs.count() == cnt_multi0 + 3
        # карта кода присутствует в файловых вкладках
        from gui.widgets.code_overview import CodeOverview
        assert len(win.main_tabs.widget(e_b["tab_index"]).findChildren(CodeOverview)) == 1
        assert len(win.main_tabs.widget(asm_entry["tab_index"]).findChildren(CodeOverview)) == 1

        # граф — постоянная вкладка: присутствует всегда, открывается активацией
        assert win.ensure_main_page("graph") == win._page_index("graph") >= 0
        assert win.main_tabs.currentIndex() == win._page_index("graph")

        # strings.txt → страница строк
        win._open_project_file(str(proj / "strings.txt"))
        assert win.main_tabs.currentIndex() == win._page_index("strings") >= 0

        # notes.md → страница заметок
        win._open_project_file(str(proj / "notes.md"))
        assert win.main_tabs.currentIndex() == win._page_index("notes") >= 0
        assert "MARKER_NOTES" in win.notes_editor.toPlainText()
    finally:
        win.close()
        app.processEvents()


def test_apply_theme_with_open_document_tab(tmp_path):
    """Регрессия: смена темы при открытой файловой вкладке не должна падать.

    _doc_editors хранит словари {"editor", "tab_index", "path"}, а
    _apply_skeleton_theme передавала их в apply_theme() как редакторы:
    AttributeError: 'dict' object has no attribute 'apply_theme'.
    """
    os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
    try:
        from PySide6.QtWidgets import QApplication
    except ImportError as exc:
        pytest.skip(f"QtWidgets недоступен в этой среде: {exc}")
    from gui.main_window import MainWindow

    app = QApplication.instance() or QApplication([])
    win = MainWindow(workspace_dir=tmp_path)
    try:
        # пункты извлечения сигнатур на месте, старт с ними не ломается
        assert win.act_m_extract_sigs_current is not None
        assert win.act_m_extract_sigs_elf is not None
        assert win.act_m_build_sig_corpus is not None

        doc = tmp_path / "note.c"
        doc.write_text("int x;\n", encoding="utf-8")
        win._open_document_tab(doc)
        entry = next(e for e in win._doc_editors if e["path"].endswith("note.c"))

        win._apply_skeleton_theme("light")
        assert win._doc_theme_name == "light"
        # полный путь из открытых настроек: apply_theme целиком
        win.apply_theme()
        assert callable(getattr(entry["editor"], "apply_theme", None))
    finally:
        win.close()
        app.processEvents()
