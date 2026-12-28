"""Реформа R7: SimulIDE-мастер для скетча из доказательств.

Сценарий собирается только из evidence + конкретной схемы пользователя:
каналы — доказанные OUTPUT-пины, присутствующие в схеме; входы — только
подключённый Voltage Source; UART — только при доказанном Serial.begin
и совпадающем SerialTerm. Запуск — fake verify_fn / fake runner, без
штатной SimulIDE (её протоколом не обладает).
"""
import json
import os
import stat
import subprocess
import sys
from pathlib import Path

import pytest

from core.analysis.arduino_evidence import CERT_PIN_EXPLORER, CERT_PATTERN, EvidenceBundle
from core.artifacts import ArtifactRegistry
from core.emulator.simulide_controller import SimulIDEError
from core.emulator.simulide_inspector import inspect_circuit
from core.emulator.simulide_sketch_verify import (
    SketchVerifyError, build_scenario_from_evidence, interpret_automation_result,
    make_pipeline_verifier, register_sketch_verification, verify_sketch_pair,
)

CIRC_ID = "mega328-109"


def _circuit(tmp_path: Path, *, with_serial: bool = True) -> Path:
    serial_items = ""
    if with_serial:
        serial_items = (
            '<item itemtype="SerialTerm" CircId="SerialTerm-902" Baudrate="115200 _Bauds" />\n'
            '<item itemtype="Connector" startpinid="SerialTerm-902-pin0" endpinid="mega328-109-PORTD0" />\n'
            '<item itemtype="Connector" startpinid="SerialTerm-902-pin1" endpinid="mega328-109-PORTD1" />\n'
        )
    text = (
        '<circuit version="1.1.0-SR2">\n'
        '<item itemtype="MCU" CircId="mega328-109" id="mega328" Frequency="16 MHz" />\n'
        '<item itemtype="Led" CircId="Led-1" />\n'
        '<item itemtype="Voltage Source" CircId="Voltage Source-900" />\n'
        '<item itemtype="Connector" startpinid="mega328-109-PORTB5" endpinid="Led-1-pin1" />\n'
        '<item itemtype="Connector" startpinid="Voltage Source-900-outPin" endpinid="mega328-109-PORTD2" />\n'
        + serial_items
        + '</circuit>\n'
    )
    path = tmp_path / "circuit.sim1"
    path.write_text(text, encoding="utf-8")
    return path


def _evidence(*, baud: int | None = None, extra_pins=()) -> EvidenceBundle:
    calls = [
        {"api": "pinMode", "certainty": CERT_PIN_EXPLORER, "mode": "OUTPUT",
         "pin": 13, "pin_label": "D13", "port": "B", "bit": 5, "sites": ["0x0100"]},
        {"api": "pinMode", "certainty": CERT_PIN_EXPLORER, "mode": "OUTPUT",
         "pin": 12, "pin_label": "D12", "port": "C", "bit": 3, "sites": ["0x0100"]},
    ]
    for port, bit, pin in extra_pins:
        calls.append({"api": "pinMode", "certainty": CERT_PIN_EXPLORER, "mode": "OUTPUT",
                      "pin": pin, "pin_label": f"D{pin}", "port": port, "bit": bit,
                      "sites": ["0x0100"]})
    if baud is not None:
        calls.append({"api": "Serial.begin", "certainty": CERT_PATTERN, "baud": baud,
                      "sites": ["0x0200"], "pattern_id": "serial_begin_ubrr"})
    return EvidenceBundle(mcu="atmega328p", f_cpu=16_000_000, board_id="uno_r3",
                          api_calls=calls)


def _hex_pair(tmp_path: Path):
    original = tmp_path / "original.hex"
    candidate = tmp_path / "candidate.ino.hex"
    original.write_text(":0100000000FF\n:00000001FF\n", encoding="utf-8")
    candidate.write_text(":0100000001FE\n:00000001FF\n", encoding="utf-8")
    return original, candidate


# --- предложение сценария ---------------------------------------------------------

def test_proposal_channels_from_proven_pins_present_in_circuit(tmp_path):
    inventory = inspect_circuit(_circuit(tmp_path))
    scenario, proposal = build_scenario_from_evidence(_evidence(), inventory, CIRC_ID)
    assert proposal["channels"] == {"mega328-109-PORTB5": "mega328-109-PORTB5"}
    # PC3 в схеме нет — честно пропущен, а не выдуман каналом.
    assert proposal["skipped_pins"] and proposal["skipped_pins"][0]["pin"] == "D12"
    assert scenario["channels"] == proposal["channels"]


def test_proposal_rejects_unknown_explicit_channel(tmp_path):
    inventory = inspect_circuit(_circuit(tmp_path))
    with pytest.raises(SketchVerifyError, match="не является пином"):
        build_scenario_from_evidence(_evidence(), inventory, CIRC_ID,
                                     channels=["mega328-109-PORTZ9"])


def test_proposal_without_any_channel_fails_closed(tmp_path):
    inventory = inspect_circuit(_circuit(tmp_path, with_serial=False))
    evidence = EvidenceBundle(mcu="atmega328p", api_calls=[
        {"api": "pinMode", "certainty": CERT_PIN_EXPLORER, "mode": "OUTPUT",
         "pin": 42, "pin_label": "D42", "port": "C", "bit": 3, "sites": []}])
    with pytest.raises(SketchVerifyError, match="Нет ни одного"):
        build_scenario_from_evidence(evidence, inventory, CIRC_ID)


def test_digital_input_only_from_voltage_source(tmp_path):
    inventory = inspect_circuit(_circuit(tmp_path))
    good = [{"time_s": 0.5, "pinid": "Voltage Source-900-outPin", "value": 1}]
    scenario, _ = build_scenario_from_evidence(_evidence(), inventory, CIRC_ID,
                                               duration_s=2.0, input_events=good)
    assert scenario["inputs"] == good
    # Пин LED не является Voltage Source — мастер схему не правит.
    with pytest.raises(SketchVerifyError, match="Voltage Source"):
        build_scenario_from_evidence(_evidence(), inventory, CIRC_ID, duration_s=2.0,
                                     input_events=[{"time_s": 0.5, "pinid": "Led-1-pin1", "value": 1}])


def test_serial_only_when_baud_matches_and_inputs_given(tmp_path):
    inventory = inspect_circuit(_circuit(tmp_path))
    # Baud не совпадает с SerialTerm схемы (115200) — UART не включён.
    scenario, proposal = build_scenario_from_evidence(
        _evidence(baud=9600), inventory, CIRC_ID,
        serial_inputs=[{"time_s": 0.5, "text": "PING\n"}])
    assert "serial" not in scenario
    assert any("Serial.begin(9600)" in note for note in proposal["notes"])

    # Совпадение baud + явные строки пользователя -> валидный UART-блок.
    scenario, proposal = build_scenario_from_evidence(
        _evidence(baud=115200), inventory, CIRC_ID, duration_s=2.0,
        serial_inputs=[{"time_s": 0.5, "text": "PING\n"}],
        required_outputs=["READY"])
    assert scenario["serial"]["baudrate"] == 115200
    assert scenario["serial"]["terminal_id"] == "SerialTerm-902"
    assert scenario["serial"]["required_outputs"] == ["READY"]
    assert proposal["serial"]["baudrate"] == 115200

    # Строки без доказанного Serial.begin не превращаются в UART молча.
    scenario, proposal = build_scenario_from_evidence(
        _evidence(), inventory, CIRC_ID,
        serial_inputs=[{"time_s": 0.5, "text": "PING\n"}])
    assert "serial" not in scenario
    assert any("не доказан" in note for note in proposal["notes"])


def test_hint_api_calls_never_become_channels(tmp_path):
    inventory = inspect_circuit(_circuit(tmp_path))
    evidence = _evidence()
    evidence.api_calls.append({"api": "pinMode", "certainty": "hint", "mode": "OUTPUT",
                                "pin": 7, "pin_label": "D7", "port": "D", "bit": 7,
                                "sites": []})
    _, proposal = build_scenario_from_evidence(evidence, inventory, CIRC_ID)
    assert "mega328-109-PORTD7" not in proposal["channels"]


# --- интерпретация и прогон пары ----------------------------------------------------

def test_interpret_automation_result_matrix():
    assert interpret_automation_result({"matched_observations": True, "mismatch_count": 0}) == "PASS"
    assert interpret_automation_result({"matched_observations": False, "mismatch_count": 2}) == "FAIL"
    assert interpret_automation_result({"matched_observations": False, "mismatch_count": 0}) == "NOT_VERIFIED"
    assert interpret_automation_result({}) == "NOT_VERIFIED"


def _fake_verify_factory(pair_result, same_result):
    calls = []

    def fake(circuit, circ_id, mcu, first, second, scenario, out_dir):
        out_dir = Path(out_dir)
        out_dir.mkdir(parents=True, exist_ok=True)
        calls.append((str(first), str(second)))
        result = pair_result if len(calls) == 1 else same_result
        if isinstance(result, Exception):
            raise result
        report_path = out_dir / "report.json"
        report_path.write_text(json.dumps({"report": result}), encoding="utf-8")
        return {"report": result, "report_path": str(report_path)}

    fake.calls = calls
    return fake


def test_verify_pair_pass_with_same_hex_control(tmp_path):
    circuit = _circuit(tmp_path)
    original, candidate = _hex_pair(tmp_path)
    inventory = inspect_circuit(circuit)
    scenario, proposal = build_scenario_from_evidence(_evidence(), inventory, CIRC_ID)
    ok = {"matched_observations": True, "mismatch_count": 0, "mismatches": []}
    fake = _fake_verify_factory(ok, ok)
    report = verify_sketch_pair("unused-runner", circuit, CIRC_ID, "atmega328p",
                                original, candidate, scenario, tmp_path / "out",
                                verify_fn=fake, proposal=proposal)
    assert report["verdict"] == "PASS"
    assert len(fake.calls) == 2  # пара + same-HEX
    assert Path(report["report_path"]).is_file()


def test_verify_unstable_same_hex_is_not_verified(tmp_path):
    circuit = _circuit(tmp_path)
    original, candidate = _hex_pair(tmp_path)
    ok = {"matched_observations": True, "mismatch_count": 0, "mismatches": []}
    bad_same = {"matched_observations": False, "mismatch_count": 1, "mismatches": [{"signal": "x"}]}
    fake = _fake_verify_factory(ok, bad_same)
    report = verify_sketch_pair("unused-runner", circuit, CIRC_ID, "atmega328p",
                                original, candidate,
                                {"duration_s": 1.0, "channels": {CIRC_ID + "-PORTB5": CIRC_ID + "-PORTB5"}},
                                tmp_path / "out", verify_fn=fake)
    assert report["verdict"] == "NOT_VERIFIED"
    assert "Same-HEX" in report["detail"]


def test_verify_pair_fail_and_runner_refusal(tmp_path):
    circuit = _circuit(tmp_path)
    original, candidate = _hex_pair(tmp_path)
    scenario = {"duration_s": 1.0, "channels": {CIRC_ID + "-PORTB5": CIRC_ID + "-PORTB5"}}
    fail = {"matched_observations": False, "mismatch_count": 1, "mismatches": [{"signal": "x"}]}
    ok = {"matched_observations": True, "mismatch_count": 0, "mismatches": []}
    fake = _fake_verify_factory(fail, ok)
    report = verify_sketch_pair("unused-runner", circuit, CIRC_ID, "atmega328p",
                                original, candidate, scenario, tmp_path / "o1", verify_fn=fake)
    assert report["verdict"] == "FAIL"

    fake2 = _fake_verify_factory(SimulIDEError("runner недоступен"), ok)
    report2 = verify_sketch_pair("unused-runner", circuit, CIRC_ID, "atmega328p",
                                 original, candidate, scenario, tmp_path / "o2", verify_fn=fake2)
    assert report2["verdict"] == "NOT_VERIFIED"
    assert "Runner/валидатор отказал" in report2["detail"]


def test_verify_stale_candidate_never_runs(tmp_path):
    circuit = _circuit(tmp_path)
    original, candidate = _hex_pair(tmp_path)
    called = []

    def fake(*args):
        called.append(args)
        raise AssertionError("не должен вызываться")

    report = verify_sketch_pair("unused-runner", circuit, CIRC_ID, "atmega328p",
                                original, candidate, {"duration_s": 1.0}, tmp_path / "out",
                                verify_fn=fake, candidate_stale_reason="скетч изменился")
    assert report["verdict"] == "NOT_VERIFIED"
    assert not called


def test_registry_records_verdict_and_goes_stale(tmp_path):
    circuit = _circuit(tmp_path)
    original, candidate = _hex_pair(tmp_path)
    scenario = {"duration_s": 1.0, "channels": {CIRC_ID + "-PORTB5": CIRC_ID + "-PORTB5"}}
    ok = {"matched_observations": True, "mismatch_count": 0, "mismatches": []}
    fake = _fake_verify_factory(ok, ok)
    report = verify_sketch_pair("unused-runner", circuit, CIRC_ID, "atmega328p",
                                original, candidate, scenario, tmp_path / "out", verify_fn=fake)
    registry = ArtifactRegistry(tmp_path)
    artifact_id = register_sketch_verification(registry, report)
    assert artifact_id
    artifact = registry.get(artifact_id)
    assert registry.verdict_for(artifact_id, "simulide_sketch_io", artifact.inputs) == "PASS"
    changed = dict(artifact.inputs)
    changed["candidate_hex"] = "0" * 64
    assert registry.verdict_for(artifact_id, "simulide_sketch_io", changed) == "STALE"


def test_pipeline_adapter_pass_and_no_channel(tmp_path):
    circuit = _circuit(tmp_path)
    original, candidate = _hex_pair(tmp_path)
    inventory = inspect_circuit(circuit)
    ok = {"matched_observations": True, "mismatch_count": 0, "mismatches": []}
    fake = _fake_verify_factory(ok, ok)
    verifier = make_pipeline_verifier("unused", circuit, CIRC_ID, "atmega328p",
                                      inventory, tmp_path / "pipe", verify_fn=fake)
    outcome = verifier(original, candidate, _evidence())
    assert outcome["verdict"] == "PASS"

    empty = EvidenceBundle(mcu="atmega328p", api_calls=[])
    outcome2 = verifier(original, candidate, empty)
    assert outcome2["verdict"] == "NOT_VERIFIED"
    assert "канала" in outcome2["detail"]


# --- CLI с настоящим fake runner (протокол automation) ------------------------------

FAKE_RUNNER = r'''
import hashlib, json, sys
from pathlib import Path
PROTOCOL = "mcu-ide-simulide-runner-v1"
if sys.argv[1] == "--mcu-ide-capabilities":
    print(json.dumps({"protocol": PROTOCOL, "mcus": ["atmega328p"],
                      "fresh_instance": True, "simulated_time": True,
                      "digital_inputs": True, "vcd_capture": True}))
    sys.exit(0)
req = json.loads(sys.stdin.readline())
out = Path(req["output_vcd"])
channels = list(req["scenario"]["channels"])
duration_ms = int(req["scenario"]["duration_s"] * 1000)
lines = ["$timescale 1 ms $end"]
codes = ["!", '"', "%", "&", "'", "(", ")", "*", "+", ","]
for i, name in enumerate(channels):
    lines.append(f"$var wire 1 {codes[i]} {name} $end")
lines += ["$enddefinitions $end", "#0"]
for code in codes[:len(channels)]:
    lines.append(f"0{code}")
lines.append(f"#{duration_ms // 2}")
for code in codes[:len(channels)]:
    lines.append(f"1{code}")
lines.append(f"#{duration_ms}")
out.write_text("\n".join(lines) + "\n", encoding="utf-8")
result = {"protocol": PROTOCOL, "mcu": req["mcu"], "circ_id": req["circ_id"],
          "circuit_sha256": req["circuit_sha256"], "firmware_sha256": req["firmware_sha256"],
          "applied_inputs": req["scenario"]["inputs"],
          "simulation_time_s": req["scenario"]["duration_s"],
          "vcd_path": str(out),
          "vcd_sha256": hashlib.sha256(out.read_bytes()).hexdigest()}
print(json.dumps(result))
'''


def test_cli_end_to_end_with_fake_runner(tmp_path):
    circuit = _circuit(tmp_path)
    original, candidate = _hex_pair(tmp_path)
    evidence_path = tmp_path / "evidence.json"
    evidence_path.write_text(json.dumps(_evidence().to_dict(), ensure_ascii=False, indent=2),
                             encoding="utf-8")
    runner = tmp_path / "runner"
    runner.write_text("#!" + sys.executable + "\n" + FAKE_RUNNER, encoding="utf-8")
    runner.chmod(runner.stat().st_mode | stat.S_IEXEC)

    completed = subprocess.run(
        [sys.executable, str(Path(__file__).resolve().parent.parent / "tools" / "verify_arduino_sketch.py"),
         "--circuit", str(circuit), "--circ-id", CIRC_ID, "--mcu", "atmega328p",
         "--original", str(original), "--candidate", str(candidate),
         "--evidence", str(evidence_path), "--runner", str(runner),
         "--output-dir", str(tmp_path / "cli-out"), "--duration-s", "1.0",
         "--project-dir", str(tmp_path)],
        capture_output=True, text=True, timeout=120)
    assert completed.returncode == 0, completed.stdout + completed.stderr
    assert "PASS" in completed.stdout
    report = json.loads((tmp_path / "cli-out" / "sketch_verify_report.json").read_text(encoding="utf-8"))
    assert report["verdict"] == "PASS"
    assert report["same_hex_control"]["stable"] is True
    registry_data = json.loads((tmp_path / "artifacts.json").read_text(encoding="utf-8"))
    assert any(v["check"] == "simulide_sketch_io" and v["verdict"] == "PASS"
               for v in registry_data["verifications"])


def test_gui_has_sketch_verify_action(tmp_path):
    os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
    try:
        from PySide6.QtWidgets import QApplication
    except ImportError as exc:
        pytest.skip(f"QtWidgets недоступен в этой среде: {exc}")
    from gui.main_window import MainWindow

    app = QApplication.instance() or QApplication([])
    win = MainWindow(workspace_dir=tmp_path)
    try:
        assert win.act_m_simulide_sketch is not None
        assert callable(win.action_verify_sketch_simulide)
    finally:
        win.close()
        app.processEvents()
