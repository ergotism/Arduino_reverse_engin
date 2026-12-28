"""Семантический ярус Arduino: догадки по шаблонам инструкций, честно помеченные.

Сконструированный IRProgram проверяет детекторы идиом (мигание, delay-циклы,
чтение АЦП) без avr-gcc; интеграционный тест гоняет весь конвейер по фикстуре.
"""
from pathlib import Path

import pytest

from core.analysis.arduino_evidence import EvidenceBundle
from core.analysis.arduino_semantic import (
    SEMANTIC_MARKER, emit_semantic_sketch, is_semantic_source,
)
from core.analysis.ir_program import IRFunction
from core.pipeline import PipelineOptions, ReconstructionPipeline

FIXTURE = Path(__file__).parent / "fixtures" / "ir_timer_table.asm"
F_CPU = 16_000_000


def _rec(mnemonic, operands, target=None, detail=None):
    record = {"mnemonic": mnemonic, "operands": operands, "target": target,
              "memory_effects": []}
    if detail:
        record["memory_effects"] = [{"space": "peripheral", "detail": detail}]
    return record


class _Program:
    mcu_type = "atmega328p"
    f_cpu = F_CPU
    reset_address = 0x0000

    def __init__(self, records, functions):
        self.records = records
        self.functions = functions


def _blink_program():
    """sub_0200: PORTB5=1, долгий 16-битный цикл, PORTB5=0, rjmp назад."""
    records = {
        0x0200: _rec("sbi", ["0x05", "5"], detail="PORTB"),
        0x0202: _rec("ldi", ["r16", "0xFF"]),
        0x0204: _rec("ldi", ["r17", "0xFF"]),
        0x0206: _rec("subi", ["r16", "1"]),
        0x0208: _rec("sbci", ["r17", "0"]),
        0x020A: _rec("brne", ["loc"], target="0x0206"),
        0x020C: _rec("cbi", ["0x05", "5"], detail="PORTB"),
        0x020E: _rec("rjmp", ["loc"], target="0x0200"),
        0x0210: _rec("ldi", ["r16", "0x40"]),   # ADMUX: REFS=01, MUX=0
        0x0212: _rec("out", ["0x7C", "r16"], detail="ADMUX"),
        0x0214: _rec("in", ["r24", "0x78"], detail="ADCL"),
        0x0216: _rec("ret", []),
        0x0000: _rec("ret", []),
    }
    functions = {
        0x0200: IRFunction(entry=0x0200, name="sub_0200",
                           addresses=[0x0200, 0x0202, 0x0204, 0x0206, 0x0208, 0x020A,
                                      0x020C, 0x020E]),
        0x0210: IRFunction(entry=0x0210, name="read_adc",
                           addresses=[0x0210, 0x0212, 0x0214, 0x0216]),
        0x0000: IRFunction(entry=0x0000, name="reset_handler",
                           addresses=[0x0000], is_reset=True),
    }
    return _Program(records, functions)


def _bundle(pin=True):
    bundle = EvidenceBundle(mcu="atmega328p", f_cpu=F_CPU)
    bundle.arduino_core = {"present": True}
    if pin:
        bundle.api_calls.append({
            "api": "pinMode", "certainty": "pattern", "pin": 13,
            "pin_label": "D13 / PB5", "port": "B", "bit": 5, "mode": "OUTPUT",
            "pattern_id": "pin_explorer:DDR", "sites": ["0x0200"],
        })
    return bundle


def test_blink_delay_and_analog_idioms_are_marked_guesses():
    result = emit_semantic_sketch(_bundle(), program=_blink_program())
    assert result.ino_code is not None
    assert result.status == "UNVERIFIED"
    assert SEMANTIC_MARKER in result.ino_code and is_semantic_source(result.ino_code)
    # setup() — доказанный pinMode без пометки догадки.
    assert "pinMode(13, OUTPUT);" in result.ino_code
    # v2: мигание — тело функции из лифтера (digitalWrite + аннотация задержки),
    # loop() вызывает её как кандидата. Самописный счётный цикл остаётся кодом.
    assert "digitalWrite(13, HIGH);" in result.ino_code
    assert "digitalWrite(13, LOW);" in result.ino_code
    assert "sem_delay_loop" in result.ino_code
    assert "delayMicroseconds(" not in result.ino_code
    assert {item["pattern_id"] for item in result.idioms} >= {
        "sem_digital_write", "sem_delay_loop"}


def test_blink_without_pin_binding_falls_back_to_port_register():
    result = emit_semantic_sketch(_bundle(pin=False), program=_blink_program())
    assert result.ino_code is not None
    assert "PORTB |= (1 << 5);" in result.ino_code
    assert "PORTB &= ~(1 << 5);" in result.ino_code
    # упражнение «шапки» (digitalWrite как слово) не считается кодом
    assert "digitalWrite(" not in result.ino_code


def test_short_counted_loop_is_not_a_delay():
    records = {
        0x0200: _rec("ldi", ["r16", "200"]),   # 200*3 циклов ≈ 37 мкс — шум
        0x0202: _rec("dec", ["r16"]),
        0x0204: _rec("brne", ["loc"], target="0x0202"),
        0x0206: _rec("ret", []),
        0x0000: _rec("ret", []),
    }
    program = _Program(records, {
        0x0200: IRFunction(entry=0x0200, name="sub_0200",
                           addresses=[0x0200, 0x0202, 0x0204, 0x0206]),
        0x0000: IRFunction(entry=0x0000, name="reset_handler",
                           addresses=[0x0000], is_reset=True),
    })
    result = emit_semantic_sketch(_bundle(), program=program)
    assert result.ino_code is not None
    assert "delay(" not in result.ino_code and "delayMicroseconds(" not in result.ino_code
    assert result.idioms == []


def test_no_program_emits_setup_only_sketch():
    bundle = _bundle()
    bundle.api_calls.append({"api": "Serial.begin", "certainty": "pattern",
                             "baud": 9600, "sites": ["0x0100"]})
    result = emit_semantic_sketch(bundle, program=None)
    assert result.ino_code is not None
    assert "pinMode(13, OUTPUT);" in result.ino_code
    assert "Serial.begin(9600);" in result.ino_code
    assert result.idioms == []
    assert "UNVERIFIED" in result.ino_code.split("void loop() {", 1)[1]


def test_conflicts_suppress_proven_setup_calls():
    bundle = _bundle()
    bundle.conflicts.append("две платы претендуют на один MCU")
    result = emit_semantic_sketch(bundle, program=None)
    assert result.ino_code is not None
    assert "pinMode(13" not in result.ino_code
    assert any("конфликт" in p.lower() for p in result.problems)


def test_pipeline_writes_separate_semantic_sketch(tmp_path):
    # Семантический скетч — диагностика по явному запросу (аудит S1):
    # по умолчанию конвейер его не генерирует.
    pipeline = ReconstructionPipeline(
        FIXTURE.read_text(encoding="utf-8"), mcu_type="atmega328p", f_cpu=F_CPU,
        project_dir=tmp_path,
        options=PipelineOptions(project_name="demo", board_id="uno_r3",
                                wrap_sketch_without_core=True,
                                generate_semantic=True))
    report = pipeline.run()
    assert report.semantic_status == "UNVERIFIED"
    stages = {s.stage: s for s in report.stages}
    assert "generate_semantic" in stages
    assert stages["generate_semantic"].status == "ok"
    sem_dir = tmp_path / "reconstructed_src" / "sketch" / "demo_semantic"
    sem_ino = sem_dir / "demo_semantic.ino"
    assert sem_ino.is_file()
    code = sem_ino.read_text(encoding="utf-8")
    assert SEMANTIC_MARKER in code
    # Строгий скетч остался на месте и не содержит семантической разметки.
    strict = (tmp_path / "reconstructed_src" / "sketch" / "demo" / "demo.ino").read_text(
        encoding="utf-8")
    assert SEMANTIC_MARKER not in strict


def test_pipeline_defaults_single_candidate(tmp_path):
    # Аудит S1: по умолчанию — один скетч и один native.cpp; VM-C++ и
    # семантический скетч только по явному запросу (диагностика).
    defaults = PipelineOptions()
    assert defaults.generate_ir_cpp is False
    assert defaults.generate_semantic is False
    assert defaults.generate_sketch is True
    pipeline = ReconstructionPipeline(
        FIXTURE.read_text(encoding="utf-8"), mcu_type="atmega328p", f_cpu=F_CPU,
        project_dir=tmp_path,
        options=PipelineOptions(project_name="demo", board_id="uno_r3",
                                wrap_sketch_without_core=True))
    report = pipeline.run()
    assert report.semantic_status == ""
    stages = {s.stage: s for s in report.stages}
    assert stages["generate_semantic"].status == "skipped"
    assert "generate_ir_cpp" not in stages
    assert (tmp_path / "reconstructed_src" / "sketch" / "demo" / "demo.ino").is_file()
    assert (tmp_path / "reconstructed_src" / "sketch" / "demo" / "native.cpp").is_file()
    assert not (tmp_path / "reconstructed_src" / "sketch" / "demo_semantic").exists()


def test_pipeline_semantic_can_be_disabled(tmp_path):
    pipeline = ReconstructionPipeline(
        FIXTURE.read_text(encoding="utf-8"), mcu_type="atmega328p", f_cpu=F_CPU,
        project_dir=tmp_path,
        options=PipelineOptions(project_name="demo", wrap_sketch_without_core=True,
                                generate_semantic=False))
    report = pipeline.run()
    assert report.semantic_status == ""
    stages = {s.stage: s for s in report.stages}
    assert stages["generate_semantic"].status == "skipped"
    assert not (tmp_path / "reconstructed_src" / "sketch" / "demo_semantic").exists()
