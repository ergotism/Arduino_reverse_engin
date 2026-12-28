# tests/test_semantic_sketch_v2.py
"""Semantic v2: готовый скетч с телами лифтера, ISR, библиотеками — UNVERIFIED."""
from __future__ import annotations

from pathlib import Path

from core.analysis.arduino_evidence import EvidenceBundle, build_evidence
from core.analysis.arduino_semantic import (
    SEMANTIC_MARKER,
    emit_semantic_sketch,
    is_semantic_source,
)
from core.analysis.ir_native_cpp import lift_program
from core.analysis.ir_program import IRFunction, build_ir_program

FIXTURES = Path(__file__).parent / "fixtures"


def _fixture(name: str):
    return build_ir_program((FIXTURES / name).read_text(), mcu_type="atmega328p",
                            f_cpu=16_000_000)


def _blink_program():
    """Мигание PB5 + 16-битная задержка; тела нет в evidence — только в IR."""
    def rec(mn, ops, target=None, detail=None):
        r = {"mnemonic": mn, "operands": ops, "target": target, "memory_effects": []}
        if detail:
            r["memory_effects"] = [{"space": "peripheral", "detail": detail}]
        return r

    class _P:
        pass

    p = _P()
    p.mcu_type = "atmega328p"; p.f_cpu = 16_000_000; p.reset_address = 0
    p.records = {
        0x0200: rec("sbi", ["0x05", "5"], detail="PORTB"),
        0x0202: rec("ldi", ["r16", "0xFF"]), 0x0204: rec("ldi", ["r17", "0xFF"]),
        0x0206: rec("subi", ["r16", "1"]), 0x0208: rec("sbci", ["r17", "0"]),
        0x020A: rec("brne", ["l"], target="0x0206"),
        0x020C: rec("cbi", ["0x05", "5"], detail="PORTB"),
        0x020E: rec("rjmp", ["l"], target="0x0200"),
        0x0000: rec("ret", []),
    }
    p.functions = {
        0x0200: IRFunction(entry=0x0200, name="blink", addresses=list(p.records)[:8]),
        0x0000: IRFunction(entry=0x0000, name="reset_handler", addresses=[0], is_reset=True),
    }
    p.vectors = []
    return p


def _blank_bundle():
    b = EvidenceBundle(mcu="atmega328p", f_cpu=16_000_000)
    b.arduino_core = {"present": True}
    return b


def test_bodies_from_lifter_with_semantic_calls():
    code = emit_semantic_sketch(_blank_bundle(), program=_blink_program()).ino_code
    assert "static void blink(void)" in code
    assert SEMANTIC_MARKER in code and is_semantic_source(code)
    # loop() не заглушка: реальное тело функции
    assert "void loop() {" in code
    assert "blink();" in code
    # Тело из лифтера, а не «проверяйте по native.cpp»
    assert "проверяйте по native" not in code


def test_port_write_substituted_and_delay_annotated():
    b = _blank_bundle()
    b.api_calls.append({"api": "pinMode", "certainty": "pattern", "pin": 13, "port": "B", "bit": 5,
                        "mode": "OUTPUT", "pattern_id": "pin_explorer:DDR",
                        "sites": ["0x0200"]})
    res = emit_semantic_sketch(b, program=_blink_program())
    code = res.ino_code
    assert "digitalWrite(13, HIGH);" in code
    assert "digitalWrite(13, LOW);" in code
    assert any(i["pattern_id"] == "sem_digital_write" for i in res.idioms)
    assert any(i["pattern_id"] == "sem_delay_loop" for i in res.idioms)
    assert "≈16 мс" in code
    # pinMode из evidence остался в setup()
    assert "pinMode(13, OUTPUT);" in code.split("void setup() {")[1].split("}")[0]


def test_fixture_isr_wrapper_and_loop():
    program = _fixture("ir_timer_table.asm")
    bundle = build_evidence(program, mcu_type="atmega328p", f_cpu=16_000_000, board_id="uno_r3")
    res = emit_semantic_sketch(bundle, program=program, board_id="uno_r3")
    code = res.ino_code
    assert "ISR(TIMER2_COMPA_vect)" in code
    assert any(i["pattern_id"] == "sem_isr" for i in res.idioms)
    loop_body = code.split("void loop() {", 1)[1]
    assert "();" in loop_body.split("}")[0]
    assert res.status == "UNVERIFIED"


def test_abi_arguments_in_semantic_lift():
    """Semantic-режим лифтера: вызов несёт аргументы; дефолтный режим неизменен."""
    listing = """
__vectors:
    jmp reset_handler  ; 0x0000: 0c 94 34 00
    reti  ; 0x0004: 18 95
    reti  ; 0x0008: 18 95
    reti  ; 0x000C: 18 95
    reti  ; 0x0010: 18 95
    reti  ; 0x0014: 18 95
    reti  ; 0x0018: 18 95
    reti  ; 0x001C: 18 95
    reti  ; 0x0020: 18 95
    reti  ; 0x0024: 18 95
    reti  ; 0x0028: 18 95
    reti  ; 0x002C: 18 95
    reti  ; 0x0030: 18 95
reset_handler:
    rcall sub_0038  ; 0x0034: 01 d0
    rjmp reset_handler  ; 0x0036: fd cf
sub_0038:
    ldi r24, 7  ; 0x0038: 07 e7
    rcall sub_0040  ; 0x003A: 02 d0
    rjmp sub_0038  ; 0x003C: fd cf
sub_0040:
    inc r24  ; 0x0040: 83 95
    ret  ; 0x0042: 08 95
"""
    program = build_ir_program(listing, mcu_type="atmega328p", f_cpu=16_000_000)
    default = lift_program(program).code
    semantic = lift_program(program, semantic=True).code
    assert "fn_0x0040();" in default           # доказанный лифтер не изменён
    assert "fn_0x0040(v_" in semantic           # semantic несёт аргумент
    assert "uint8_t in_r24" in semantic.split("fn_0x0040")[1].split("{")[0]


def test_library_includes_and_servo_object():
    b = _blank_bundle()
    b.libraries.append({"name": "Servo", "certainty": "fingerprint", "sites": []})
    b.libraries.append({"name": "Wire", "certainty": "pattern", "sites": []})
    b.api_calls.append({"api": "Wire.setClock", "certainty": "pattern", "pattern_id": "twi", "hz": 400000,
                        "sites": ["0x0100"]})
    res = emit_semantic_sketch(b)
    code = res.ino_code
    assert "#include <Servo.h>" in code
    assert "#include <Wire.h>" in code
    assert "Servo servo;" in code
    assert "Wire.setClock(400000);" in code.split("void setup() {")[1].split("}")[0]
    assert any(i["pattern_id"] == "sem_library" for i in res.idioms)


def test_attach_interrupt_wiring():
    b = _blank_bundle()
    b.api_calls.append({"api": "attachInterrupt", "certainty": "fingerprint", "interrupt": 0, "mode": "FALLING",
                        "handler": "0x0200", "pattern_id": "ext", "sites": []})
    res = emit_semantic_sketch(b, program=_blink_program())
    code = res.ino_code
    assert "attachInterrupt(digitalPinToInterrupt(0), blink, FALLING);" in code
    assert any(i["pattern_id"] == "sem_attach_interrupt" for i in res.idioms)


def test_status_always_unverified_even_without_program():
    res = emit_semantic_sketch(_blank_bundle())
    assert res.status == "UNVERIFIED"
    assert res.ino_code is not None
    assert SEMANTIC_MARKER in res.ino_code


def test_fallback_functions_transliterated_not_stub():
    """Лифтер отказал всем функциям (ld по X) — тела всё равно в скетче."""
    listing = """
__vectors:
    jmp reset_handler  ; 0x0000: 0c 94 34 00
    reti  ; 0x0004: 18 95
    reti  ; 0x0008: 18 95
    reti  ; 0x000C: 18 95
    reti  ; 0x0010: 18 95
    reti  ; 0x0014: 18 95
    reti  ; 0x0018: 18 95
    reti  ; 0x001C: 18 95
    reti  ; 0x0020: 18 95
    reti  ; 0x0024: 18 95
    reti  ; 0x0028: 18 95
    reti  ; 0x002C: 18 95
    reti  ; 0x0030: 18 95
reset_handler:
    rcall worker  ; 0x0034: 01 d0
    rjmp reset_handler  ; 0x0036: fd cf
worker:
    ldi r26, 0x00  ; 0x0038: 06 e0
    ldi r27, 0x01  ; 0x003A: 07 e1
    ld r24, X  ; 0x003C: 00 90
    inc r24  ; 0x003E: 83 95
    st X, r24  ; 0x0040: 00 92
    rjmp worker  ; 0x0042: fe cf
"""
    program = build_ir_program(listing, mcu_type="atmega328p", f_cpu=16_000_000)
    res = emit_semantic_sketch(_blank_bundle(), program=program)
    code = res.ino_code
    assert "пользовательских функций не перенесено" not in code
    assert "sem_transliteration" in code
    assert "static uint8_t" in code  # тело транслитерированной функции
    assert "goto L_0x0038;" in code  # обратный переход сохранён
    loop_body = code.split("void loop() {", 1)[1].split("}")[0]
    assert "();" in loop_body  # loop() вызывает реальную функцию, не заглушка
    assert any(i["pattern_id"] == "sem_transliteration" for i in res.idioms)
    assert code.count("{") == code.count("}")


def test_transliterated_blink_and_delay():
    """Fallback-функция с sbi + счётной задержкой: digitalWrite и аннотация."""
    def rec(mn, ops, target=None, detail=None):
        r = {"mnemonic": mn, "operands": ops, "target": target, "memory_effects": []}
        if detail:
            r["memory_effects"] = [{"space": "peripheral", "detail": detail}]
        return r

    class _P:
        pass

    p = _P()
    p.mcu_type = "atmega328p"; p.f_cpu = 16_000_000; p.reset_address = 0
    p.records = {
        0x0200: rec("sbi", ["0x05", "5"], detail="PORTB"),
        0x0202: rec("ld", ["r24", "X"]),  # указатель — лифтер откажет всей функции
        0x0204: rec("ldi", ["r16", "0xFF"]), 0x0206: rec("ldi", ["r17", "0xFF"]),
        0x0208: rec("subi", ["r16", "1"]), 0x020A: rec("sbci", ["r17", "0"]),
        0x020C: rec("brne", ["l"], target="0x0208"),
        0x020E: rec("cbi", ["0x05", "5"], detail="PORTB"),
        0x0210: rec("rjmp", ["l"], target="0x0200"),
        0x0000: rec("ret", []),
    }
    p.functions = {
        0x0200: IRFunction(entry=0x0200, name="blink", addresses=list(p.records)[:9]),
        0x0000: IRFunction(entry=0x0000, name="reset_handler", addresses=[0], is_reset=True),
    }
    p.vectors = []
    b = _blank_bundle()
    b.api_calls.append({"api": "pinMode", "certainty": "pattern", "pin": 13,
                        "port": "B", "bit": 5, "mode": "OUTPUT",
                        "pattern_id": "pin_explorer:DDR", "sites": ["0x0200"]})
    res = emit_semantic_sketch(b, program=p)
    code = res.ino_code
    assert "digitalWrite(13, HIGH);" in code
    assert "digitalWrite(13, LOW);" in code
    assert any(i["pattern_id"] == "sem_delay_loop" for i in res.idioms)
    assert "≈16 мс" in code
    assert "blink();" in code.split("void loop() {", 1)[1]
