"""Регистровые детекторы API: Wire/SPI/EEPROM/Servo/tone/attachInterrupt.

Детекторы работают по регистрам SFR (как UBRR-скан evidence): доказанное
инициализируется/генерируется, недоказанное — unsupported с причиной.
pulseIn/shiftOut/shiftIn намеренно НЕ детектируются: план требует
компиляторных проб на двух платах, эвристики без проб нечестны
(см. docs/arduino_api_detectors.md). Негативный контроль — существующая
фикстура ir_timer_table.asm (Timer2-демо НЕ должно давать tone/SPI/Wire).
"""
from pathlib import Path
from types import SimpleNamespace

import pytest

from core.analysis.arduino_emitter import emit_sketch
from core.analysis.arduino_evidence import (
    CERT_FINGERPRINT, CERT_HINT, CERT_PATTERN, build_evidence,
)
from core.analysis.ir_program import build_ir_program

FIXTURE = Path(__file__).parent / "fixtures" / "ir_timer_table.asm"


def _stub(specs, vectors=(), mcu="atmega328p", f_cpu=16_000_000):
    """specs: list[(entry, [(mnemonic, operands), ...])]; vectors: list[(name, handler)]."""
    records: dict[int, dict] = {}
    functions: dict[int, SimpleNamespace] = {}
    for entry, seq in specs:
        addresses = []
        for i, (mnemonic, operands) in enumerate(seq):
            addr = entry + 2 * i
            addresses.append(addr)
            records[addr] = {"address": f"0x{addr:04X}", "mnemonic": mnemonic,
                             "operands": operands, "size_bytes": 2, "successors": []}
        functions[entry] = SimpleNamespace(
            entry=entry, name=f"f{entry:04X}", addresses=addresses,
            is_reset=False, is_isr=False, callees=set(), callers=set(),
            indirect={}, tail_calls={})
    vector_objs = [SimpleNamespace(number=i, name=name, address=0, handler=handler)
                   for i, (name, handler) in enumerate(vectors)]
    return SimpleNamespace(mcu_type=mcu, f_cpu=f_cpu, reset_address=0,
                           functions=functions, vectors=vector_objs,
                           records=records, flash={}, problems=[])


def _evidence(prog, **kwargs):
    return build_evidence(prog, "", mcu_type=prog.mcu_type, f_cpu=prog.f_cpu, **kwargs)


def _apis(evidence, name):
    return [c for c in evidence.api_calls if c["api"] == name]


def _emit(evidence):
    evidence.arduino_core = {"present": True, "confidence": 0.9}
    return emit_sketch(evidence, project_name="demo")


# --- SPI ----------------------------------------------------------------------------

def test_spi_begin_via_sbi_and_proven_transfer():
    prog = _stub([(0x0100, [
        ("sbi", ["0x2C", "6"]), ("sbi", ["0x2C", "4"]),          # SPCR SPE|MSTR
        ("ldi", ["r24", "0xA5"]), ("sts", ["0x004E", "r24"]),    # SPDR = 0xA5
        ("ret", []),
    ])])
    evidence = _evidence(prog)
    begin = _apis(evidence, "SPI.begin")
    assert begin and begin[0]["certainty"] == CERT_PATTERN and begin[0]["spi2x"] is False
    transfer = _apis(evidence, "SPI.transfer")
    assert transfer and transfer[0]["value"] == 0xA5
    assert any(lib["name"] == "SPI" for lib in evidence.libraries)

    result = _emit(evidence)
    assert "#include <SPI.h>" in result.ino_code
    assert "SPI.begin();" in result.ino_code
    assert "SPI.transfer(0xA5);" in result.ino_code
    assert "SPI.begin" in result.used_api and "SPI.transfer" in result.used_api


def test_spi_begin_via_out_full_write_and_spi2x():
    prog = _stub([(0x0100, [
        ("ldi", ["r16", "0x50"]), ("out", ["0x2C", "r16"]),      # SPCR = SPE|MSTR
        ("ldi", ["r16", "0x01"]), ("out", ["0x2D", "r16"]),      # SPSR = SPI2X
        ("ret", []),
    ])])
    evidence = _evidence(prog)
    begin = _apis(evidence, "SPI.begin")
    assert begin and begin[0]["spi2x"] is True


def test_spi_transfer_unknown_value_is_unsupported_not_generated():
    prog = _stub([(0x0100, [
        ("ldi", ["r16", "0x50"]), ("out", ["0x2C", "r16"]),
        ("sts", ["0x004E", "r22"]),                              # SPDR из неизвестного регистра
        ("ret", []),
    ])])
    evidence = _evidence(prog)
    assert _apis(evidence, "SPI.begin")
    assert not _apis(evidence, "SPI.transfer")
    assert any(u.get("detector") == "spi" for u in evidence.unsupported)
    result = _emit(evidence)
    assert "SPI.begin();" in result.ino_code
    assert "SPI.transfer(" not in result.ino_code


def test_spcr_slave_mode_is_not_spi_begin():
    prog = _stub([(0x0100, [
        ("ldi", ["r16", "0x40"]), ("out", ["0x2C", "r16"]),      # SPE без MSTR — ведомый
        ("ret", []),
    ])])
    evidence = _evidence(prog)
    assert not _apis(evidence, "SPI.begin")
    assert not any(lib["name"] == "SPI" for lib in evidence.libraries)


# --- Wire / TWI ---------------------------------------------------------------------

def test_wire_begin_100k_default_no_setclock():
    prog = _stub([(0x0100, [
        ("ldi", ["r24", "72"]), ("sts", ["0x00B8", "r24"]),      # TWBR
        ("ldi", ["r24", "0"]), ("sts", ["0x00B9", "r24"]),       # TWSR prescaler 1
        ("ldi", ["r24", "0x04"]), ("sts", ["0x00BC", "r24"]),    # TWCR = TWEN
        ("ret", []),
    ])])
    evidence = _evidence(prog)
    begin = _apis(evidence, "Wire.begin")
    assert begin and begin[0]["certainty"] == CERT_PATTERN and begin[0]["scl_hz"] == 100000
    assert not _apis(evidence, "Wire.setClock")  # 100 кГц — умолчание Wire.begin()
    result = _emit(evidence)
    assert "#include <Wire.h>" in result.ino_code
    assert "Wire.begin();" in result.ino_code
    assert "Wire.setClock(" not in result.ino_code


def test_wire_begin_400k_emits_setclock():
    prog = _stub([(0x0100, [
        ("ldi", ["r24", "12"]), ("sts", ["0x00B8", "r24"]),
        ("ldi", ["r24", "0"]), ("sts", ["0x00B9", "r24"]),
        ("ldi", ["r24", "0x04"]), ("sts", ["0x00BC", "r24"]),
        ("sts", ["0x00BB", "r22"]),                              # TWDR — транзакция не доказана
        ("ret", []),
    ])])
    evidence = _evidence(prog)
    assert _apis(evidence, "Wire.begin")[0]["scl_hz"] == 400000
    clock = _apis(evidence, "Wire.setClock")
    assert clock and clock[0]["hz"] == 400000
    assert any(u.get("detector") == "wire" for u in evidence.unsupported)
    result = _emit(evidence)
    assert "Wire.setClock(400000);" in result.ino_code
    assert "TODO (wire)" in result.ino_code


# --- EEPROM ---------------------------------------------------------------------------

def _eeprom_write_prog(addr_lo="0x10", value="0xAB", addr_hi="0x00"):
    return _stub([(0x0100, [
        ("ldi", ["r24", "0x04"]), ("sts", ["0x003F", "r24"]),    # EECR = EEMPE
        ("ldi", ["r24", addr_lo]), ("sts", ["0x0041", "r24"]),   # EEARL
        ("ldi", ["r24", addr_hi]), ("sts", ["0x0042", "r24"]),   # EEARH
        ("ldi", ["r24", value]), ("sts", ["0x0040", "r24"]),     # EEDR
        ("in", ["r24", "0x1F"]), ("sbr", ["r24", "0x02"]), ("out", ["0x1F", "r24"]),  # +EEPE
        ("ret", []),
    ])])


def test_eeprom_write_proven_constants_generated():
    evidence = _evidence(_eeprom_write_prog())
    writes = _apis(evidence, "EEPROM.write")
    assert writes and writes[0]["address"] == 16 and writes[0]["value"] == 0xAB
    assert writes[0]["certainty"] == CERT_PATTERN
    assert any(lib["name"] == "EEPROM" for lib in evidence.libraries)
    result = _emit(evidence)
    assert "#include <EEPROM.h>" in result.ino_code
    assert "EEPROM.write(16, 171);" in result.ino_code
    assert "EEPROM.write" in result.used_api


def test_eeprom_read_proven_address_generated():
    prog = _stub([(0x0100, [
        ("ldi", ["r24", "0x20"]), ("sts", ["0x0041", "r24"]),
        ("ldi", ["r24", "0x00"]), ("sts", ["0x0042", "r24"]),
        ("ldi", ["r24", "0x01"]), ("out", ["0x1F", "r24"]),      # EECR = EERE
        ("in", ["r24", "0x20"]),                                 # EEDR
        ("ret", []),
    ])])
    evidence = _evidence(prog)
    reads = _apis(evidence, "EEPROM.read")
    assert reads and reads[0]["address"] == 32
    result = _emit(evidence)
    assert "EEPROM.read(32);" in result.ino_code


def test_eeprom_write_unproven_address_not_generated():
    prog = _stub([(0x0100, [
        ("ldi", ["r24", "0x04"]), ("sts", ["0x003F", "r24"]),
        ("sts", ["0x0041", "r22"]),                              # EEARL из неизвестного
        ("ldi", ["r24", "0x00"]), ("sts", ["0x0042", "r24"]),
        ("ldi", ["r24", "0xAB"]), ("sts", ["0x0040", "r24"]),
        ("in", ["r24", "0x1F"]), ("sbr", ["r24", "0x02"]), ("out", ["0x1F", "r24"]),
        ("ret", []),
    ])])
    evidence = _evidence(prog)
    assert not _apis(evidence, "EEPROM.write")
    assert any(u.get("detector") == "eeprom" for u in evidence.unsupported)
    result = _emit(evidence)
    assert "EEPROM.write(" not in result.ino_code
    assert "TODO (eeprom)" in result.ino_code


# --- tone (hint, не генерируется) -------------------------------------------------------

def _tone_prog(tccr2a="0x00", timsk2="0x02", isr_calls=True):
    isr_seq = [("call", ["0x0200"])] if isr_calls else [("subi", ["r24", "0xFF"])]
    isr_seq += [("reti", [])]
    return _stub([
        (0x0100, [
            ("ldi", ["r24", tccr2a]), ("sts", ["0x00B0", "r24"]),   # TCCR2A
            ("ldi", ["r24", "0x05"]), ("sts", ["0x00B1", "r24"]),   # TCCR2B
            ("ldi", ["r24", "0x64"]), ("sts", ["0x00B3", "r24"]),   # OCR2A
            ("ldi", ["r24", timsk2]), ("sts", ["0x0070", "r24"]),   # TIMSK2
            ("ret", []),
        ]),
        (0x0300, isr_seq),
    ], vectors=[("TIMER2_COMPA", 0x0300)])


def test_tone_fingerprint_is_hint_and_never_generated():
    evidence = _evidence(_tone_prog())
    tones = _apis(evidence, "tone")
    assert tones and tones[0]["certainty"] == CERT_HINT
    assert tones[0] not in evidence.generating_api_calls()
    result = _emit(evidence)
    assert "tone(" not in result.ino_code
    assert "tone" not in result.used_api
    assert "TODO (tone)" in result.ino_code


def test_tone_rejected_when_isr_only_counts_without_toggling():
    evidence = _evidence(_tone_prog(isr_calls=False))
    assert not _apis(evidence, "tone")


def test_tone_rejected_when_hardware_toggle_com2a_set():
    evidence = _evidence(_tone_prog(tccr2a="0x40"))  # COM2A0 — аппаратный toggle, не tone()
    assert not _apis(evidence, "tone")


def test_tone_rejected_without_compa_interrupt_enabled():
    evidence = _evidence(_tone_prog(timsk2="0x00"))
    assert not _apis(evidence, "tone")


# --- Servo (fingerprint-библиотека, вызовы не генерируются) ----------------------------

def test_servo_fingerprint_library_without_generated_calls():
    handler = 0x0300
    prog = _stub([
        (0x0100, [
            ("ldi", ["r24", "0x20"]), ("ldi", ["r25", "0x02"]),   # 544
            ("ldi", ["r24", "0x60"]), ("ldi", ["r25", "0x09"]),   # 2400
            ("ldi", ["r24", "0x02"]), ("sts", ["0x006F", "r24"]),  # TIMSK1 OCIE1A
            ("ldi", ["r24", "0x00"]), ("sts", ["0x0080", "r24"]),  # TCCR1A
            ("ret", []),
        ]),
        (handler, [("reti", [])]),
    ], vectors=[("TIMER1_COMPA", handler)])
    evidence = _evidence(prog)
    servo = [lib for lib in evidence.libraries if lib["name"] == "Servo"]
    assert servo and servo[0]["certainty"] == CERT_FINGERPRINT
    assert any(u.get("detector") == "servo" for u in evidence.unsupported)
    result = _emit(evidence)
    assert "#include <Servo.h>" in result.ino_code
    assert ".attach(" not in result.ino_code and ".write(" not in result.ino_code
    assert "TODO (servo)" in result.ino_code


def test_servo_rejected_without_min_pulse_constant():
    handler = 0x0300
    prog = _stub([
        (0x0100, [
            ("ldi", ["r24", "0x60"]), ("ldi", ["r25", "0x09"]),   # только 2400
            ("ldi", ["r24", "0x02"]), ("sts", ["0x006F", "r24"]),
            ("ldi", ["r24", "0x00"]), ("sts", ["0x0080", "r24"]),
            ("ret", []),
        ]),
        (handler, [("reti", [])]),
    ], vectors=[("TIMER1_COMPA", handler)])
    evidence = _evidence(prog)
    assert not any(lib["name"] == "Servo" for lib in evidence.libraries)


# --- attachInterrupt (fingerprint) -----------------------------------------------------

def test_attach_interrupt_detected_with_mode():
    prog = _stub([
        (0x0100, [
            ("ldi", ["r24", "0x0C"]), ("sts", ["0x0069", "r24"]),  # EICRA: ISC11:10=11 RISING
            ("ldi", ["r24", "0x02"]), ("sts", ["0x003D", "r24"]),  # EIMSK: INT1
            ("ret", []),
        ]),
        (0x0300, [("reti", [])]),
    ], vectors=[("INT1", 0x0300)])
    evidence = _evidence(prog)
    attaches = _apis(evidence, "attachInterrupt")
    assert attaches and attaches[0]["interrupt"] == 1 and attaches[0]["mode"] == "RISING"
    assert attaches[0]["certainty"] == CERT_FINGERPRINT
    result = _emit(evidence)
    assert "attachInterrupt(" not in result.ino_code
    assert "TODO (attach)" in result.ino_code


# --- Негативные контроли ------------------------------------------------------------------

def test_timer_fixture_has_no_detector_generated_entries():
    """Существующая Timer2-фикстура (не tone/SPI/Wire/EEPROM) не должна
    порождать ни одного генерирующего вызова детекторов и ни одной библиотеки."""
    prog = build_ir_program(FIXTURE.read_text(encoding="utf-8"),
                            mcu_type="atmega328p", f_cpu=16_000_000)
    evidence = _evidence(prog, board_id="uno_r3")
    generated = {c["api"] for c in evidence.generating_api_calls()}
    assert not generated & {"SPI.begin", "SPI.transfer", "Wire.begin", "Wire.setClock",
                            "EEPROM.write", "EEPROM.read", "attachInterrupt"}
    assert evidence.libraries == []
    assert not [u for u in evidence.unsupported if u.get("detector")]


def test_register_detectors_silent_on_empty_program():
    prog = _stub([(0x0100, [("ret", [])])])
    evidence = _evidence(prog)
    assert evidence.libraries == []
    assert not [u for u in evidence.unsupported if u.get("detector")]


def test_pulsein_shiftout_are_not_invented_by_heuristics():
    """Честная граница каталога: pulseIn/shiftOut/shiftIn без компиляторных
    проб не детектируются; в evidence остаётся только общий unsupported."""
    prog = _stub([(0x0100, [
        ("ldi", ["r24", "0x08"]), ("cpi", ["r24", "0x08"]),
        ("ret", []),
    ])])
    evidence = _evidence(prog)
    apis = {c["api"] for c in evidence.api_calls}
    assert not apis & {"pulseIn", "shiftOut", "shiftIn"}
    blanket = [u for u in evidence.unsupported if u["what"] == "прочие внешние библиотеки"]
    assert blanket and "pulseIn" in blanket[0]["why"]


def test_render_shows_detector_fields():
    evidence = _evidence(_eeprom_write_prog())
    text = evidence.render_text()
    assert "EEPROM.write" in text and "addr=16" in text and "value=0xAB" in text
