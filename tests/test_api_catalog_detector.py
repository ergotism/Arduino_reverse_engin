"""Каталогный детектор (компиляторный каталог API): pulseIn/pulseInLong/shiftOut/
shiftIn/SoftwareSerial — только по компиляторным отпечаткам.

Каталог в тестах синтетический: дайджесты строятся тем же нормализатором
(firmware_diff._norm_asm_insn), что и настоящие пробы; тестируется логика
матчинга (exact -> fingerprint, Jaccard -> hint), доказательство аргументов
вызова по ABI-регистрам и честные отказы. Негативные контроли: Timer2-фикстура
и отсутствие каталога.
"""
import hashlib
from pathlib import Path
from types import SimpleNamespace

from core.analysis.arduino_emitter import emit_sketch
from core.analysis.arduino_evidence import (
    CERT_FINGERPRINT, CERT_HINT, build_evidence,
)
from core.analysis.firmware_diff import _norm_asm_insn
from core.analysis.ir_program import build_ir_program

FIXTURE = Path(__file__).parent / "fixtures" / "ir_timer_table.asm"


def _stub(specs, vectors=(), mcu="atmega328p", f_cpu=16_000_000):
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
            entry=entry, name=f"sub_{entry:04X}", addresses=addresses,
            is_reset=False, is_isr=False, callees=set(), callers=set(),
            indirect={}, tail_calls={})
    vector_objs = [SimpleNamespace(number=i, name=name, address=0, handler=handler)
                   for i, (name, handler) in enumerate(vectors)]
    return SimpleNamespace(mcu_type=mcu, f_cpu=f_cpu, reset_address=0,
                           functions=functions, vectors=vector_objs,
                           records=records, flash={}, problems=[])


def _digest(tokens):
    return hashlib.sha256(
        "\n".join(tokens).encode("ascii", errors="replace")).hexdigest()[:20]


def _entry(api, symbol, seq, mutate=False):
    tokens = [_norm_asm_insn(m, ", ".join(ops)) for m, ops in seq]
    catalog_tokens = list(tokens)
    if mutate:
        catalog_tokens[5] = "nop" if catalog_tokens[5] != "nop" else "clr r0"
    return {"api": api, "symbol": symbol, "fqbn": "arduino:avr:uno",
            "fingerprint": _digest(catalog_tokens), "tokens": catalog_tokens,
            "insn_count": len(catalog_tokens)}


def _catalog(*entries):
    return {"schema": 1, "core_version": "1.8.8", "entries": list(entries)}


def _evidence(prog, catalog):
    return build_evidence(prog, "", mcu_type=prog.mcu_type, f_cpu=prog.f_cpu,
                          probe_catalog=catalog)


def _apis(evidence, name):
    return [c for c in evidence.api_calls if c["api"] == name]


def _emit(evidence):
    evidence.arduino_core = {"present": True, "confidence": 0.9}
    return emit_sketch(evidence, project_name="demo").ino_code


SHIFT_OUT_SEQ = [
    ("push", ["r16"]), ("push", ["r17"]), ("ldi", ["r16", "0x08"]),
    ("mov", ["r17", "r18"]), ("cpi", ["r16", "0x00"]), ("breq", ["0x0214"]),
    ("lds", ["r24", "0x0025"]), ("andi", ["r17", "0x01"]), ("clr", ["r18"]),
    ("rjmp", ["0x0214"]), ("dec", ["r16"]), ("brne", ["0x0208"]),
    ("pop", ["r17"]), ("pop", ["r16"]), ("ret", []),
]

PULSE_IN_SEQ = [
    ("push", ["r16"]), ("push", ["r17"]), ("push", ["r28"]), ("push", ["r29"]),
    ("mov", ["r16", "r24"]), ("mov", ["r17", "r22"]), ("clr", ["r28"]),
    ("clr", ["r29"]), ("call", ["0x0400"]), ("pop", ["r29"]),
    ("pop", ["r28"]), ("pop", ["r17"]), ("pop", ["r16"]), ("ret", []),
]

COUNT_PULSE_SEQ = [
    ("push", ["r12"]), ("push", ["r13"]), ("push", ["r14"]), ("push", ["r15"]),
    ("movw", ["r30", "r24"]), ("lds", ["r25", "0x0101"]), ("and", ["r25", "r22"]),
    ("cp", ["r25", "r20"]), ("breq", ["0x0418"]), ("subi", ["r16", "0x01"]),
    ("sbc", ["r17", "r1"]), ("sbc", ["r18", "r1"]), ("sbc", ["r19", "r1"]),
    ("pop", ["r15"]), ("pop", ["r14"]), ("pop", ["r13"]), ("pop", ["r12"]),
    ("ret", []),
]

SOFTWARE_SERIAL_WRITE_SEQ = [
    ("push", ["r16"]), ("push", ["r17"]), ("ldi", ["r16", "0x00"]),
    ("mov", ["r17", "r24"]), ("sts", ["0x0102", "r17"]), ("ldi", ["r16", "0x01"]),
    ("sts", ["0x0100", "r16"]), ("pop", ["r17"]), ("pop", ["r16"]), ("ret", []),
]

PULSE_IN_LONG_SEQ = [
    ("push", ["r16"]), ("push", ["r17"]), ("push", ["r28"]), ("push", ["r29"]),
    ("mov", ["r16", "r24"]), ("mov", ["r17", "r22"]), ("clr", ["r20"]),
    ("clr", ["r21"]), ("call", ["0x0600"]), ("mov", ["r24", "r20"]),
    ("mov", ["r25", "r21"]), ("call", ["0x0600"]), ("cpi", ["r16", "0x07"]),
    ("brlo", ["0x0320"]), ("pop", ["r29"]), ("pop", ["r28"]),
    ("pop", ["r17"]), ("pop", ["r16"]), ("ret", []),
]


def _loop_calling(target, arg_insns):
    return [(0x0100, arg_insns + [("call", [f"0x{target:04X}"]), ("ret", [])])]


# --- shiftOut: точный отпечаток + доказанные аргументы -------------------------

def test_shiftout_exact_match_generates_proven_call():
    prog = _stub(_loop_calling(0x0200, [
        ("ldi", ["r24", "0x08"]), ("ldi", ["r22", "0x09"]),
        ("ldi", ["r20", "0x01"]), ("ldi", ["r18", "0xA5"]),
    ]) + [(0x0200, SHIFT_OUT_SEQ)])
    evidence = _evidence(prog, _catalog(_entry("shiftOut", "shiftOut", SHIFT_OUT_SEQ)))
    calls = _apis(evidence, "shiftOut")
    assert len(calls) == 1
    assert calls[0]["certainty"] == CERT_FINGERPRINT
    assert calls[0]["data_pin"] == 8 and calls[0]["clock_pin"] == 9
    assert calls[0]["bit_order"] == "MSBFIRST" and calls[0]["value"] == 0xA5
    assert "shiftOut(8, 9, MSBFIRST, 0xA5)" in _emit(evidence)


def test_shiftout_without_proven_args_does_not_generate():
    prog = _stub(_loop_calling(0x0200, [
        ("ldi", ["r24", "0x08"]),
    ]) + [(0x0200, SHIFT_OUT_SEQ)])
    evidence = _evidence(prog, _catalog(_entry("shiftOut", "shiftOut", SHIFT_OUT_SEQ)))
    calls = _apis(evidence, "shiftOut")
    assert calls and all("data_pin" not in c for c in calls)
    assert "shiftOut(8" not in _emit(evidence)
    assert any(u.get("what") == "shiftOut" for u in evidence.unsupported)


# --- pulseIn: обёртка/движок, ABI-таймаут --------------------------------------

def _pulse_program(loop_insns):
    catalog = _catalog(
        _entry("pulseIn", "pulseIn", PULSE_IN_SEQ),
        _entry("pulseIn", "countPulseASM", COUNT_PULSE_SEQ),
    )
    prog = _stub(_loop_calling(0x0300, loop_insns)
                 + [(0x0300, PULSE_IN_SEQ), (0x0400, COUNT_PULSE_SEQ)])
    return prog, catalog


def test_pulsein_proven_timeout_generates_three_arg_call():
    # 500000 = 0x07A120 -> r18=0x20, r19=0xA1, r20=0x07, r21=0x00 (ABI §7.1)
    prog, catalog = _pulse_program([
        ("ldi", ["r24", "0x07"]), ("ldi", ["r22", "0x01"]),
        ("ldi", ["r18", "0x20"]), ("ldi", ["r19", "0xA1"]),
        ("ldi", ["r20", "0x07"]), ("ldi", ["r21", "0x00"]),
    ])
    evidence = _evidence(prog, catalog)
    calls = [c for c in _apis(evidence, "pulseIn") if "pin" in c]
    assert len(calls) == 1
    assert calls[0]["timeout"] == 500000
    assert "pulseIn(7, HIGH, 500000)" in _emit(evidence)


def test_pulsein_default_timeout_renders_two_args():
    # 1000000 = 0x0F4240 -> r18=0x40, r19=0x42, r20=0x0F, r21=0x00
    prog, catalog = _pulse_program([
        ("ldi", ["r24", "0x07"]), ("ldi", ["r22", "0x01"]),
        ("ldi", ["r18", "0x40"]), ("ldi", ["r19", "0x42"]),
        ("ldi", ["r20", "0x0F"]), ("ldi", ["r21", "0x00"]),
    ])
    evidence = _evidence(prog, catalog)
    assert "pulseIn(7, HIGH)" in _emit(evidence)
    assert "pulseIn(7, HIGH," not in _emit(evidence)


def test_pulsein_unproven_timeout_generates_no_call():
    prog, catalog = _pulse_program([
        ("ldi", ["r24", "0x07"]), ("ldi", ["r22", "0x01"]),
    ])
    evidence = _evidence(prog, catalog)
    assert _apis(evidence, "pulseIn")  # присутствие по отпечаткам есть
    assert "pulseIn(7" not in _emit(evidence)
    assert any(u.get("what") == "pulseIn" and u.get("detector") == "probe_catalog"
               for u in evidence.unsupported)


def test_pulsein_engine_only_match_is_fingerprint_presence():
    # Обёртка в каталоге отсутствует: есть только countPulseASM.
    catalog = _catalog(_entry("pulseIn", "countPulseASM", COUNT_PULSE_SEQ))
    prog = _stub(_loop_calling(0x0300, [
        ("ldi", ["r24", "0x07"]), ("ldi", ["r22", "0x01"]),
        ("ldi", ["r18", "0x40"]), ("ldi", ["r19", "0x42"]),
        ("ldi", ["r20", "0x0F"]), ("ldi", ["r21", "0x00"]),
    ]) + [(0x0300, PULSE_IN_SEQ), (0x0400, COUNT_PULSE_SEQ)])
    evidence = _evidence(prog, catalog)
    calls = _apis(evidence, "pulseIn")
    assert len(calls) == 1 and calls[0]["certainty"] == CERT_FINGERPRINT
    assert "pin" not in calls[0]
    assert "pulseIn(7" not in _emit(evidence)


# --- hint: близость без точности ------------------------------------------------

def test_near_match_is_hint_and_never_generates():
    entry = _entry("pulseInLong", "pulseInLong", PULSE_IN_LONG_SEQ, mutate=True)
    catalog = _catalog(entry)
    prog = _stub(_loop_calling(0x0300, [
        ("ldi", ["r24", "0x07"]), ("ldi", ["r22", "0x00"]),
        ("ldi", ["r18", "0x20"]), ("ldi", ["r19", "0xA1"]),
        ("ldi", ["r20", "0x07"]), ("ldi", ["r21", "0x00"]),
    ]) + [(0x0300, PULSE_IN_LONG_SEQ)])
    evidence = _evidence(prog, catalog)
    calls = _apis(evidence, "pulseInLong")
    assert len(calls) == 1 and calls[0]["certainty"] == CERT_HINT
    assert calls[0]["jaccard"] >= 0.80
    assert "pulseInLong(" not in _emit(evidence)


# --- SoftwareSerial: библиотека без выдуманного объекта -------------------------

def test_softwareserial_library_without_invented_object():
    catalog = _catalog(_entry("SoftwareSerial", "_ZN14SoftwareSerial5writeEh",
                              SOFTWARE_SERIAL_WRITE_SEQ))
    prog = _stub(_loop_calling(0x0500, [("ldi", ["r24", "0x41"])])
                 + [(0x0500, SOFTWARE_SERIAL_WRITE_SEQ)])
    evidence = _evidence(prog, catalog)
    assert any(lib.get("name") == "SoftwareSerial"
               and lib.get("certainty") == CERT_FINGERPRINT
               for lib in evidence.libraries)
    code = _emit(evidence)
    assert "#include <SoftwareSerial.h>" in code
    assert "SoftwareSerial ss" not in code
    assert any(u.get("what") == "SoftwareSerial" for u in evidence.unsupported)


# --- Негативные контроли ---------------------------------------------------------

def test_no_catalog_means_no_catalog_detection():
    prog = _stub(_loop_calling(0x0200, [
        ("ldi", ["r24", "0x08"]), ("ldi", ["r22", "0x09"]),
        ("ldi", ["r20", "0x01"]), ("ldi", ["r18", "0xA5"]),
    ]) + [(0x0200, SHIFT_OUT_SEQ)])
    for catalog in ({}, False, {"schema": 1, "entries": []}):
        evidence = _evidence(prog, catalog)
        assert not _apis(evidence, "shiftOut")
        assert not [u for u in evidence.unsupported if u.get("detector") == "probe_catalog"]


def test_timer_fixture_silent_with_real_catalog_shape():
    catalog = _catalog(
        _entry("shiftOut", "shiftOut", SHIFT_OUT_SEQ),
        _entry("pulseIn", "countPulseASM", COUNT_PULSE_SEQ),
        _entry("pulseInLong", "pulseInLong", PULSE_IN_LONG_SEQ),
    )
    prog = build_ir_program(FIXTURE.read_text(encoding="utf-8"),
                            mcu_type="atmega328p", f_cpu=16_000_000)
    evidence = _evidence(prog, catalog)
    assert not [c for c in evidence.api_calls
                if str(c.get("pattern_id", "")).startswith("probe_catalog")]
    generated = {c["api"] for c in evidence.generating_api_calls()}
    assert not generated & {"pulseIn", "pulseInLong", "shiftOut", "shiftIn"}
    assert not [lib for lib in evidence.libraries if lib.get("name") == "SoftwareSerial"]


def test_init_signature_matches_real_wiring_order():
    """init(): TCCR0A/B пишутся в начале, sei() — последним. Старый паттерн
    требовал sei перед out и никогда не матчился."""
    from types import SimpleNamespace

    from core.analysis.signatures import get_default_signature_db

    seq = [("ldi", "r24,0x41"), ("out", "0x24, r24"), ("ldi", "r24,0x03"),
           ("out", "0x25, r24"), ("ldi", "r24,0x06"), ("sts", "0x006E, r24"),
           ("ldi", "r24,0x04"), ("out", "0x44, r24"), ("ldi", "r24,0x07"),
           ("sts", "0x006A, r24"), ("ldi", "r24,0x01"), ("sts", "0x006F, r24"),
           ("sei", ""), ("nop", ""), ("nop", "")]
    insns = [SimpleNamespace(mnemonic=m,
                             operands=tuple(p.strip() for p in o.split(",") if p.strip()))
             for m, o in seq]
    match = get_default_signature_db().match_function("0x161C", insns)
    assert match is not None and match.rule.name == "arduino_init"


def test_mega_analog_ports_get_digital_pin_numbers():
    """PF0 = A0 = D54 на Mega: evidence не должен терять цифровой номер."""
    from core.analysis.arduino_evidence import _arduino_pin_number

    assert _arduino_pin_number("A0", mcu="atmega2560", port="F", bit=0) == 54
    assert _arduino_pin_number("A1", mcu="atmega2560", port="F", bit=1) == 55
    assert _arduino_pin_number("A5", mcu="atmega2560", port="K", bit=5) == 67
    assert _arduino_pin_number("A9", mcu="atmega2560", port="K", bit=7) == 69
    assert _arduino_pin_number("D13 / LED_BUILTIN") == 13
    assert _arduino_pin_number("A0", mcu="atmega328p", port="C", bit=0) is None


def test_native_main_calls_lifted_monolithic_body():
    """native.cpp: main вызывает перенесённое лифтером тело монолитного
    main, а не крутит пустой for(;;) с TODO («222»: логика не воспроизводилась)."""
    from core.analysis.arduino_emitter import emit_sketch
    from core.analysis.arduino_evidence import EvidenceBundle
    from core.analysis.ir_program import build_ir_program

    src = FIXTURE.read_text(encoding="utf-8")
    prog = build_ir_program(src, mcu_type="atmega328p", f_cpu=16_000_000)
    bundle = EvidenceBundle(mcu="atmega328p", f_cpu=16_000_000)
    result = emit_sketch(bundle, project_name="demo",
                         wrap_without_core=True, program=prog)
    native = result.native_code
    assert "fn_0x00C4();" in native
    assert "static void fn_0x00C4(void);" in native
    assert "основной цикл не восстановлен" not in native
    assert not any("native-лифтинг не выполнен" in p for p in result.problems)

    # Без программы — прежняя честная заглушка.
    bare = emit_sketch(bundle, project_name="demo", wrap_without_core=True)
    assert "основной цикл не восстановлен" in bare.native_code
