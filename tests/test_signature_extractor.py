"""Автоматическое извлечение сигнатур: обобщение, слияние базы, ELF-источники."""
from __future__ import annotations

import json
import struct
from pathlib import Path
from types import SimpleNamespace

import pytest

from core.analysis.signature_extractor import (
    elf_code_sections,
    extract_from_elf,
    merge_rules_into_file,
    rule_from_instructions,
    rules_from_ir_program,
    rules_from_named_instructions,
)
from core.analysis.signatures import SignatureDatabase

FIXTURE = Path(__file__).parent / "fixtures" / "ir_timer_table.asm"


def _insn(mnemonic, operands=(), raw=()):
    return {"mnemonic": mnemonic, "operands": list(operands), "bytes": list(raw)}


def test_rule_generalizes_control_flow_and_absolute_addresses():
    insns = [
        _insn("push", ["r22"], [0x16, 0x92]),
        _insn("call", ["0x1234"], [0x0e, 0x94, 0x34, 0x12]),
        _insn("sts", ["0x00B0", "r24"], [0x80, 0x93, 0xB0, 0x00]),
        _insn("rjmp", [".+12"], [0x05, 0xC0]),
        _insn("pop", ["r22"], [0x16, 0x91]),
        _insn("ret", [], [0x08, 0x95]),
    ]
    rule = rule_from_instructions("my_worker", insns, source="sketch.ino.elf")
    assert rule is not None
    assert rule.name == "my_worker"
    assert rule.category == "custom"
    assert rule.mnemonic_seq == (
        "push r22", "call *", "sts <addr>, r24", "rjmp *", "pop r22", "ret",
    )
    # Байты переходов замаскированы, остальные — как в сборке.
    assert rule.pattern_hex.split()[:2] == ["16", "92"]
    assert rule.pattern_hex.split()[2:6] == ["??", "??", "??", "??"]


def test_extracted_rule_matches_variant_with_other_call_target():
    insns_a = [
        _insn("ldi", ["r24", "0x2A"], [0xaa, 0xe2]),
        _insn("call", ["0x0100"], [0x0e, 0x94, 0x00, 0x01]),
        _insn("swap", ["r24"], [0x84, 0x95]),
        _insn("ret", [], [0x08, 0x95]),
    ]
    rule = rule_from_instructions("magic", insns_a)
    assert rule is not None
    db = SignatureDatabase(rules=[rule])
    variant = [
        SimpleNamespace(mnemonic="ldi", operands=("r24", "0x2a")),
        SimpleNamespace(mnemonic="call", operands=("0x0777",)),
        SimpleNamespace(mnemonic="swap", operands=("r24",)),
        SimpleNamespace(mnemonic="ret", operands=()),
    ]
    match = db.match_function("0x40", variant)
    assert match is not None and match.rule.name == "magic"


def test_rule_from_instructions_rejects_junk():
    assert rule_from_instructions("tiny", [_insn("ret", [], [0x08, 0x95])]) is None
    erased = [_insn("sbc", ["r31", "r31"], [0xFF, 0xFF])] * 6
    assert rule_from_instructions("erased", erased) is None
    assert rule_from_instructions("nops", [_insn("nop", [], [0, 0])] * 5) is None


def test_rules_from_named_instructions_skips_non_library_names():
    body = [
        _insn("ldi", ["r24", "0x01"]),
        _insn("inc", ["r24"]),
        _insn("ret", []),
    ]
    report = rules_from_named_instructions({
        "main": body,
        "setup": body,
        "sub_00B6": body,
        "_ZN6Serial5beginEm": body,  # C++ mangled -> минимальным деманглером
        "real_helper": body,
    })
    assert [r.name for r in report.rules] == ["Serial__begin", "real_helper"]
    skipped = dict(report.skipped)
    assert set(skipped) == {"main", "setup", "sub_00B6"}


def test_rules_from_ir_program_fixture_roundtrip():
    from core.analysis.ir_program import build_ir_program

    prog = build_ir_program(
        FIXTURE.read_text(encoding="utf-8"), mcu_type="atmega328p", f_cpu=16_000_000)
    report = rules_from_ir_program(prog, {0xB6: "my_pick"}, source="fixture.asm")
    assert [r.name for r in report.rules] == ["my_pick"]
    db = SignatureDatabase(rules=report.rules)
    from core.analysis.signatures import matches_for_ir_program

    assert [m.rule.name for m in matches_for_ir_program(db, prog)] == ["my_pick"]


def test_merge_rules_into_file_dedup_and_variants(tmp_path):
    body_a = [_insn("ldi", ["r24", "0x01"]), _insn("inc", ["r24"]), _insn("ret", [])]
    body_b = [_insn("ldi", ["r24", "0x02"]), _insn("dec", ["r24"]), _insn("ret", [])]
    rule_a = rule_from_instructions("helper", body_a)
    rule_b = rule_from_instructions("helper", body_b)  # тот же name, другой вариант (-O)
    assert rule_a is not None and rule_b is not None

    target = tmp_path / "signatures_custom.json"
    first = merge_rules_into_file(target, [rule_a])
    assert (first.added, first.unchanged, first.total) == (1, 0, 1)
    again = merge_rules_into_file(target, [rule_a, rule_b])
    assert (again.added, again.unchanged, again.total) == (1, 1, 2)

    db = SignatureDatabase.from_json_file(target, include_builtin=False)
    assert {r.name for r in db.rules} == {"helper"}
    assert len(db.rules) == 2  # оба варианта сосуществуют


def test_merge_rules_into_file_refuses_corrupt_existing_file(tmp_path):
    target = tmp_path / "signatures_custom.json"
    target.write_text("{ ломаный json", encoding="utf-8")
    rule = rule_from_instructions(
        "helper", [_insn("inc", ["r24"]), _insn("inc", ["r24"]), _insn("ret", [])])
    assert rule is not None
    with pytest.raises(json.JSONDecodeError):
        merge_rules_into_file(target, [rule])
    assert target.read_text(encoding="utf-8") == "{ ломаный json"  # не затёрто


def _build_minimal_atmega_elf(*, text_addr: int, text: bytes, func_addr: int,
                              func_name: str = "my_pick", func_size: int = 8) -> bytes:
    """Минимальный ELF32 (EM_AVR=83): .text + .symtab/.strtab/.shstrtab."""
    names = [b"", b".text", b".symtab", b".strtab", b".shstrtab"]
    shstr = b""
    name_off = {}
    for n in names:
        name_off[n] = len(shstr)
        shstr += n + b"\x00"
    strtab = b"\x00" + func_name.encode() + b"\x00"
    symtab = struct.pack("<IIIBBH", 0, 0, 0, 0, 0, 0)
    symtab += struct.pack("<IIIBBH", 1, func_addr, func_size,
                          0x12, 0, 1)  # GLOBAL FUNC, секция .text

    ehsize = 52
    off_text = ehsize
    off_strtab = off_text + len(text)
    off_shstr = off_strtab + len(strtab)
    off_symtab = off_shstr + len(shstr)
    e_shoff = off_symtab + len(symtab)

    def sh(name, typ, flags, addr, off, size, link, info, align, entsize):
        return struct.pack("<IIIIIIIIII", name, typ, flags, addr, off, size,
                           link, info, align, entsize)

    sections = b"".join([
        sh(0, 0, 0, 0, 0, 0, 0, 0, 0, 0),
        sh(name_off[b".text"], 1, 0x6, text_addr, off_text, len(text), 0, 0, 2, 0),
        sh(name_off[b".symtab"], 2, 0, 0, off_symtab, len(symtab), 3, 1, 4, 16),
        sh(name_off[b".strtab"], 3, 0, 0, off_strtab, len(strtab), 0, 0, 1, 0),
        sh(name_off[b".shstrtab"], 3, 0, 0, off_shstr, len(shstr), 0, 0, 1, 0),
    ])
    e_ident = b"\x7fELF" + bytes([1, 1, 1, 0]) + bytes(8)
    header = e_ident + struct.pack(
        "<HHIIIIIHHHHHH", 2, 83, 1, 0, 0, e_shoff, 0, ehsize, 0, 0, 40, 5, 4)
    assert len(header) == ehsize
    return header + text + strtab + shstr + symtab + sections


def test_elf_code_sections_parses_synthetic_elf():
    code = bytes(range(16))
    data = _build_minimal_atmega_elf(text_addr=0, text=code, func_addr=0)
    sections = elf_code_sections(data)
    assert [(s.name, s.addr, s.data) for s in sections] == [(".text", 0, code)]


def test_extract_from_elf_with_fake_disassembler(tmp_path):
    code = bytes(32)
    elf = tmp_path / "sketch.ino.elf"
    elf.write_bytes(_build_minimal_atmega_elf(
        text_addr=0, text=code, func_addr=0xB6, func_size=14))

    def fake_disassembler(sections, mcu_type):
        assert sections and sections[0].name == ".text"
        return FIXTURE.read_text(encoding="utf-8")

    report = extract_from_elf(elf, mcu_type="atmega328p", disassembler=fake_disassembler)
    assert [r.name for r in report.rules] == ["my_pick"]
    assert report.rules[0].description.endswith("sketch.ino.elf")


def test_extract_from_elf_skips_sketch_entry_points(tmp_path):
    elf = tmp_path / "bare.elf"
    elf.write_bytes(_build_minimal_atmega_elf(
        text_addr=0, text=bytes(8), func_addr=0, func_name="main", func_size=8))
    # main отфильтровывается: сигнатуры из точек входа скетча не учатся.
    report = extract_from_elf(
        elf, disassembler=lambda sections, mcu: FIXTURE.read_text(encoding="utf-8"))
    assert report.rules == []
    assert any(name == "main" for name, _reason in report.skipped)


def test_custom_db_path_is_in_config_dir():
    from core.analysis.signature_extractor import CUSTOM_SIGNATURES_FILENAME, get_custom_signature_db_path
    from core.config_manager import get_default_config_dir

    path = get_custom_signature_db_path()
    assert path.name == CUSTOM_SIGNATURES_FILENAME
    assert path.parent == get_default_config_dir()


def test_worker_extract_signatures_current_writes_custom_db(tmp_path):
    """GUI-воркер: extract_signatures_current пишет базу и эмитит отчёт."""
    try:
        from PySide6.QtCore import QCoreApplication
    except ImportError as exc:
        pytest.skip(f"PySide6.QtCore недоступен: {exc}")
    _app = QCoreApplication.instance() or QCoreApplication([])

    from gui.pipeline_worker import PipelineWorker

    target = tmp_path / "signatures_custom.json"
    out: dict = {}
    errors: list[str] = []
    worker = PipelineWorker(
        "extract_signatures_current",
        raw_asm=FIXTURE.read_text(encoding="utf-8"),
        mcu_type="atmega328p", f_cpu=16_000_000, arch="avr",
        names_by_addr={0xB6: "my_pick"},
        source="тест-воркер",
        target_path=str(target),
    )
    worker.result_ready.connect(lambda d: out.update(d))
    worker.error.connect(lambda e: errors.append(str(e)))
    worker.run()  # синхронно: run() — слот воркер-потока

    assert errors == []
    assert out["type"] == "extract_signatures"
    res = out["result"]
    assert res["added"] == 1 and res["rules_count"] == 1 and res["total"] == 1
    assert res["rule_names"] == ["my_pick"]
    db = SignatureDatabase.from_json_file(target, include_builtin=False)
    assert [r.name for r in db.rules] == ["my_pick"]


def test_demangle_simple_for_arduino_cpp_names():
    from core.analysis.signature_extractor import demangle_simple

    assert demangle_simple("_ZN14HardwareSerial5beginEm") == "HardwareSerial::begin"
    assert demangle_simple("_ZN5Print5printEi") == "Print::print"
    assert demangle_simple("_ZNK6String5c_strEv") == "String::c_str"
    assert demangle_simple("_ZN6StringC1EPKc") == "String::String"
    assert demangle_simple("_ZN6StringD1Ev") == "String::~String"
    assert demangle_simple("_Z5delaym") == "delay"
    assert demangle_simple("_ZN9TemplatesI6StringE3fooEv") == "Templates::foo"
    assert demangle_simple("_ZSt4cout") is None
    assert demangle_simple("plain_c_func") is None


def test_mangled_method_becomes_sanitized_rule_name():
    body = [
        {"mnemonic": "ldi", "operands": ["r24", "0x01"], "bytes": [0, 0xE0]},
        {"mnemonic": "inc", "operands": ["r24"], "bytes": [0x0C, 0x95]},
        {"mnemonic": "ret", "operands": [], "bytes": [0x08, 0x95]},
    ]
    report = rules_from_named_instructions(
        {"_ZN14HardwareSerial5beginEm": body, "_ZSt4cout": body})
    assert [r.name for r in report.rules] == ["HardwareSerial__begin"]
    assert [name for name, _reason in report.skipped] == ["_ZSt4cout"]
