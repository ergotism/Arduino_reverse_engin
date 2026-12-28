"""Пробный инструмент каталога API (tools/build_arduino_api_catalog.py, план §7.1).

Проверяется механика без настоящего тулчейна: парсинг avr-nm/objdump,
переупаковка в псевдо-дамп проекта, отпечатки через firmware_diff,
группировка устойчивости между платами и честный отказ без arduino-cli.
Синтетический objdump здесь — только фикстура парсера, не «проба» прошивок:
настоящие отпечатки снимаются в CI закреплённым тулчейном.
"""
import importlib.util
from pathlib import Path

import pytest

TOOL_PATH = Path(__file__).resolve().parent.parent / "tools" / "build_arduino_api_catalog.py"
_spec = importlib.util.spec_from_file_location("build_arduino_api_catalog", TOOL_PATH)
catalog_tool = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(catalog_tool)

NM_OUTPUT = """\
00000100 00000022 T pulseIn
00000122 00000040 T pulseInLong
00000162 00000018 T shiftOut
0000017a 00000010 t local_helper
0000018a 00000004 T tiny
0000018a 00000004 T tiny
"""

OBJDUMP_OUTPUT = """\

00000100 <pulseIn>:
 100:\tldi\tr24, 0x07
 102:\tcall\t0x122 <pulseInLong>
 106:\tret

00000122 <pulseInLong>:
 122:\tpush\tr17
 124:\tldi\tr24, 0x01
 126:\tpop\tr17
 128:\tret
"""


def _insns_in(symbol, symbols, output=OBJDUMP_OUTPUT):
    start, size = symbols[symbol]
    return [i for i in catalog_tool.parse_objdump_insns(output) if start <= i[0] < start + size]


def test_parse_nm_symbols_drops_duplicates_and_small():
    symbols = catalog_tool.parse_nm_symbols(NM_OUTPUT)
    assert symbols["pulseIn"] == (0x0100, 0x22)
    assert symbols["pulseInLong"] == (0x0122, 0x40)
    assert "tiny" not in symbols  # дубликат имени неоднозначен + размер < порога


def test_parse_objdump_insns_strips_bytes_and_annotations():
    insns = catalog_tool.parse_objdump_insns(OBJDUMP_OUTPUT)
    assert insns[0] == (0x0100, "ldi", "r24, 0x07")
    assert (0x0102, "call", "0x122") in insns  # аннотация <pulseInLong> срезана
    assert all(mnemonic for _, mnemonic, _ in insns)


def test_fingerprint_is_address_independent():
    symbols = catalog_tool.parse_nm_symbols(NM_OUTPUT)
    first = catalog_tool.fingerprint_symbol("pulseInLong", _insns_in("pulseInLong", symbols))
    assert first and first["insn_count"] == 4

    shifted = OBJDUMP_OUTPUT.replace("00000122 <pulseInLong>", "00000222 <pulseInLong>")
    shifted = shifted.replace(" 122:", " 222:").replace(" 124:", " 224:") \
                     .replace(" 126:", " 226:").replace(" 128:", " 228:")
    symbols2 = {"pulseInLong": (0x0222, 0x40)}
    insns2 = [i for i in catalog_tool.parse_objdump_insns(shifted) if 0x0222 <= i[0] < 0x0262]
    second = catalog_tool.fingerprint_symbol("pulseInLong", insns2)
    assert second["fingerprint"] == first["fingerprint"]
    assert second["tokens"] == first["tokens"]

    changed = [i if i[1] != "ldi" else (i[0], "ldi", "r24, 0x02") for i in insns2]
    third = catalog_tool.fingerprint_symbol("pulseInLong", changed)
    assert third["fingerprint"] != first["fingerprint"]


def test_stability_check_groups_by_api_and_symbol():
    entries = [
        {"api": "shiftOut", "symbol": "shiftOut", "fqbn": "arduino:avr:uno",
         "fingerprint": "aaa", "tokens": ["ldi r24,0x1"]},
        {"api": "shiftOut", "symbol": "shiftOut", "fqbn": "arduino:avr:mega:cpu=atmega2560",
         "fingerprint": "aaa", "tokens": ["ldi r24,0x1"]},
        {"api": "pulseIn", "symbol": "pulseIn", "fqbn": "arduino:avr:uno",
         "fingerprint": "bbb", "tokens": ["ret"]},
        {"api": "pulseIn", "symbol": "pulseIn", "fqbn": "arduino:avr:mega:cpu=atmega2560",
         "fingerprint": "ccc", "tokens": ["ret", "nop"]},
    ]
    report = catalog_tool.check_catalog_stability(entries)
    assert report["groups"]["shiftOut:shiftOut"]["stable"] is True
    assert report["groups"]["pulseIn:pulseIn"]["stable"] is False  # отпечатки разошлись
    assert report["stable"] is False  # общий итог — неустойчив, показывать честно


def test_cli_without_arduino_cli_is_honest_exit_2(tmp_path):
    code = catalog_tool.main(["--arduino-cli", str(tmp_path / "absent"),
                              "--output", str(tmp_path / "catalog.json")])
    assert code == 2
    assert not (tmp_path / "catalog.json").exists()


def test_cli_check_mode_reads_catalog(tmp_path):
    catalog = {"entries": [
        {"api": "shiftIn", "symbol": "shiftIn", "fqbn": "arduino:avr:uno",
         "fingerprint": "ddd", "tokens": ["ret"]},
        {"api": "shiftIn", "symbol": "shiftIn", "fqbn": "arduino:avr:mega:cpu=atmega2560",
         "fingerprint": "ddd", "tokens": ["ret"]},
    ]}
    path = tmp_path / "catalog.json"
    path.write_text(__import__("json").dumps(catalog), encoding="utf-8")
    assert catalog_tool.main(["--check", str(path)]) == 0


READELF_OUTPUT = """\
Symbol table '.symtab' contains 4 entries:
   Num:    Value  Size Type    Bind   Vis      Ndx Name
     1: 00000000     0 FILE    LOCAL  DEFAULT  ABS crt1.S
    42: 00000100    34 FUNC    GLOBAL DEFAULT    1 pulseIn
    43: 00000122    64 FUNC    GLOBAL DEFAULT    1 pulseInLong
    44: 00000162     8 FUNC    LOCAL  DEFAULT    1 tiny_helper
"""


def test_parse_readelf_symbols():
    symbols = catalog_tool.parse_readelf_symbols(READELF_OUTPUT)
    assert symbols["pulseIn"] == (0x0100, 34)
    assert symbols["pulseInLong"] == (0x0122, 64)
    assert symbols["tiny_helper"] == (0x0162, 8)
    assert "crt1.S" not in symbols  # FILE-строки не попадают


NM_PLAIN_OUTPUT = """\
00000100 T pulseIn
00000122 T pulseInLong
00000162 T shiftOut
00000100 T pulseIn
"""


def test_parse_nm_plain_finds_all_and_drops_duplicates():
    starts = catalog_tool.parse_nm_plain(NM_PLAIN_OUTPUT)
    assert starts["pulseInLong"] == 0x0122
    assert starts["shiftOut"] == 0x0162
    assert "pulseIn" not in starts  # дубликат имени неоднозначен — выброшен


def test_probe_sketches_cover_plan_apis():
    for api in ("pulseIn", "pulseInLong", "shiftOut", "shiftIn", "SoftwareSerial", "__empty__"):
        assert api in catalog_tool.PROBE_SKETCHES
    # Вызовы — через volatile-указатели: ядро собирается с -flto, иначе
    # малые функции инлайнятся в loop() и символа в ELF нет (доказано CI).
    assert "pulse_in_fn(7, HIGH, 1000000UL)" in catalog_tool.PROBE_SKETCHES["pulseIn"]["source"]
    assert "shift_out_fn(8, 9, MSBFIRST, 0xA5)" in catalog_tool.PROBE_SKETCHES["shiftOut"]["source"]
    assert "ss.*begin_fn" in catalog_tool.PROBE_SKETCHES["SoftwareSerial"]["source"]
    assert catalog_tool.PROBE_SKETCHES["SoftwareSerial"]["symbol_substring"] == "SoftwareSerial"
