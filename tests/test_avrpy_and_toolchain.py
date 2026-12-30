"""Регрессии разбора AVR без внешних утилит и поиска avr-objdump.

Контекст: на машине пользователя есть avr-objdump, но приложение его не
находило (glob-раскладка Arduino15 не матчилась, а `check_tools` требовал
полный тулчейн), авто-выбор уходил в rizin с битым AVR-свипом — листинг
получался сдвинутым на байт, IR и графы пустыми. Здесь: встроенный
декодер avrpy, фикс паттернов Arduino15 и релаксация check_tools.
"""

from __future__ import annotations

import os
import re
import struct
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from core.backends._avr_disasm import decode_avr_word, disassemble_avr_segment


def _dec(hexbytes: str, pc: int = 0):
    b = bytes(int(x, 16) for x in hexbytes.split())
    w0 = b[0] | (b[1] << 8) if len(b) >= 2 else 0
    w1 = (b[2] | (b[3] << 8)) if len(b) >= 4 else None
    return decode_avr_word(w0, w1, pc)


def test_avr_decoder_user_vectors_and_spot_encodings():
    # Векторы из реального дампа пользователя: байтовые адреса целей.
    assert _dec("0c 94 6f 01") == ("jmp", "0x2de", 4)
    assert _dec("0c 94 a0 01") == ("jmp", "0x340", 4)
    assert _dec("0e 94 34 12") == ("call", "0x2468", 4)
    assert _dec("00 91 00 01") == ("lds", "r16, 0x100", 4)
    assert _dec("00 93 00 01") == ("sts", "0x100, r16", 4)
    assert _dec("00 00") == ("nop", "", 2)
    assert _dec("08 95") == ("ret", "", 2)
    assert _dec("18 95") == ("reti", "", 2)
    assert _dec("ff ff") == ("invalid", "", 2)
    # Относительные переходы — абсолютные байтовые цели.
    assert _dec("fe cf", pc=0x100) == ("rjmp", "0xfe", 2)
    assert _dec("e1 f0", pc=0x100)[0] == "breq"
    # Усечённый хвост 32-битной инструкции не ломает свип.
    assert _dec("0c 94") == ("invalid", "", 2)


def test_avr_decoder_matches_objdump_fixture_mnemonics():
    """Оракул: байты фикстуры (вывод objdump-бэкенда) декодируются в те же
    мнемоники; допускаются только alias-пары GNU/rizin (clr~eor, ser~ldi...)."""
    txt = (ROOT / "tests" / "fixtures" / "ir_timer_table.asm").read_text(encoding="utf-8")
    line_re = re.compile(r"^\s*([A-Za-z_.][\w.]*)\s*(.*?)\s*;\s*0x([0-9A-Fa-f]+):\s*([0-9a-fA-F ]+?)\s*(?:;|$)")
    alias = {"clr": "eor", "ser": "ldi", "lsl": "add", "tst": "and", "rol": "adc"}
    checked = mismatched = 0
    for line in txt.splitlines():
        m = line_re.match(line)
        if not m:
            continue
        mnem_f, _ops, addr_s, bytes_s = m.groups()
        if mnem_f in (".byte", ".word"):
            continue
        bs = bytes_s.split()
        if not bs or len(bs) % 2:
            continue
        got_mnem, _got_ops, got_size = _dec(" ".join(bs), pc=int(addr_s, 16))
        checked += 1
        if alias.get(got_mnem, got_mnem) != mnem_f or got_size != len(bs):
            mismatched += 1
    assert checked > 50
    assert mismatched == 0


def _user_like_flash() -> bytes:
    def jmp(t: int) -> bytes:
        k = t // 2
        return bytes([0x0C, 0x94, k & 0xFF, (k >> 8) & 0xFF])

    flash = bytearray(0x400)
    flash[0:4] = jmp(0x2DE)
    for i in range(1, 14):
        flash[i * 4:(i + 1) * 4] = jmp(0x340)
    flash[0x2DE:0x2E0] = bytes([0x01, 0xE0])                      # ldi r16, 1
    flash[0x2E0:0x2E4] = bytes([0x0E, 0x94, 0xC0, 0x01])          # call 0x380
    flash[0x2E4:0x2E6] = bytes([0x00, 0xC0])                      # rjmp .+0
    flash[0x2E6:0x2E8] = bytes([0x08, 0x95])                      # ret
    flash[0x340:0x342] = bytes([0x18, 0x95])                      # reti
    flash[0x380:0x382] = bytes([0x08, 0x95])                      # sub: ret
    flash[0x100:0x110] = b"\x00D\x00:\x00\\\x00p\x00r\x00o\x00g"     # данные в свипе
    return bytes(flash)


def test_avrpy_backend_bin_listing_feeds_ir_program(tmp_path):
    from core.analysis.ir_program import build_ir_program
    from core.backends.avrpy_backend import AvrPyBackend

    fw = tmp_path / "fw.bin"
    fw.write_bytes(_user_like_flash())
    result = AvrPyBackend().disassemble(fw, mcu_type="atmega2560")
    asm = result["asm_text"]
    assert "jmp 0x2de" in asm and "jmp 0x340" in asm
    # Все адреса инструкций чётные: свип не теряет выравнивание на данных.
    for line in asm.splitlines():
        m = re.search(r";\s*0x([0-9A-Fa-f]+):", line)
        if m and line.strip() and not line.strip().startswith(";"):
            assert int(m.group(1), 16) % 2 == 0, line
    prog = build_ir_program(asm, mcu_type="atmega2560", f_cpu=16_000_000)
    assert prog.reset_address == 0x2DE
    assert len(prog.functions) >= 2
    assert 0x340 in {v.handler for v in prog.vectors if v.handler is not None}
    assert not any("не является инструкцией" in p for p in prog.problems)


def _minimal_user_elf(flash: bytes) -> bytes:
    shstr = b"\x00.text\x00.data\x00.shstrtab\x00"
    sections = [(".text", 1, 0x2, 0, flash), (".data", 1, 0x3, 0x800100, b"\x01\x02\x03\x04"),
                (".shstrtab", 3, 0, 0, shstr)]
    ehsize = 52
    off = ehsize
    offsets = []
    for _n, _t, _f, _a, payload in sections:
        offsets.append(off)
        off += len(payload)
    shoff = off
    hdr = bytearray(ehsize)
    hdr[0:4] = b"\x7fELF"
    hdr[4], hdr[5], hdr[6] = 1, 1, 1
    struct.pack_into("<HHI", hdr, 16, 2, 83, 1)
    struct.pack_into("<III", hdr, 24, 0x2DE, 0, shoff)
    struct.pack_into("<IHHHHHH", hdr, 36, 0, ehsize, 32, 0, 40, len(sections) + 1, len(sections))
    body = bytearray(hdr)
    for (_n, _t, _f, _a, payload), o in zip(sections, offsets):
        assert len(body) == o
        body += payload

    def sh(name, typ, flags, addr, o, size):
        return struct.pack("<IIIIIIIIII", name, typ, flags, addr, o, size, 0, 0, 1, 0)

    body += sh(0, 0, 0, 0, 0, 0)
    for (name, typ, flags, addr, payload), o in zip(sections, offsets):
        body += sh(shstr.index(name.encode()), typ, flags, addr, o, len(payload))
    return bytes(body)


def test_avrpy_backend_elf_sections(tmp_path):
    from core.backends.avrpy_backend import AvrPyBackend, _elf_segments

    elf = tmp_path / "fw.elf"
    elf.write_bytes(_minimal_user_elf(_user_like_flash()))
    segs = _elf_segments(elf.read_bytes())
    assert [n for n, _a, _r in segs] == [".text"]  # .data (0x800100) исключена
    result = AvrPyBackend().disassemble(elf, mcu_type="atmega2560")
    assert "jmp 0x2de" in result["asm_text"]


def test_arduino15_avr_gcc_layout_is_discovered(tmp_path, monkeypatch):
    """Реальная раскладка Boards Manager: packages/arduino/tools/avr-gcc/
    <версия>/avr/bin — раньше glob её не матчил, objdump был «невидим»."""
    from core.toolchain_finder import ToolchainFinder

    a15 = tmp_path / "Arduino15"
    bindir = a15 / "packages" / "arduino" / "tools" / "avr-gcc" / "7.3.0-atmel3.6.1-arduino7" / "avr" / "bin"
    bindir.mkdir(parents=True)
    for name in ("avr-objdump", "avr-gcc", "avr-as", "avr-objcopy"):
        for fname in (name, name + ".exe"):
            p = bindir / fname
            p.write_text("x")
            if os.name != "nt":
                p.chmod(0o755)
    monkeypatch.setenv("ARDUINO_DIRECTORIES_DATA", str(a15))
    monkeypatch.setattr("core.toolchain_finder.shutil.which", lambda _n: None)
    ToolchainFinder.clear_cache()
    try:
        paths = ToolchainFinder.find_all_tools()
        assert paths.avr_objdump is not None
        assert str(paths.avr_objdump).endswith(os.path.join("avr", "bin", paths.avr_objdump.name))
        assert paths.avr_gcc is not None
    finally:
        ToolchainFinder.clear_cache()


def test_avr_check_tools_needs_only_objdump_for_disassembly():
    from core.backends.avr_backend import AVRBackend
    from core.toolchain_finder import ToolchainPaths

    backend = AVRBackend(toolchain=ToolchainPaths(avr_objdump=Path("/x/avr-objdump")))
    ok, missing = backend.check_tools()
    assert ok is True
    assert "avr-as" in missing and "avr-objcopy" in missing


def test_avrpy_registered_before_rizin():
    from core.backends.registry import build_default_backend_registry
    from core.mcu_profiles import get_mcu_profile

    pref = get_mcu_profile("atmega2560")["preferred_backends"]
    assert pref.index("avrpy") < pref.index("rizin")
    backend, ok, _missing = build_default_backend_registry().select_for_mcu(
        "atmega2560", preferred="avrpy"
    )
    assert backend.backend_id == "avrpy" and ok


def test_rizin_avr_sweep_intact_validation():
    from core.backends.rizin_backend import _avr_sweep_intact

    raw = _user_like_flash()
    good = [(a, h, m, o) for a, h, m, o in disassemble_avr_segment(raw[:0x60], 0)]
    assert _avr_sweep_intact(good, 0, raw[:0x60])
    # Имитация битого свипа rizin: шаг 3 байта на jmp, далее нечётные адреса.
    broken = [(0x00, "0c 94 6f 01", "jmp", "0x2de"), (0x05, "01 0c", "invalid", "")]
    assert not _avr_sweep_intact(broken, 0, raw)
    # Пустой свип вакууменно непрерывен (покрытие проверяется отдельно).
    assert _avr_sweep_intact([], 0, raw[:0x60])
