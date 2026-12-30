"""Собственный линейный AVR-дизассемблер (чистый Python, без внешних утилит).

Зачем: путь через rizin `pdj` для AVR на части машин даёт битый свип
(потеря выравнивания, `invalid` на каждой второй инструкции), а capstone
без AVR и avr-objdump могут отсутствовать. Размеры инструкций AVR
детерминированы (2 байта, `jmp`/`call`/`lds`/`sts` — 4), поэтому свип по
сырым байтам всегда остаётся выровненным, а текст инструкций формируется
по таблице кодировок в стиле GNU objdump (адреса переходов — байтовые
`0x...`, относительные переходы — абсолютные цели).

Таблица паттернов (маска/значение/размер) сверена с ISA AVR; порядок
записей важен: используется первое совпадение маски (как в декодерах
классических дизассемблеров).
"""

from __future__ import annotations

from typing import Callable, Dict, List, Optional, Tuple

# (mnemonic, cbits, mbits, opsize_bytes, formatter_key)
_TABLE: Tuple[Tuple[str, int, int, int, str], ...] = (
    ("adc", 0x1C00, 0xFC00, 2, "rdddddrrrr"),
    ("add", 0x0C00, 0xFC00, 2, "rdddddrrrr"),
    ("adiw", 0x9600, 0xFF00, 2, "KKddKKKK"),
    ("and", 0x2000, 0xFC00, 2, "rdddddrrrr"),
    ("andi", 0x7000, 0xF000, 2, "KKKKddddKKKK"),
    ("asr", 0x9405, 0xFE0F, 2, "dddddcccc"),
    ("bld", 0xF800, 0xFE08, 2, "dddddcbbb"),
    ("brcc", 0xF400, 0xFC07, 2, "kkkkkkkccc"),
    ("brcs", 0xF000, 0xFC07, 2, "kkkkkkkccc"),
    ("break", 0x9598, 0xFFFF, 2, "unique"),
    ("breq", 0xF001, 0xFC07, 2, "kkkkkkkccc"),
    ("brge", 0xF404, 0xFC07, 2, "kkkkkkkccc"),
    ("brhc", 0xF405, 0xFC07, 2, "kkkkkkkccc"),
    ("brhs", 0xF005, 0xFC07, 2, "kkkkkkkccc"),
    ("brid", 0xF407, 0xFC07, 2, "kkkkkkkccc"),
    ("brie", 0xF007, 0xFC07, 2, "kkkkkkkccc"),
    ("brlo", 0xF000, 0xFC07, 2, "kkkkkkkccc"),
    ("brlt", 0xF004, 0xFC07, 2, "kkkkkkkccc"),
    ("brmi", 0xF002, 0xFC07, 2, "kkkkkkkccc"),
    ("brne", 0xF401, 0xFC07, 2, "kkkkkkkccc"),
    ("brpl", 0xF402, 0xFC07, 2, "kkkkkkkccc"),
    ("brsh", 0xF400, 0xFC07, 2, "kkkkkkkccc"),
    ("brtc", 0xF406, 0xFC07, 2, "kkkkkkkccc"),
    ("brts", 0xF006, 0xFC07, 2, "kkkkkkkccc"),
    ("brvc", 0xF403, 0xFC07, 2, "kkkkkkkccc"),
    ("brvs", 0xF003, 0xFC07, 2, "kkkkkkkccc"),
    ("bst", 0xFA00, 0xFE08, 2, "dddddcbbb"),
    ("call", 0x940E, 0xFE0E, 4, "kkkkkccck"),
    ("cbi", 0x9800, 0xFF00, 2, "AAAAAbbb"),
    ("clc", 0x9488, 0xFFFF, 2, "unique"),
    ("clh", 0x94D8, 0xFFFF, 2, "unique"),
    ("cli", 0x94F8, 0xFFFF, 2, "unique"),
    ("cln", 0x94A8, 0xFFFF, 2, "unique"),
    ("cls", 0x94C8, 0xFFFF, 2, "unique"),
    ("clt", 0x94E8, 0xFFFF, 2, "unique"),
    ("clv", 0x94B8, 0xFFFF, 2, "unique"),
    ("clz", 0x9498, 0xFFFF, 2, "unique"),
    ("com", 0x9400, 0xFE0F, 2, "dddddcccc"),
    ("cp", 0x1400, 0xFC00, 2, "rdddddrrrr"),
    ("cpc", 0x0400, 0xFC00, 2, "rdddddrrrr"),
    ("cpi", 0x3000, 0xF000, 2, "KKKKddddKKKK"),
    ("cpse", 0x1000, 0xFC00, 2, "rdddddrrrr"),
    ("dec", 0x940A, 0xFE0F, 2, "dddddcccc"),
    ("des", 0x940B, 0xFF0F, 2, "KKKKcccc"),
    ("eicall", 0x9519, 0xFFFF, 2, "unique"),
    ("eijmp", 0x9419, 0xFFFF, 2, "unique"),
    ("elpm", 0x95D8, 0xFFFF, 2, "unique"),
    ("elpm", 0x9006, 0xFE0F, 2, "dddddcccc_z"),
    ("elpm", 0x9007, 0xFE0F, 2, "dddddcccc_zp"),
    ("eor", 0x2400, 0xFC00, 2, "rdddddrrrr"),
    ("fmul", 0x0308, 0xFF88, 2, "dddcrrr"),
    ("fmuls", 0x0380, 0xFF88, 2, "dddcrrr"),
    ("fmulsu", 0x0388, 0xFF88, 2, "dddcrrr"),
    ("icall", 0x9509, 0xFFFF, 2, "unique"),
    ("ijmp", 0x9409, 0xFFFF, 2, "unique"),
    ("in", 0xB000, 0xF800, 2, "AAdddddAAAA"),
    ("inc", 0x9403, 0xFE0F, 2, "dddddcccc"),
    ("jmp", 0x940C, 0xFE0E, 4, "kkkkkccck"),
    ("lac", 0x9206, 0xFE0F, 2, "rrrrrcccc_z"),
    ("las", 0x9205, 0xFE0F, 2, "rrrrrcccc_z"),
    ("lat", 0x9207, 0xFE0F, 2, "rrrrrcccc_z"),
    ("ld", 0x900C, 0xFE0F, 2, "dddddcccc_x"),
    ("ld", 0x900D, 0xFE0F, 2, "dddddcccc_xp"),
    ("ld", 0x900E, 0xFE0F, 2, "dddddcccc_xm"),
    ("ld", 0x8008, 0xFE0F, 2, "dddddcccc_y"),
    ("ld", 0x9009, 0xFE0F, 2, "dddddcccc_yp"),
    ("ld", 0x900A, 0xFE0F, 2, "dddddcccc_ym"),
    ("ldd", 0x8008, 0xD208, 2, "qcqqcdddddcqqq_y"),
    ("ld", 0x8000, 0xFE0F, 2, "dddddcccc_z"),
    ("ld", 0x9001, 0xFE0F, 2, "dddddcccc_zp"),
    ("ld", 0x9002, 0xFE0F, 2, "dddddcccc_zm"),
    ("ldd", 0x8000, 0xD208, 2, "qcqqcdddddcqqq_z"),
    ("ldi", 0xE000, 0xF000, 2, "KKKKddddKKKK"),
    ("lds", 0x9000, 0xFE0F, 4, "dddddcccc_load32"),
    ("lds", 0xA000, 0xF800, 2, "kkkddddkkkk_load16"),
    ("lpm", 0x95C8, 0xFFFF, 2, "unique"),
    ("lpm", 0x9004, 0xFE0F, 2, "dddddcccc_z"),
    ("lpm", 0x9005, 0xFE0F, 2, "dddddcccc_zp"),
    ("lsr", 0x9406, 0xFE0F, 2, "dddddcccc"),
    ("mov", 0x2C00, 0xFC00, 2, "rdddddrrrr"),
    ("movw", 0x0100, 0xFF00, 2, "ddddrrrr"),
    ("mul", 0x9C00, 0xFC00, 2, "rdddddrrrr"),
    ("muls", 0x0200, 0xFF00, 2, "ddddrrrr_2x"),
    ("mulsu", 0x0300, 0xFF88, 2, "dddcrrr"),
    ("neg", 0x9401, 0xFE0F, 2, "dddddcccc"),
    ("nop", 0x0000, 0xFFFF, 2, "unique"),
    ("or", 0x2800, 0xFC00, 2, "rdddddrrrr"),
    ("ori", 0x6000, 0xF000, 2, "KKKKddddKKKK"),
    ("out", 0xB800, 0xF800, 2, "AArrrrrAAAA"),
    ("pop", 0x900F, 0xFE0F, 2, "dddddcccc"),
    ("push", 0x920F, 0xFE0F, 2, "dddddcccc"),
    ("rcall", 0xD000, 0xF000, 2, "kkkkkkkkkkkk"),
    ("ret", 0x9508, 0xFFFF, 2, "unique"),
    ("reti", 0x9518, 0xFFFF, 2, "unique"),
    ("rjmp", 0xC000, 0xF000, 2, "kkkkkkkkkkkk"),
    ("ror", 0x9407, 0xFE0F, 2, "dddddcccc"),
    ("sbc", 0x0800, 0xFC00, 2, "rdddddrrrr"),
    ("sbci", 0x4000, 0xF000, 2, "KKKKddddKKKK"),
    ("sbi", 0x9A00, 0xFF00, 2, "AAAAAbbb"),
    ("sbic", 0x9900, 0xFF00, 2, "AAAAAbbb"),
    ("sbis", 0x9B00, 0xFF00, 2, "AAAAAbbb"),
    ("sbiw", 0x9700, 0xFF00, 2, "KKddKKKK"),
    ("sbrc", 0xFC00, 0xFE08, 2, "rrrrrcbbb"),
    ("sbrs", 0xFE00, 0xFE08, 2, "rrrrrcbbb"),
    ("sec", 0x9408, 0xFFFF, 2, "unique"),
    ("seh", 0x9458, 0xFFFF, 2, "unique"),
    ("sei", 0x9478, 0xFFFF, 2, "unique"),
    ("sen", 0x9428, 0xFFFF, 2, "unique"),
    ("ser", 0xEF0F, 0xFF0F, 2, "ddddcccc"),
    ("ses", 0x9448, 0xFFFF, 2, "unique"),
    ("set", 0x9468, 0xFFFF, 2, "unique"),
    ("sev", 0x9438, 0xFFFF, 2, "unique"),
    ("sez", 0x9418, 0xFFFF, 2, "unique"),
    ("sleep", 0x9588, 0xFFFF, 2, "unique"),
    ("spm", 0x95E8, 0xFFFF, 2, "unique"),
    ("spm", 0x95F8, 0xFFFF, 2, "spmz"),
    ("st", 0x920C, 0xFE0F, 2, "rrrrrcccc_x"),
    ("st", 0x920D, 0xFE0F, 2, "rrrrrcccc_xp"),
    ("st", 0x920E, 0xFE0F, 2, "rrrrrcccc_xm"),
    ("st", 0x8208, 0xFE0F, 2, "rrrrrcccc_y"),
    ("st", 0x9209, 0xFE0F, 2, "rrrrrcccc_yp"),
    ("st", 0x920A, 0xFE0F, 2, "rrrrrcccc_ym"),
    ("std", 0x8208, 0xD208, 2, "qcqqcrrrrrcqqq_y"),
    ("st", 0x8200, 0xFE0F, 2, "rrrrrcccc_z"),
    ("st", 0x9201, 0xFE0F, 2, "rrrrrcccc_zp"),
    ("st", 0x9202, 0xFE0F, 2, "rrrrrcccc_zm"),
    ("std", 0x8200, 0xD208, 2, "qcqqcrrrrrcqqq_z"),
    ("sts", 0x9200, 0xFE0F, 4, "dddddcccc_store32"),
    ("sts", 0xA800, 0xF800, 2, "kkkddddkkkk_store16"),
    ("sub", 0x1800, 0xFC00, 2, "rdddddrrrr"),
    ("subi", 0x5000, 0xF000, 2, "KKKKddddKKKK"),
    ("swap", 0x9402, 0xFE0F, 2, "dddddcccc"),
    ("wdr", 0x95A8, 0xFFFF, 2, "unique"),
    ("xch", 0x9204, 0xFE0F, 2, "rrrrrcccc_z"),
)

_Fmt = Callable[..., Tuple[str, str]]


def _sx(v: int, bits: int) -> int:
    return v - (1 << bits) if v & (1 << (bits - 1)) else v


def _rd5(w: int) -> int:
    return (w >> 4) & 0x1F


def _rr5(w: int) -> int:
    return (w & 0xF) | ((w >> 5) & 0x10)


def _rd4(w: int) -> int:
    return 16 + ((w >> 4) & 0xF)


def _a6(w: int) -> int:
    return (w & 0xF) | ((w >> 5) & 0x30)


def _q(w: int) -> int:
    return (w & 0x7) | ((w >> 7) & 0x18) | ((w >> 8) & 0x20)


def _f_unique(name: str, w0: int, w1: int, pc: int) -> Tuple[str, str]:
    return name, ""


def _f_ddddd(name: str, w0: int, w1: int, pc: int) -> Tuple[str, str]:
    return name, f"r{_rd5(w0)}"


def _f_dddd16(name: str, w0: int, w1: int, pc: int) -> Tuple[str, str]:
    return name, f"r{_rd4(w0)}"


def _f_rd_bit(name: str, w0: int, w1: int, pc: int) -> Tuple[str, str]:
    return name, f"r{_rd5(w0)}, {w0 & 7}"


def _f_k4(name: str, w0: int, w1: int, pc: int) -> Tuple[str, str]:
    return name, f"0x{(w0 >> 4) & 0xF:02x}"


def _f_a5_bit(name: str, w0: int, w1: int, pc: int) -> Tuple[str, str]:
    return name, f"0x{(w0 >> 3) & 0x1F:02x}, {w0 & 7}"


def _f_in(name: str, w0: int, w1: int, pc: int) -> Tuple[str, str]:
    return name, f"r{_rd5(w0)}, 0x{_a6(w0):02x}"


def _f_out(name: str, w0: int, w1: int, pc: int) -> Tuple[str, str]:
    return name, f"0x{_a6(w0):02x}, r{_rd5(w0)}"


def _f_k8_rd(name: str, w0: int, w1: int, pc: int) -> Tuple[str, str]:
    k = (w0 & 0xF) | ((w0 & 0xF00) >> 4)
    if name == "ldi" and k == 0xFF:
        return "ser", f"r{_rd4(w0)}"
    return name, f"r{_rd4(w0)}, 0x{k:02x}"


def _f_k6_pair(name: str, w0: int, w1: int, pc: int) -> Tuple[str, str]:
    k = ((w0 >> 2) & 0x30) | (w0 & 0xF)
    return name, f"r{24 + 2 * ((w0 >> 4) & 3)}, 0x{k:02x}"


def _f_two_reg(name: str, w0: int, w1: int, pc: int) -> Tuple[str, str]:
    rd, rr = _rd5(w0), _rr5(w0)
    if rd == rr:
        alias = {"adc": "rol", "add": "lsl", "and": "tst", "eor": "clr"}.get(name)
        if alias:
            return alias, f"r{rd}"
    return name, f"r{rd}, r{rr}"


def _f_mul16(name: str, w0: int, w1: int, pc: int) -> Tuple[str, str]:
    return name, f"r{16 + ((w0 >> 4) & 7)}, r{16 + (w0 & 7)}"


def _f_movw(name: str, w0: int, w1: int, pc: int) -> Tuple[str, str]:
    return name, f"r{2 * ((w0 >> 4) & 0xF)}, r{2 * (w0 & 0xF)}"


def _f_muls(name: str, w0: int, w1: int, pc: int) -> Tuple[str, str]:
    return name, f"r{16 + ((w0 >> 4) & 0xF)}, r{16 + (w0 & 0xF)}"


def _f_br7(name: str, w0: int, w1: int, pc: int) -> Tuple[str, str]:
    return name, f"0x{pc + 2 + 2 * _sx((w0 >> 3) & 0x7F, 7):x}"


def _f_br12(name: str, w0: int, w1: int, pc: int) -> Tuple[str, str]:
    return name, f"0x{pc + 2 + 2 * _sx(w0 & 0xFFF, 12):x}"


def _f_k22(name: str, w0: int, w1: int, pc: int) -> Tuple[str, str]:
    hi6 = (w0 & 1) | ((w0 & 0x1F0) >> 3)
    return name, f"0x{((hi6 << 16) | w1) * 2:x}"


def _f_load32(name: str, w0: int, w1: int, pc: int) -> Tuple[str, str]:
    return name, f"r{_rd5(w0)}, 0x{w1:02x}"


def _f_store32(name: str, w0: int, w1: int, pc: int) -> Tuple[str, str]:
    return name, f"0x{w1:02x}, r{_rd5(w0)}"


def _f_load16(name: str, w0: int, w1: int, pc: int) -> Tuple[str, str]:
    k = (w0 & 0xF) | ((w0 >> 4) & 0x70)
    return name, f"r{_rd4(w0)}, 0x{k:02x}"


def _f_store16(name: str, w0: int, w1: int, pc: int) -> Tuple[str, str]:
    k = (w0 & 0xF) | ((w0 >> 4) & 0x70)
    return name, f"0x{k:02x}, r{_rd4(w0)}"


def _f_spm(name: str, w0: int, w1: int, pc: int) -> Tuple[str, str]:
    return name, "Z+"


def _ptr_load(ptr: str) -> _Fmt:
    def fmt(name: str, w0: int, w1: int, pc: int) -> Tuple[str, str]:
        return name, f"r{_rd5(w0)}, {ptr}"
    return fmt


def _ptr_store(ptr: str) -> _Fmt:
    def fmt(name: str, w0: int, w1: int, pc: int) -> Tuple[str, str]:
        return name, f"{ptr}, r{_rd5(w0)}"
    return fmt


def _q_load(reg: str) -> _Fmt:
    def fmt(name: str, w0: int, w1: int, pc: int) -> Tuple[str, str]:
        return name, f"r{_rd5(w0)}, {reg}+{_q(w0)}"
    return fmt


def _q_store(reg: str) -> _Fmt:
    def fmt(name: str, w0: int, w1: int, pc: int) -> Tuple[str, str]:
        return name, f"{reg}+{_q(w0)}, r{_rd5(w0)}"
    return fmt


_FORMATTERS: Dict[str, _Fmt] = {
    "unique": _f_unique,
    "dddddcccc": _f_ddddd,
    "ddddcccc": _f_dddd16,
    "dddddcbbb": _f_rd_bit,
    "rrrrrcbbb": _f_rd_bit,
    "KKKKcccc": _f_k4,
    "AAAAAbbb": _f_a5_bit,
    "AAdddddAAAA": _f_in,
    "AArrrrrAAAA": _f_out,
    "KKKKddddKKKK": _f_k8_rd,
    "KKddKKKK": _f_k6_pair,
    "rdddddrrrr": _f_two_reg,
    "dddcrrr": _f_mul16,
    "ddddrrrr": _f_movw,
    "ddddrrrr_2x": _f_muls,
    "kkkkkkkccc": _f_br7,
    "kkkkkkkkkkkk": _f_br12,
    "kkkkkccck": _f_k22,
    "dddddcccc_load32": _f_load32,
    "dddddcccc_store32": _f_store32,
    "kkkddddkkkk_load16": _f_load16,
    "kkkddddkkkk_store16": _f_store16,
    "spmz": _f_spm,
    "dddddcccc_z": _ptr_load("Z"),
    "dddddcccc_zp": _ptr_load("Z+"),
    "dddddcccc_zm": _ptr_load("-Z"),
    "dddddcccc_x": _ptr_load("X"),
    "dddddcccc_xp": _ptr_load("X+"),
    "dddddcccc_xm": _ptr_load("-X"),
    "dddddcccc_y": _ptr_load("Y"),
    "dddddcccc_yp": _ptr_load("Y+"),
    "dddddcccc_ym": _ptr_load("-Y"),
    "rrrrrcccc_z": _ptr_store("Z"),
    "rrrrrcccc_zp": _ptr_store("Z+"),
    "rrrrrcccc_zm": _ptr_store("-Z"),
    "rrrrrcccc_x": _ptr_store("X"),
    "rrrrrcccc_xp": _ptr_store("X+"),
    "rrrrrcccc_xm": _ptr_store("-X"),
    "rrrrrcccc_y": _ptr_store("Y"),
    "rrrrrcccc_yp": _ptr_store("Y+"),
    "rrrrrcccc_ym": _ptr_store("-Y"),
    "qcqqcdddddcqqq_y": _q_load("Y"),
    "qcqqcdddddcqqq_z": _q_load("Z"),
    "qcqqcrrrrrcqqq_y": _q_store("Y"),
    "qcqqcrrrrrcqqq_z": _q_store("Z"),
}

# Кандидаты по старшему нибблу слова с сохранением табличного порядка:
# запись попадает в бакет ниббла только если её маска покрывает ниббл
# целиком и значение совпадает; остальные записи проверяются всегда.
_CANDIDATES: Tuple[Tuple[int, ...], ...] = tuple(
    tuple(
        idx for idx, (_n, cb, mb, _sz, _f) in enumerate(_TABLE)
        if (mb & 0xF000) != 0xF000 or (cb >> 12) == nib
    )
    for nib in range(16)
)


def decode_avr_word(w0: int, w1: Optional[int], pc: int) -> Tuple[str, str, int]:
    """Декодирует одно слово (и при необходимости следующее) по адресу `pc`.

    Возвращает `(mnemonic, operands_text, size_bytes)`. Неизвестное слово —
    `("invalid", "", 2)`; усечённая 32-битная инструкция в хвосте сегмента —
    также `invalid` размером 2.
    """
    for idx in _CANDIDATES[(w0 >> 12) & 0xF]:
        name, cbits, mbits, opsize, fmt_key = _TABLE[idx]
        if w0 & mbits == cbits:
            if opsize == 4 and w1 is None:
                return "invalid", "", 2
            mnem, ops = _FORMATTERS[fmt_key](name, w0, w1 or 0, pc)
            return mnem, ops, opsize
    return "invalid", "", 2


def disassemble_avr_segment(raw: bytes, start: int) -> List[Tuple[int, str, str, str]]:
    """Линейный свип сегмента: `[(addr, bytes_hex_spaced, mnemonic, ops), ...]`.

    Размеры инструкций берутся из таблицы кодировок (2 или 4 байта), поэтому
    адреса всегда выровнены по стартовому адресу чётной границы и свип не
    может потерять синхронизацию на данных внутри сегмента.
    """
    out: List[Tuple[int, str, str, str]] = []
    n = len(raw)
    off = 0
    while off + 1 < n:
        w0 = raw[off] | (raw[off + 1] << 8)
        w1: Optional[int] = None
        if off + 3 < n:
            w1 = raw[off + 2] | (raw[off + 3] << 8)
        mnem, ops, size = decode_avr_word(w0, w1, start + off)
        out.append((start + off, raw[off:off + size].hex(" "), mnem, ops))
        off += size
    if off < n:
        out.append((start + off, raw[off:n].hex(" "), ".byte", f"0x{raw[off]:02x}"))
    return out
