# core/analysis/arduino_evidence.py
"""EvidenceBundle: доказательства до кода.

Единый сериализуемый вход генераторов. Собирает уже существующие результаты
(IR-программа, pin-анализ, сигнатуры, строки, доверенные имена функций)
в один объект с уровнями достоверности и явными конфликтами:

    user/imported > fingerprint > pattern/pin_explorer > hint

Конфликт старших уровней помечается `conflict` и не идёт в API-подстановку.
Генератор никогда не работает с ASM напрямую и не угадывает API по одному
лишь обращению к SFR: `Serial.begin` требует доказанного UBRR, `pinMode` —
pin-анализа платы, `millis` — сигнатуры/доверенного имени.

Qt-независимый модуль.
"""
from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterable, Mapping, Optional

from core.analysis.avr_hardware_defs import get_hardware_defs
from core.analysis.firmware_diff import _bigrams, _jaccard, _norm_asm_insn
from core.analysis.ir_program import IRProgram
from core.analysis.pin_usage import PinReport
from core.mcu_profiles import ARDUINO_BOARD_PRESETS

EVIDENCE_SCHEMA = 1
EVIDENCE_GENERATOR = "arduino_evidence"
EVIDENCE_GENERATOR_VERSION = "1"

CERT_USER = "user"
CERT_IMPORTED = "imported"
CERT_FINGERPRINT = "fingerprint"
CERT_PATTERN = "pattern"
CERT_PIN_EXPLORER = "pin_explorer"
CERT_HINT = "hint"
CERT_CONFLICT = "conflict"

CERTAINTY_RANK = {
    CERT_CONFLICT: 0,
    CERT_HINT: 1,
    CERT_PIN_EXPLORER: 2,
    CERT_PATTERN: 2,
    CERT_FINGERPRINT: 3,
    CERT_IMPORTED: 4,
    CERT_USER: 5,
}

# Достаточные для генерации API-подстановок уровни (hint и conflict — нет).
GENERATING_CERTAINTIES = frozenset({
    CERT_USER, CERT_IMPORTED, CERT_FINGERPRINT, CERT_PATTERN, CERT_PIN_EXPLORER,
})

_STD_BAUDS = (300, 600, 1200, 2400, 4800, 9600, 14400, 19200, 28800, 38400, 57600, 115200, 230400, 250000, 500000, 1000000)

# Data-адреса USART0 UBRR для ATmega328P/2560/1280/168P (классические AVR).
_UBRR0L = 0xC5
_UBRR0H = 0xC4
_UCSR0A = 0xC0

_HEADER_RE = re.compile(r"^(?:init|setup|loop|main)$")


def _hex(address: int) -> str:
    return f"0x{address:04X}"


def _nearest_std_baud(baud: float) -> Optional[int]:
    for std in _STD_BAUDS:
        if baud > 0 and abs(baud - std) / std <= 0.035:
            return std
    return None


def _parse_number(token: str) -> Optional[int]:
    token = str(token).strip().lower().rstrip(",")
    try:
        return int(token, 0)
    except ValueError:
        return None


def _reg_num(token: str) -> Optional[int]:
    match = re.fullmatch(r"r([0-9]|[12][0-9]|3[01])", str(token).strip().lower())
    return int(match.group(1)) if match else None


def scan_ubrr_baud(program: IRProgram) -> list[dict[str, Any]]:
    """Линейный скан констант UBRR0 по функциям IR.

    Честная граница: отслеживаются только `ldi`/`mov`-константы и прямые
    `sts` в UBRR0L/UBRR0H/UCSR0A. Значение из переменной, `std` по указателю
    или запись через функцию-инициализатор доказательством не считаются —
    вернётся пустой список, а не угадка.
    """
    candidates: list[dict[str, Any]] = []
    for function in program.functions.values():
        consts: dict[int, int] = {}
        ubrr_low: int | None = None
        ubrr_high: int | None = None
        u2x: bool | None = None
        low_site: int | None = None
        for address in function.addresses:
            record = program.records.get(address)
            if not record:
                continue
            mnemonic = str(record.get("mnemonic", "")).lower()
            operands = [str(op) for op in record.get("operands", [])]
            if mnemonic == "ldi" and len(operands) == 2:
                reg, imm = _reg_num(operands[0]), _parse_number(operands[1])
                if reg is not None and imm is not None:
                    consts[reg] = imm & 0xFF
            elif mnemonic == "mov" and len(operands) == 2:
                dst, src = _reg_num(operands[0]), _reg_num(operands[1])
                if dst is not None and src is not None and src in consts:
                    consts[dst] = consts[src]
                elif dst is not None:
                    consts.pop(dst, None)
            elif mnemonic == "sts" and len(operands) == 2:
                target, reg = _parse_number(operands[0]), _reg_num(operands[1])
                if target is None or reg is None or reg not in consts:
                    continue
                value = consts[reg]
                if target == _UBRR0L:
                    ubrr_low, low_site = value, address
                elif target == _UBRR0H:
                    ubrr_high = value & 0x0F
                elif target == _UCSR0A:
                    u2x = bool(value & 0x02)
            elif mnemonic in {"call", "rcall", "ret", "reti"}:
                consts.clear()
        if ubrr_low is None:
            continue
        ubrr = ((ubrr_high or 0) << 8) | ubrr_low
        divisor = 8 if u2x else 16
        raw_baud = program.f_cpu / (divisor * (ubrr + 1)) if ubrr + 1 else 0
        std = _nearest_std_baud(raw_baud)
        candidates.append({
            "ubrr": ubrr,
            "u2x": bool(u2x),
            "raw_baud": round(raw_baud, 1),
            "baud": std,
            "site": _hex(low_site) if low_site is not None else "",
            "function": _hex(function.entry),
        })
    return candidates


# --- Детекторы каталога API по регистрам (docs/arduino_api_detectors.md) ---
#
# Доказуемо по SFR: инициализация SPI (SPCR SPE|MSTR), Wire/TWI (TWCR TWEN +
# TWBR/TWSR → SCL), доступы EEPROM (EEAR/EEDR + EEMPE→EEPE / EERE), отпечаток
# tone() (Timer2 COMPA ISR без аппаратного toggle), отпечаток Servo (Timer1 +
# константы 544/2400), attachInterrupt (EIMSK/EICR + вектор).
# pulseIn/shiftOut/shiftIn эвристиками НЕ детектируются: план требует
# компиляторных проб на двух платах — в офлайн-контуре их нет, выдумывать
# структуру скомпилированного ядра нельзя.

_DETECTOR_REG_NAMES = (
    "SPCR", "SPSR", "SPDR", "TWBR", "TWSR", "TWDR", "TWCR",
    "TCCR2A", "TCCR2B", "OCR2A", "TIMSK2",
    "TCCR1A", "TCCR1B", "OCR1AL", "OCR1AH", "TIMSK1",
    "EECR", "EEDR", "EEARL", "EEARH",
    "EIMSK", "EICRA", "EICRB",
)

_SPCR_SPE, _SPCR_MSTR = 6, 4
_SPSR_SPI2X = 0
_TWCR_TWEN = 2
_TIMSK_OCIE = 1  # OCIE2A в TIMSK2 и OCIE1A в TIMSK1 — оба бит 1
_EECR_EERE, _EECR_EEPE, _EECR_EEMPE = 0, 1, 2

_SERVO_CONSTANTS = (544, 2400, 20000)

_WRITE_FIRST_OP = {
    "add", "adc", "sub", "sbc", "and", "or", "eor", "mov", "clr", "ser",
    "inc", "dec", "com", "neg", "swap", "lsl", "lsr", "rol", "ror", "asr",
    "ldi", "pop", "mul", "muls", "mulu", "fmul", "fmuls", "fmulsu",
}

# ISCn1:0 -> режим Arduino attachInterrupt (LOW=0, CHANGE=1, FALLING=2, RISING=3
# в кодировке ISC: 00 LOW, 01 CHANGE, 10 FALLING, 11 RISING).
_EXTINT_MODES = {0: "LOW", 1: "CHANGE", 2: "FALLING", 3: "RISING"}


def _detector_register_maps(mcu_type: str) -> tuple[dict[int, str], dict[int, str]]:
    """(data_addr -> имя, io_addr -> имя) только для целевых регистров детекторов."""
    try:
        defs = get_hardware_defs(mcu_type)
    except Exception:
        return {}, {}
    wanted = set(_DETECTOR_REG_NAMES)
    data_map = {int(a): info.name for a, info in defs.mem_regs.items() if info.name in wanted}
    io_map = {int(a): info.name for a, info in defs.io_regs.items() if info.name in wanted}
    if defs.io_mem_offset:
        for addr, name in io_map.items():
            data_map.setdefault(addr + defs.io_mem_offset, name)
    return data_map, io_map


def _scan_register_detectors(program: IRProgram) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    """Линейный проход по функциям (в духе `scan_ubrr_baud`): события записей в
    целевые SFR. Отслеживаются ldi/mov-константы и известные биты регистров
    (sbi/cbi, in→sbr/cbr/andi→out); вызовы сбрасывают знания. Запись через
    указатель (`std`) доказательством не считается.

    Событие: {reg, value (int|None), bits (снимок известных бит ПОСЛЕ события),
    site, function}. Второй результат: {"u16": {значение: сайт}} — собранные
    в функциях 16-битные константы Servo (544/2400/20000).
    """
    data_map, io_map = _detector_register_maps(program.mcu_type)
    if not data_map and not io_map:
        return [], {"u16": {}}

    def name_data(addr: Optional[int]) -> Optional[str]:
        return data_map.get(addr) if addr is not None else None

    def name_io(addr: Optional[int]) -> Optional[str]:
        if addr is None:
            return None
        return io_map.get(addr) or data_map.get(addr)

    events: list[dict[str, Any]] = []
    u16: dict[int, str] = {}
    for entry in sorted(program.functions):
        function = program.functions[entry]
        consts: dict[int, int] = {}
        alias: dict[int, str] = {}
        pending: dict[int, list[int]] = {}
        bits: dict[str, dict[int, int]] = {}
        ldi_values: dict[int, str] = {}

        def clear_reg(reg: int) -> None:
            consts.pop(reg, None)
            alias.pop(reg, None)
            pending.pop(reg, None)

        for address in function.addresses:
            record = program.records.get(address)
            if not record:
                continue
            mnemonic = str(record.get("mnemonic", "")).lower()
            ops = [str(op) for op in record.get("operands", [])]
            site = _hex(address)
            if mnemonic == "ldi" and len(ops) == 2:
                reg, imm = _reg_num(ops[0]), _parse_number(ops[1])
                if reg is not None and imm is not None:
                    consts[reg] = imm & 0xFF
                    alias.pop(reg, None)
                    pending.pop(reg, None)
                    ldi_values.setdefault(imm & 0xFF, site)
                continue
            if mnemonic in ("clr", "ser") and ops:
                reg = _reg_num(ops[0])
                if reg is not None and mnemonic == "clr":
                    consts[reg] = 0
                    alias.pop(reg, None)
                    pending.pop(reg, None)
                elif reg is not None:
                    clear_reg(reg)
                continue
            if mnemonic == "mov" and len(ops) == 2:
                dst, src = _reg_num(ops[0]), _reg_num(ops[1])
                if dst is not None:
                    if src is not None and src in consts:
                        consts[dst] = consts[src]
                    else:
                        consts.pop(dst, None)
                    alias.pop(dst, None)
                    pending.pop(dst, None)
                continue
            if mnemonic in ("in", "lds") and len(ops) == 2:
                reg = _reg_num(ops[0])
                addr = _parse_number(ops[1])
                if reg is not None:
                    clear_reg(reg)
                    target = name_io(addr) if mnemonic == "in" else name_data(addr)
                    if target:
                        alias[reg] = target
                        pending[reg] = [0, 0]
                continue
            if mnemonic in ("sbr", "ori", "cbr", "andi") and len(ops) == 2:
                reg, imm = _reg_num(ops[0]), _parse_number(ops[1])
                if reg is not None and imm is not None:
                    if mnemonic in ("sbr", "ori"):
                        setmask, clearmask = imm & 0xFF, 0
                    elif mnemonic == "cbr":
                        setmask, clearmask = 0, imm & 0xFF
                    else:  # andi: в маске операнда биты, которые ОСТАЮТСЯ
                        setmask, clearmask = 0, (~imm) & 0xFF
                    if reg in alias:
                        slot = pending.setdefault(reg, [0, 0])
                        slot[0] |= setmask
                        slot[1] |= clearmask
                    if reg in consts:
                        value = consts[reg]
                        if setmask:
                            value |= setmask
                        if clearmask:
                            value &= (~clearmask) & 0xFF
                        consts[reg] = value
                continue
            if mnemonic in ("out", "sts") and len(ops) == 2:
                addr, reg = _parse_number(ops[0]), _reg_num(ops[1])
                target = name_io(addr) if mnemonic == "out" else name_data(addr)
                if target:
                    value = consts.get(reg) if reg is not None else None
                    if value is not None:
                        bits[target] = {b: (value >> b) & 1 for b in range(8)}
                    elif reg is not None and alias.get(reg) == target:
                        setmask, clearmask = pending.get(reg, [0, 0])
                        cur = bits.setdefault(target, {})
                        for b in range(8):
                            if setmask & (1 << b):
                                cur[b] = 1
                            if clearmask & (1 << b):
                                cur[b] = 0
                    else:
                        bits[target] = {}
                    events.append({"reg": target, "value": value,
                                   "bits": dict(bits.get(target, {})),
                                   "site": site, "function": _hex(entry)})
                continue
            if mnemonic in ("sbi", "cbi") and len(ops) == 2:
                addr, bit = _parse_number(ops[0]), _parse_number(ops[1])
                target = name_io(addr)
                if target and bit is not None and 0 <= bit <= 7:
                    bits.setdefault(target, {})[bit] = 1 if mnemonic == "sbi" else 0
                    events.append({"reg": target, "value": None,
                                   "bits": dict(bits.get(target, {})),
                                   "site": site, "function": _hex(entry)})
                continue
            if mnemonic in ("call", "rcall", "icall", "eicall"):
                consts.clear()
                alias.clear()
                pending.clear()
                bits.clear()
                continue
            if mnemonic in _WRITE_FIRST_OP and ops:
                reg = _reg_num(ops[0])
                if reg is not None:
                    clear_reg(reg)
        for value in _SERVO_CONSTANTS:
            if (value & 0xFF) in ldi_values and ((value >> 8) & 0xFF) in ldi_values:
                u16.setdefault(value, ldi_values[value & 0xFF])
    return events, {"u16": u16}


def _vector_handler_entry(program: IRProgram, name: str) -> Optional[str]:
    for vector in getattr(program, "vectors", None) or []:
        if isinstance(vector, Mapping):
            vname, handler = vector.get("name"), vector.get("handler")
        else:
            vname, handler = getattr(vector, "name", None), getattr(vector, "handler", None)
        if vname == name and handler is not None:
            return _hex(int(handler)) if isinstance(handler, int) else str(handler)
    return None


def _detect_spi(events: list[dict[str, Any]]) -> Optional[dict[str, Any]]:
    begin_site: Optional[str] = None
    spi2x = False
    transfers: dict[int, list[str]] = {}
    unknown_sites: list[str] = []
    for event in events:
        if event["reg"] == "SPCR" and begin_site is None \
                and event["bits"].get(_SPCR_SPE) == 1 and event["bits"].get(_SPCR_MSTR) == 1:
            begin_site = event["site"]
        elif event["reg"] == "SPSR" and event["bits"].get(_SPSR_SPI2X) == 1:
            spi2x = True
        elif event["reg"] == "SPDR":
            if event["value"] is not None:
                transfers.setdefault(event["value"], []).append(event["site"])
            else:
                unknown_sites.append(event["site"])
    if begin_site is None:
        return None
    return {"begin_site": begin_site, "spi2x": spi2x,
            "transfers": transfers, "unknown_sites": unknown_sites}


def _detect_wire(events: list[dict[str, Any]], f_cpu: int) -> Optional[dict[str, Any]]:
    begin_site: Optional[str] = None
    twbr: Optional[int] = None
    twps: Optional[int] = None
    twdr_sites: list[str] = []
    for event in events:
        if event["reg"] == "TWCR" and begin_site is None and event["bits"].get(_TWCR_TWEN) == 1:
            begin_site = event["site"]
        elif event["reg"] == "TWBR" and event["value"] is not None:
            twbr = event["value"]
        elif event["reg"] == "TWSR":
            if event["value"] is not None:
                twps = event["value"] & 0x03
            elif event["bits"].get(0) is not None and event["bits"].get(1) is not None:
                twps = event["bits"][0] | (event["bits"][1] << 1)
        elif event["reg"] == "TWDR":
            twdr_sites.append(event["site"])
    if begin_site is None:
        return None
    scl_hz: Optional[int] = None
    scl_raw: Optional[int] = None
    if twbr is not None and twps is not None and f_cpu > 0:
        raw = f_cpu / (16 + 2 * twbr * (4 ** twps))
        scl_raw = int(round(raw))
        for std in (100000, 400000):
            if abs(raw - std) / std <= 0.005:
                scl_hz = std
                break
    return {"begin_site": begin_site, "scl_hz": scl_hz, "scl_raw": scl_raw,
            "twdr_sites": twdr_sites}


def _detect_eeprom(events: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Операции EEPROM в порядке следования событий (состояние — по функциям)."""
    ops: list[dict[str, Any]] = []
    state: dict[str, dict[str, Any]] = {}
    for event in events:
        st = state.setdefault(event["function"],
                              {"addr_lo": None, "addr_hi": None, "data": None, "eempe": False})
        reg = event["reg"]
        if reg == "EEARL":
            st["addr_lo"] = event["value"]
        elif reg == "EEARH":
            st["addr_hi"] = event["value"]
        elif reg == "EEDR":
            st["data"] = event["value"]
        elif reg == "EECR":
            bits = event["bits"]
            if bits.get(_EECR_EEMPE) == 1:
                st["eempe"] = True
            address = None
            if st["addr_lo"] is not None and st["addr_hi"] is not None:
                address = st["addr_lo"] | (st["addr_hi"] << 8)
            if bits.get(_EECR_EEPE) == 1 and st["eempe"]:
                ops.append({"kind": "write", "address": address, "value": st["data"],
                            "site": event["site"]})
                st["eempe"] = False
            elif bits.get(_EECR_EERE) == 1 and bits.get(_EECR_EEPE) == 0:
                ops.append({"kind": "read", "address": address, "value": None,
                            "site": event["site"]})
    return ops


def _handler_toggles_pin(program: IRProgram, handler_hex: str) -> bool:
    """ISR дёргает пин: внутри обработчика есть вызов (digitalWrite у tone())
    или прямая запись в PORTx. Периодический тик-счётчик без этого — не tone."""
    try:
        entry = int(handler_hex, 16)
    except (TypeError, ValueError):
        return False
    function = program.functions.get(entry)
    if function is None:
        return False
    try:
        defs = get_hardware_defs(program.mcu_type)
    except Exception:
        return False
    port_addrs: set[int] = set()
    for addr, info in defs.io_regs.items():
        if re.fullmatch(r"PORT[A-Z]", info.name):
            port_addrs.add(int(addr))
    for addr, info in defs.mem_regs.items():
        if re.fullmatch(r"PORT[A-Z]", info.name):
            port_addrs.add(int(addr))
    if defs.io_mem_offset:
        port_addrs |= {a + defs.io_mem_offset for a in list(port_addrs)}
    for address in function.addresses:
        record = program.records.get(address)
        if not record:
            continue
        mnemonic = str(record.get("mnemonic", "")).lower()
        if mnemonic in ("call", "rcall", "icall", "eicall"):
            return True
        if mnemonic in ("out", "sts", "sbi", "cbi", "in"):
            ops = [str(op) for op in record.get("operands", [])]
            addr = _parse_number(ops[1] if mnemonic == "in" and len(ops) > 1 else ops[0]) if ops else None
            if addr is not None and addr in port_addrs:
                return True
    return False


def _detect_tone(events: list[dict[str, Any]], program: IRProgram) -> Optional[dict[str, Any]]:
    """Отпечаток-подсказка tone(): одна функция настраивает Timer2 (CTC без
    toggle COM2A), OCR2A и включает OCIE2A; обработчик TIMER2_COMPA дёргает пин.
    Без компиляторных проб это только hint — вызов из него не генерируется."""
    handler = _vector_handler_entry(program, "TIMER2_COMPA")
    if not handler or not _handler_toggles_pin(program, handler):
        return None
    by_function: dict[str, list[dict[str, Any]]] = {}
    for event in events:
        by_function.setdefault(event["function"], []).append(event)
    for func, evs in sorted(by_function.items()):
        if not {"TCCR2A", "TCCR2B", "OCR2A", "TIMSK2"} <= {e["reg"] for e in evs}:
            continue
        tccr2a_values = [e["value"] for e in evs if e["reg"] == "TCCR2A"]
        known = [v for v in tccr2a_values if v is not None]
        if not known or any(v & 0xC0 for v in known):
            continue  # COM2A включён -> аппаратный toggle, не программный tone()
        if not any(e["reg"] == "TIMSK2" and e["bits"].get(_TIMSK_OCIE) == 1 for e in evs):
            continue
        sites = [e["site"] for e in evs if e["reg"] == "OCR2A"] + [handler]
        return {"sites": sites, "function": func, "handler": handler}
    return None


def _detect_servo(events: list[dict[str, Any]], program: IRProgram,
                       u16: Mapping[int, str]) -> Optional[dict[str, Any]]:
    """Отпечаток Servo (AVR): Timer1 с COMPA-прерыванием и кламп-константы
    544/2400 (DEFAULT_MIN/MAX_PULSE библиотеки Servo)."""
    if 544 not in u16 or 2400 not in u16:
        return None
    handler = _vector_handler_entry(program, "TIMER1_COMPA")
    if not handler:
        return None
    if not any(e["reg"] == "TIMSK1" and e["bits"].get(_TIMSK_OCIE) == 1 for e in events):
        return None
    if not any(e["reg"] in ("TCCR1A", "TCCR1B", "OCR1AL", "OCR1AH") for e in events):
        return None
    sites = [u16[544], u16[2400], handler]
    return {"sites": sites, "handler": handler}


def _detect_attach_interrupt(events: list[dict[str, Any]], program: IRProgram) -> list[dict[str, Any]]:
    """attachInterrupt: EIMSK включает INTn, EICR задаёт режим, вектор INTn занят."""
    enabled: dict[int, str] = {}
    for event in events:
        if event["reg"] == "EIMSK":
            for bit, val in event["bits"].items():
                if val == 1:
                    enabled.setdefault(int(bit), event["site"])
    result: list[dict[str, Any]] = []
    for number in sorted(enabled):
        handler = _vector_handler_entry(program, f"INT{number}")
        if not handler:
            continue
        reg = "EICRA" if number < 2 else "EICRB"
        shift = 2 * number if number < 2 else 2 * (number - 4)
        mode: Optional[str] = None
        for event in events:
            if event["reg"] != reg:
                continue
            lo, hi = event["bits"].get(shift), event["bits"].get(shift + 1)
            if lo is not None and hi is not None:
                mode = _EXTINT_MODES[lo | (hi << 1)]
        result.append({"interrupt": number, "mode": mode, "handler": handler,
                       "sites": [enabled[number], handler]})
    return result


# --- Компиляторный каталог отпечатков API -----------------------
# Каталог собран компиляторными пробами на закреплённом тулчейне и лежит
# в репозитории как core/analysis/arduino_catalog.json (см.
# docs/arduino_api_catalog.md). Здесь — только рантайм-матчинг: точный
# дайджест -> fingerprint, близость >= 0.80 без точности -> hint. Без каталога
# детектор молчит: эвристик для pulseIn/shiftOut/shiftIn/SoftwareSerial нет.

_CATALOG_NEAR_JACCARD = 0.80
_CATALOG_MIN_INSNS = 5
_PULSEIN_DEFAULT_TIMEOUT = 1_000_000
_catalog_disk_cache: dict[str, Any] = {}


# Контрольная («пустая») проба каталога нужна diff-базе, не детектору её
# служебные символы (__vectors, __ctors_end…) совпадают с любым скетчем.
_CATALOG_CONTROL_APIS = frozenset({"__empty__"})


def _index_probe_catalog(
    catalog: Mapping[str, Any],
) -> tuple[dict[str, list[tuple[str, str]]], dict[tuple[str, str], list[list[str]]]]:
    """Индексы каталога: digest -> [(api, symbol)], (api, symbol) -> токены по платам."""
    by_digest: dict[str, list[tuple[str, str]]] = {}
    groups: dict[tuple[str, str], list[list[str]]] = {}
    for entry in catalog.get("entries") or []:
        if not isinstance(entry, Mapping):
            continue
        api, symbol, digest = entry.get("api"), entry.get("symbol"), entry.get("fingerprint")
        if not api or not symbol or not digest or str(api) in _CATALOG_CONTROL_APIS:
            continue
        by_digest.setdefault(str(digest), []).append((str(api), str(symbol)))
        tokens = [str(t) for t in entry.get("tokens") or []]
        if tokens:
            groups.setdefault((str(api), str(symbol)), []).append(tokens)
    return by_digest, groups


def _load_probe_catalog(path: Optional[Any] = None) -> dict[str, Any]:
    """Каталог с диска (кэш по пути); нет файла или битый JSON -> пустой каталог."""
    catalog_path = Path(path) if path else Path(__file__).with_name("arduino_catalog.json")
    key = str(catalog_path)
    if key not in _catalog_disk_cache:
        try:
            data = json.loads(catalog_path.read_text(encoding="utf-8"))
            _catalog_disk_cache[key] = data if isinstance(data, Mapping) else {}
        except (OSError, ValueError):
            _catalog_disk_cache[key] = {}
    return _catalog_disk_cache[key]


def _catalog_function_tokens(program: IRProgram, entry: int) -> tuple[list[str], str]:
    """Токены и дайджест функции ровно тем нормализатором, что строил каталог
    (firmware_diff._norm_asm_insn + sha256[:20] от join токенов)."""
    function = program.functions.get(entry)
    if function is None:
        return [], ""
    try:
        sram_start = get_hardware_defs(program.mcu_type).sram_start or 0x0100
    except Exception:
        sram_start = 0x0100
    tokens: list[str] = []
    for address in function.addresses:
        record = program.records.get(address)
        if not record:
            continue
        mnemonic = str(record.get("mnemonic", "")).lower()
        if not mnemonic:
            continue
        operands = ", ".join(str(op) for op in record.get("operands", []))
        tokens.append(_norm_asm_insn(mnemonic, operands, sram_start=int(sram_start)))
    digest = hashlib.sha256(
        "\n".join(tokens).encode("ascii", errors="replace")).hexdigest()[:20]
    return tokens, digest


def _detect_catalog(program: IRProgram, catalog: Mapping[str, Any]) -> list[dict[str, Any]]:
    """Совпадения функций прошивки с пробами: exact -> fingerprint, иначе
    близость Jaccard биграмм >= 0.80 (и >= 5 инструкций) -> hint."""
    matches: list[dict[str, Any]] = []
    by_digest, groups = _index_probe_catalog(catalog)
    if not by_digest:
        return matches
    group_bigrams = {key: [_bigrams(tokens) for tokens in token_sets]
                     for key, token_sets in groups.items()}
    seen: set[tuple[str, str, int]] = set()
    for entry in sorted(program.functions):
        tokens, digest = _catalog_function_tokens(program, entry)
        entry_hex = _hex(entry)
        # Минимум инструкций — и для точного совпадения: однострочный
        # SoftwareSerial::flush() == ["ret"] коллидирует с любой пустой функцией.
        if digest and digest in by_digest and len(tokens) >= _CATALOG_MIN_INSNS:
            for api, symbol in by_digest[digest]:
                key = (api, symbol, entry)
                if key in seen:
                    continue
                seen.add(key)
                matches.append({"api": api, "symbol": symbol,
                                "certainty": CERT_FINGERPRINT,
                                "entry": entry, "site": entry_hex})
            continue
        if len(tokens) < _CATALOG_MIN_INSNS or not group_bigrams:
            continue
        token_bigrams = _bigrams(tokens)
        best_pair: Optional[tuple[str, str]] = None
        best_jaccard = 0.0
        for key, counters in group_bigrams.items():
            for counter in counters:
                score = _jaccard(token_bigrams, counter)
                if score > best_jaccard:
                    best_pair, best_jaccard = key, score
        if best_pair is not None and best_jaccard >= _CATALOG_NEAR_JACCARD:
            api, symbol = best_pair
            matches.append({"api": api, "symbol": symbol, "certainty": CERT_HINT,
                            "entry": entry, "site": entry_hex,
                            "jaccard": round(best_jaccard, 4)})
    return matches


def _catalog_call_sites(program: IRProgram) -> list[dict[str, Any]]:
    """Прямые вызовы с доказанными константами аргументов: линейный проход по
    функциям (ldi/clr/ser/mov; знания сбрасываются на любом вызове)."""
    name_to_entry = {str(fn.name): entry for entry, fn in program.functions.items()
                     if getattr(fn, "name", "")}
    sites: list[dict[str, Any]] = []
    for entry in sorted(program.functions):
        consts: dict[int, int] = {}
        for address in program.functions[entry].addresses:
            record = program.records.get(address)
            if not record:
                continue
            mnemonic = str(record.get("mnemonic", "")).lower()
            ops = [str(op) for op in record.get("operands", [])]
            if mnemonic == "ldi" and len(ops) == 2:
                reg, imm = _reg_num(ops[0]), _parse_number(ops[1])
                if reg is not None and imm is not None:
                    consts[reg] = imm & 0xFF
                continue
            if mnemonic in ("clr", "ser") and ops:
                reg = _reg_num(ops[0])
                if reg is not None:
                    consts[reg] = 0xFF if mnemonic == "ser" else 0
                continue
            if mnemonic == "mov" and len(ops) == 2:
                dst, src = _reg_num(ops[0]), _reg_num(ops[1])
                if dst is not None:
                    if src is not None and src in consts:
                        consts[dst] = consts[src]
                    else:
                        consts.pop(dst, None)
                continue
            if mnemonic == "movw" and len(ops) == 2:
                for token in ops:
                    reg = _reg_num(token)
                    if reg is not None:
                        consts.pop(reg, None)
                        consts.pop(reg + 1, None)
                continue
            if mnemonic in ("call", "rcall") and ops:
                target = _parse_number(ops[0])
                if target is None:
                    target = name_to_entry.get(ops[0].strip())
                if target is not None:
                    sites.append({"target": target, "site": _hex(address),
                                  "function": _hex(entry), "regs": dict(consts)})
                consts.clear()
                continue
            if mnemonic in _WRITE_FIRST_OP and ops:
                reg = _reg_num(ops[0])
                if reg is not None:
                    consts.pop(reg, None)
    return sites


def _abi_timeout(regs: Mapping[int, int]) -> Optional[int]:
    """unsigned long аргумент pulseIn/pulseInLong: пары регистров идут
    ниспадающе (r24, r22, ...), четырёхбайтный аргумент занимает две младшие
    пары, младший байт — в младшем регистре младшей пары: r18..r21 = байты
    0..3. Тем же правилом в ядре 1.8.8 лежит maxloops у countPulseASM
    (r16..r19 после трёх байтовых аргументов, wiring_pulse.S)."""
    if not all(reg in regs for reg in (18, 19, 20, 21)):
        return None
    return regs[18] | (regs[19] << 8) | (regs[20] << 16) | (regs[21] << 24)


def _bit_order_name(value: Optional[int]) -> Optional[str]:
    return {0: "LSBFIRST", 1: "MSBFIRST"}.get(value)  # type: ignore[arg-type]


def _proved_catalog_call(api: str, regs: Mapping[int, int]) -> Optional[dict[str, Any]]:
    """Доказанные константы аргументов вызова (AVR ABI: r24, r22, r20, r18 —
    по одному байту на аргумент) или None, если доказать нечего."""
    if api == "shiftOut":
        order = _bit_order_name(regs.get(20))
        if order is None or not all(reg in regs for reg in (24, 22, 18)):
            return None
        return {"data_pin": regs[24], "clock_pin": regs[22],
                "bit_order": order, "value": regs[18]}
    if api == "shiftIn":
        order = _bit_order_name(regs.get(20))
        if order is None or not all(reg in regs for reg in (24, 22)):
            return None
        return {"data_pin": regs[24], "clock_pin": regs[22], "bit_order": order}
    if api in ("pulseIn", "pulseInLong"):
        pin, value = regs.get(24), regs.get(22)
        if pin is None or value not in (0, 1):
            return None
        timeout = _abi_timeout(regs)
        if timeout is None:
            # Таймаут не доказан: у pulseIn неизвестна форма (2 или 3 аргумента),
            # у pulseInLong он обязателен — в обоих случаях не генерируем.
            return None
        fields: dict[str, Any] = {"pin": pin, "value_name": "HIGH" if value else "LOW"}
        if not (api == "pulseIn" and timeout == _PULSEIN_DEFAULT_TIMEOUT):
            fields["timeout"] = timeout
        return fields
    return None


def _append_dedup_call(bundle: "EvidenceBundle", fields: dict[str, Any]) -> None:
    key_fields = ("data_pin", "clock_pin", "bit_order", "value", "pin", "value_name", "timeout")
    for existing in bundle.api_calls:
        if existing.get("api") != fields["api"]:
            continue
        if all(existing.get(k) == fields.get(k) for k in key_fields if k in fields):
            sites = existing.setdefault("sites", [])
            for site in fields.get("sites", []):
                if site not in sites:
                    sites.append(site)
            return
    bundle.api_calls.append(fields)


def _apply_catalog_matches(bundle: "EvidenceBundle", program: IRProgram,
                           matches: list[dict[str, Any]], add_library: Any) -> None:
    """Совпадения каталога -> evidence: точная обёртка + доказанные аргументы
    вызова генерируются; совпадение только движка (countPulseASM) или близость
    без точности — fingerprint/hint-присутствие и честный unsupported."""
    sites_by_target: dict[int, list[dict[str, Any]]] = {}
    for site in _catalog_call_sites(program):
        sites_by_target.setdefault(site["target"], []).append(site)

    fingerprint_apis: dict[str, list[dict[str, Any]]] = {}
    hint_apis: dict[str, list[dict[str, Any]]] = {}
    for match in matches:
        target = fingerprint_apis if match["certainty"] == CERT_FINGERPRINT else hint_apis
        target.setdefault(match["api"], []).append(match)

    generating_symbols = {("pulseIn", "pulseIn"), ("pulseInLong", "pulseInLong"),
                          ("shiftOut", "shiftOut"), ("shiftIn", "shiftIn")}
    generated_apis: set[str] = set()
    unproven: dict[str, str] = {}

    for api, api_matches in sorted(fingerprint_apis.items()):
        sites = sorted({m["site"] for m in api_matches})
        if api == "SoftwareSerial":
            # Класс с объектом у пользователя: имя объекта не выдумываем никогда.
            add_library("SoftwareSerial", CERT_FINGERPRINT,
                        "probe_catalog:SoftwareSerial", sites)
            bundle.unsupported.append({
                "what": "SoftwareSerial", "detector": "probe_catalog",
                "why": "методы SoftwareSerial совпали с компиляторными пробами, но имя объекта "
                       "и вызовы begin/read/write статически не доказаны — генератором не создаются",
                "sites": sites,
            })
            continue
        wrappers = [m for m in api_matches if (api, m["symbol"]) in generating_symbols]
        if not wrappers:
            bundle.api_calls.append({
                "api": api, "certainty": CERT_FINGERPRINT,
                "pattern_id": f"probe_catalog:{api_matches[0]['symbol']}", "sites": sites})
            unproven[api] = (f"{api} распознан по отпечаткам проб, но без точного совпадения "
                             "обёртки вызов не генерируется")
            continue
        for match in wrappers:
            proved = False
            for call_site in sites_by_target.get(match["entry"], []):
                fields = _proved_catalog_call(api, call_site["regs"])
                if fields is None:
                    continue
                proved = True
                generated_apis.add(api)
                fields.update({"api": api, "certainty": CERT_FINGERPRINT,
                               "pattern_id": f"probe_catalog:{match['symbol']}",
                               "sites": [call_site["site"]]})
                _append_dedup_call(bundle, fields)
            if not proved:
                unproven[api] = (f"{api} распознан точно (отпечаток пробы), но аргументы ни одного "
                                 "вызова полностью не доказаны — вызов не генерируется")
        if api not in generated_apis:
            bundle.api_calls.append({
                "api": api, "certainty": CERT_FINGERPRINT,
                "pattern_id": f"probe_catalog:{api_matches[0]['symbol']}", "sites": sites})

    for api, why in sorted(unproven.items()):
        bundle.unsupported.append({
            "what": api, "detector": "probe_catalog", "why": why,
            "sites": sorted({m["site"] for m in fingerprint_apis.get(api, [])})})

    for api, api_matches in sorted(hint_apis.items()):
        if api in fingerprint_apis:
            continue
        sites = sorted({m["site"] for m in api_matches})
        bundle.api_calls.append({
            "api": api, "certainty": CERT_HINT,
            "pattern_id": f"probe_catalog_hint:{api_matches[0]['symbol']}",
            "jaccard": api_matches[0].get("jaccard"), "sites": sites})
        bundle.unsupported.append({
            "what": api, "detector": "probe_catalog",
            "why": "близкий, но не точный отпечаток пробы (hint): вызовы не генерируются",
            "sites": sites})


@dataclass
class EvidenceBundle:
    schema: int = EVIDENCE_SCHEMA
    generator: str = EVIDENCE_GENERATOR
    generator_version: str = EVIDENCE_GENERATOR_VERSION
    firmware_sha256: str = ""
    mcu: str = ""
    f_cpu: int = 16_000_000
    board_id: str = ""                       # выбранная пользователем плата (если есть)
    board_candidates: list[dict[str, Any]] = field(default_factory=list)
    arduino_core: dict[str, Any] = field(default_factory=dict)
    api_calls: list[dict[str, Any]] = field(default_factory=list)
    libraries: list[dict[str, Any]] = field(default_factory=list)
    user_functions: list[dict[str, Any]] = field(default_factory=list)
    vectors: list[dict[str, Any]] = field(default_factory=list)
    unsupported: list[dict[str, Any]] = field(default_factory=list)
    unresolved_pins: list[str] = field(default_factory=list)
    conflicts: list[str] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)
    native_status: list[dict[str, Any]] = field(default_factory=list)  # статусы лифтера native C++

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema": self.schema,
            "generator": self.generator,
            "generator_version": self.generator_version,
            "firmware_sha256": self.firmware_sha256,
            "mcu": self.mcu,
            "f_cpu": self.f_cpu,
            "board_id": self.board_id,
            "board_candidates": self.board_candidates,
            "arduino_core": self.arduino_core,
            "api_calls": self.api_calls,
            "libraries": self.libraries,
            "user_functions": self.user_functions,
            "vectors": self.vectors,
            "unsupported": self.unsupported,
            "unresolved_pins": self.unresolved_pins,
            "conflicts": self.conflicts,
            "notes": self.notes,
            **({"native_status": self.native_status} if self.native_status else {}),
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> "EvidenceBundle":
        known = set(cls.__dataclass_fields__)  # type: ignore[attr-defined]
        bundle = cls(**{k: v for k, v in data.items() if k in known})
        return bundle

    def generating_api_calls(self) -> list[dict[str, Any]]:
        """Только доказанные вызовы: hint/conflict генератор использовать не должен."""
        return [call for call in self.api_calls
                if call.get("certainty") in GENERATING_CERTAINTIES]

    def render_text(self) -> str:
        lines = [
            "Arduino: офлайн-доказательства (EvidenceBundle)",
            f"  MCU: {self.mcu}  F_CPU: {self.f_cpu}  SHA оригинала: {self.firmware_sha256 or '—'}",
        ]
        if self.board_candidates:
            lines.append("  Кандидаты платы:")
            for cand in self.board_candidates:
                why = "; ".join(cand.get("why", []))
                lines.append(f"    - {cand.get('board_id')} (уверенность {cand.get('confidence')}) {why}")
        else:
            lines.append("  Кандидаты платы: нет (MCU не соответствует ни одному пресету Arduino)")
        core = self.arduino_core
        lines.append(
            f"  Arduino Core: present={core.get('present')} confidence={core.get('confidence')} "
            f"init={core.get('init') or '—'} setup={core.get('setup') or '—'} loop={core.get('loop') or '—'}"
        )
        if self.api_calls:
            lines.append("  API (доказанные помечены *):")
            for call in self.api_calls:
                mark = "*" if call.get("certainty") in GENERATING_CERTAINTIES else " "
                extra = ""
                if call.get("pin_label"):
                    extra += f" пин {call['pin_label']}"
                if call.get("baud"):
                    extra += f" baud={call['baud']}"
                if call.get("address") is not None:
                    extra += f" addr={call['address']}"
                if isinstance(call.get("value"), int):
                    extra += f" value=0x{call['value']:02X}"
                if call.get("hz"):
                    extra += f" {call['hz']} Hz"
                if call.get("scl_hz"):
                    extra += f" SCL={call['scl_hz']} Hz"
                sites = ", ".join(call.get("sites", [])[:3])
                lines.append(f"    {mark} {call.get('api')} [{call.get('certainty')}] {extra} {sites}".rstrip())
        else:
            lines.append("  API: не доказано ни одного вызова")
        if self.unsupported:
            lines.append("  Не поддерживается / не доказано:")
            for item in self.unsupported[:20]:
                lines.append(f"    - {item.get('what')}: {item.get('why')} {', '.join(item.get('sites', [])[:2])}".rstrip())
        if self.conflicts:
            lines.append("  Конфликты доказательств:")
            for conflict in self.conflicts:
                lines.append(f"    ! {conflict}")
        if self.unresolved_pins:
            lines.append("  Неразрешённые пины:")
            for pin in self.unresolved_pins[:10]:
                lines.append(f"    - {pin}")
        lines.append("  Статус генератора по этим доказательствам: "
                     + ("PARTIAL (есть неподдержанное)" if self.unsupported else "CANDIDATE"))
        return "\n".join(lines) + "\n"


def _signature_items(signature_matches: Iterable[Any] | None) -> list[dict[str, Any]]:
    items: list[dict[str, Any]] = []
    for match in signature_matches or []:
        if isinstance(match, Mapping):
            items.append({
                "name": str(match.get("name") or ""),
                "address": str(match.get("address") or ""),
                "confidence": float(match.get("confidence") or 0.0),
            })
            continue
        rule = getattr(match, "rule", None)
        items.append({
            "name": str(getattr(rule, "name", "") or getattr(match, "name", "") or ""),
            "address": str(getattr(match, "func_addr", "") or getattr(match, "address", "") or ""),
            "confidence": float(getattr(match, "confidence", 0.0) or 0.0),
        })
    return items


def _arduino_pin_number(label: str, mcu: str = "", port: str = "", bit: int = -1) -> Optional[int]:
    """'D13 / PB5' -> 13; 'A0' -> None — на Mega 2560/1280 PF0..7 = A0..A7 =
    цифровые 54..61 и PK0..7 = A8..A15 = 62..69: метка «A0» для PF0 прятала
    настоящий цифровой пин (pinMode шага AccelStepper приходил с pin=null)."""
    head = label.split(" / ")[0].strip()
    match = re.fullmatch(r"D(\d+)", head)
    if match:
        return int(match.group(1))
    if (mcu or "").lower() in ("atmega2560", "atmega1280") and port in ("F", "K") and 0 <= bit <= 7:
        return 54 + bit if port == "F" else 62 + bit
    return None


def build_evidence(
    program: Optional[IRProgram],
    raw_asm: str = "",
    *,
    mcu_type: str = "",
    f_cpu: int = 16_000_000,
    board_id: str = "",
    firmware_sha256: str = "",
    pin_report: Optional[PinReport] = None,
    signature_matches: Iterable[Any] | None = None,
    strings: Iterable[str] | None = None,
    trusted_function_names: Mapping[int, str] | None = None,
    probe_catalog: Any = None,
) -> EvidenceBundle:
    """Собирает доказательства из IR/pin/сигнатур/доверенных имён.

    `trusted_function_names` — имена слоёв user/imported (не эвристики auto):
    только они могут доказать наличие Arduino Core по именам setup/loop.
    """
    mcu = (program.mcu_type if program else mcu_type) or mcu_type
    clock = int(program.f_cpu if program else f_cpu)
    bundle = EvidenceBundle(
        firmware_sha256=(firmware_sha256 or "").lower(),
        mcu=mcu, f_cpu=clock, board_id=board_id or "",
    )

    # --- плата ---------------------------------------------------------------
    preset = ARDUINO_BOARD_PRESETS.get(board_id) if board_id else None
    if preset is not None:
        matches = preset.get("mcu") == mcu
        bundle.board_candidates.append({
            "board_id": board_id,
            "confidence": 0.9 if matches else 0.4,
            "why": ["выбрана пользователем"] if matches else
                   [f"выбрана пользователем, но её MCU {preset.get('mcu')} ≠ {mcu}"],
        })
        if not matches:
            bundle.conflicts.append(
                f"Выбранная плата {board_id} рассчитана на {preset.get('mcu')}, "
                f"а прошивка собрана для {mcu}: выводы о пинах ненадёжны."
            )
    elif board_id:
        bundle.conflicts.append(f"Неизвестный board_id: {board_id}")
    else:
        for candidate_id, item in ARDUINO_BOARD_PRESETS.items():
            if item.get("mcu") == mcu:
                bundle.board_candidates.append({
                    "board_id": candidate_id, "confidence": 0.5,
                    # MCU — не плата: Uno/Nano/Pro Mini на одном 328P неразличимы без доп. данных.
                    "why": ["MCU совпадает с пресетом; конкретная плата без доп. данных не определена"],
                })
        if len(bundle.board_candidates) > 1:
            bundle.notes.append(
                "Несколько плат делят один MCU — номер пина в скетче зависит от выбора платы.")

    # --- функции и векторы -----------------------------------------------------
    trusted = {int(k): str(v) for k, v in (trusted_function_names or {}).items()}
    if program is not None:
        for entry, function in sorted(program.functions.items()):
            cluster = "reset" if function.is_reset else ("isr" if function.is_isr else "user")
            bundle.user_functions.append({
                "address": _hex(entry), "name": trusted.get(entry, function.name),
                "cluster": cluster,
            })
        for vector in program.vectors:
            bundle.vectors.append({
                "number": vector.number, "name": vector.name,
                "handler": _hex(vector.handler) if vector.handler is not None else None,
            })

    # --- Arduino Core ------------------------------------------------------------
    sigs = _signature_items(signature_matches)
    sig_names = {item["name"]: item for item in sigs if item["name"]}
    core: dict[str, Any] = {"present": False, "confidence": 0.0,
                            "init": None, "setup": None, "loop": None, "main": None}
    if program is not None:
        core["reset_entry"] = _hex(program.reset_address)
    init_sig = sig_names.get("arduino_init")
    if init_sig:
        core.update({"present": True, "confidence": 0.85, "init": init_sig["address"] or None})
    for entry, name in trusted.items():
        lowered = name.strip().lower()
        if lowered in {"setup", "loop", "main", "init"}:
            core[lowered if lowered != "main" else "main"] = _hex(entry)
            if not core["present"]:
                core.update({"present": True, "confidence": 0.7})
    bundle.arduino_core = core

    # --- API из сигнатур ---------------------------------------------------------
    seen_api: set[tuple[Any, ...]] = set()

    def add_api(api: str, certainty: str, **fields: Any) -> None:
        key = (api, fields.get("pin"), fields.get("baud"), certainty)
        if key in seen_api:
            return
        seen_api.add(key)
        entry = {"api": api, "certainty": certainty}
        entry.update(fields)
        bundle.api_calls.append(entry)

    for item in sigs:
        name = item["name"]
        sites = [item["address"]] if item["address"] else []
        if name == "millis":
            add_api("millis", CERT_FINGERPRINT, sites=sites, pattern_id="signature:millis")
        elif name == "delayMicroseconds":
            add_api("delayMicroseconds", CERT_FINGERPRINT, sites=sites, pattern_id="signature:delayMicroseconds")
        elif name in {"delay", "micros"}:
            add_api(name, CERT_FINGERPRINT, sites=sites, pattern_id=f"signature:{name}")
        elif name == "arduino_init":
            pass  # учтено в arduino_core
        elif name:
            bundle.notes.append(
                f"Сигнатура {name}@{item['address'] or '?'} не переводится в Arduino API автоматически.")

    # --- API из pin-анализа --------------------------------------------------------
    if pin_report is not None:
        if not pin_report.supported:
            bundle.unsupported.append({
                "what": "pin-анализ", "why": f"не поддерживается для {pin_report.mcu_type}",
                "sites": [],
            })
        bundle.unresolved_pins = list(pin_report.unresolved)
        for pin in pin_report.pins:
            actions = set(pin.sites)
            label = pin.name.split(" / ")[0]
            sites = sorted({site.text() for bucket in pin.sites.values() for site in bucket})[:5]
            arduino_number = _arduino_pin_number(pin.name, mcu=bundle.mcu, port=pin.port, bit=int(pin.bit))
            if "OUTPUT" in actions:
                add_api("pinMode", CERT_PIN_EXPLORER, mode="OUTPUT", pin=arduino_number,
                        pin_label=label, port=pin.port, bit=pin.bit, sites=sites,
                        pattern_id="pin_explorer:DDR")
            if "INPUT" in actions:
                mode = "INPUT_PULLUP" if "HIGH" in actions else "INPUT"
                add_api("pinMode", CERT_PIN_EXPLORER, mode=mode, pin=arduino_number,
                        pin_label=label, port=pin.port, bit=pin.bit, sites=sites,
                        pattern_id="pin_explorer:DDR-clear")
            if "analogRead" in actions:
                channel = pin.bit if pin.port == "ADC" else None
                add_api("analogRead", CERT_PIN_EXPLORER, channel=channel,
                        pin_label=label, port=pin.port, bit=pin.bit, sites=sites,
                        pattern_id="pin_explorer:ADC")
            if "PWM" in actions:
                # Значение ШИМ не доказано pin-анализом: analogWrite не выдумываем.
                bundle.unsupported.append({
                    "what": f"analogWrite({label})",
                    "why": "виден ШИМ-таймер пина, но значение/канал полностью не доказаны",
                    "sites": sites,
                })
            if "UART TX" in actions or "UART RX" in actions:
                # Сам по себе USART не доказывает Serial: нужен UBRR (ниже).
                pass

    # --- Serial.begin из UBRR --------------------------------------------------------
    if program is not None:
        baud_candidates = scan_ubrr_baud(program)
        known = [c for c in baud_candidates if c.get("baud")]
        distinct = sorted({c["baud"] for c in known})
        if len(distinct) == 1:
            site = next(c for c in known if c["baud"] == distinct[0])
            add_api("Serial.begin", CERT_PATTERN, baud=distinct[0],
                    sites=[site["site"]] if site.get("site") else [],
                    pattern_id="serial_begin_ubrr")
            bundle.notes.append(f"UBRR={site['ubrr']} ({'U2X' if site['u2x'] else '1x'}) в {site['function']}")
        elif len(distinct) > 1:
            bundle.conflicts.append(
                f"Несколько разных скоростей USART: {distinct}. Serial.begin не подставляется.")
        elif baud_candidates:
            bundle.unsupported.append({
                "what": "Serial.begin",
                "why": "UBRR найден, но скорость не совпала ни с одним стандартным baud",
                "sites": [c["site"] for c in baud_candidates if c.get("site")],
            })

    # --- Волны 2–3: Wire/SPI/EEPROM/tone/Servo/attachInterrupt по регистрам ----------
    if program is not None:
        detector_events, detector_meta = _scan_register_detectors(program)
        detector_u16 = detector_meta.get("u16") or {}

        def add_detector_library(name: str, certainty: str, pattern_id: str, sites: list[str]) -> None:
            if any(lib.get("name") == name for lib in bundle.libraries):
                return
            bundle.libraries.append({"name": name, "certainty": certainty,
                                     "pattern_id": pattern_id, "sites": sites})

        spi = _detect_spi(detector_events)
        if spi is not None:
            bundle.api_calls.append({
                "api": "SPI.begin", "certainty": CERT_PATTERN,
                "pattern_id": "spi_spcr_spe_mstr", "sites": [spi["begin_site"]],
                "spi2x": bool(spi["spi2x"]),
            })
            add_detector_library("SPI", CERT_PATTERN, "spi_spcr_spe_mstr", [spi["begin_site"]])
            for value in sorted(spi["transfers"]):
                bundle.api_calls.append({
                    "api": "SPI.transfer", "certainty": CERT_PATTERN, "value": value,
                    "pattern_id": "spi_spdr_write", "sites": spi["transfers"][value][:3],
                })
            if spi["unknown_sites"]:
                bundle.unsupported.append({
                    "what": "SPI.transfer", "detector": "spi",
                    "why": "запись в SPDR видна, но передаваемое значение статически не доказано",
                    "sites": spi["unknown_sites"][:3],
                })

        wire = _detect_wire(detector_events, clock)
        if wire is not None:
            bundle.api_calls.append({
                "api": "Wire.begin", "certainty": CERT_PATTERN,
                "pattern_id": "wire_twcr_twen", "sites": [wire["begin_site"]],
                "scl_hz": wire["scl_hz"],
            })
            add_detector_library("Wire", CERT_PATTERN, "wire_twcr_twen", [wire["begin_site"]])
            if wire["scl_hz"] == 400000:
                bundle.api_calls.append({
                    "api": "Wire.setClock", "certainty": CERT_PATTERN, "hz": 400000,
                    "pattern_id": "wire_twbr_twsr_400k", "sites": [wire["begin_site"]],
                })
            elif wire["scl_raw"] is not None:
                bundle.notes.append(
                    f"SCL по TWBR/TWSR ≈ {wire['scl_raw']} Гц (стандартным 100/400 кГц не равно — "
                    "Wire.setClock не генерируется).")
            if wire["twdr_sites"]:
                bundle.unsupported.append({
                    "what": "Wire: транзакция TWI", "detector": "wire",
                    "why": "записи в TWDR видны, но адрес/направление/полная последовательность транзакции не доказаны",
                    "sites": wire["twdr_sites"][:3],
                })

        for op in _detect_eeprom(detector_events):
            if op["kind"] == "write" and op["address"] is not None and op["value"] is not None:
                if not any(c.get("api") == "EEPROM.write" and c.get("address") == op["address"]
                           and c.get("value") == op["value"] for c in bundle.api_calls):
                    bundle.api_calls.append({
                        "api": "EEPROM.write", "certainty": CERT_PATTERN,
                        "address": op["address"], "value": op["value"],
                        "pattern_id": "eeprom_eempe_eepe", "sites": [op["site"]],
                    })
            elif op["kind"] == "read" and op["address"] is not None:
                if not any(c.get("api") == "EEPROM.read" and c.get("address") == op["address"]
                           for c in bundle.api_calls):
                    bundle.api_calls.append({
                        "api": "EEPROM.read", "certainty": CERT_PATTERN,
                        "address": op["address"],
                        "pattern_id": "eeprom_eere", "sites": [op["site"]],
                    })
            else:
                bundle.unsupported.append({
                    "what": f"EEPROM.{op['kind']}", "detector": "eeprom",
                    "why": "последовательность EECR видна, но адрес/значение статически не доказаны",
                    "sites": [op["site"]],
                })
        if any(c.get("api") in ("EEPROM.write", "EEPROM.read") for c in bundle.api_calls) \
                or any(u.get("detector") == "eeprom" for u in bundle.unsupported):
            add_detector_library("EEPROM", CERT_PATTERN, "eeprom_eempe_eepe",
                             [c.get("sites", [""])[0] for c in bundle.api_calls
                              if c.get("api", "").startswith("EEPROM.")][:1])

        tone = _detect_tone(detector_events, program)
        if tone is not None:
            # Только hint: без компиляторных проб Timer2-периодика не отличима
            # от tone() достоверно; генератор вызов не подставляет (см. unsupported).
            bundle.api_calls.append({
                "api": "tone", "certainty": CERT_HINT,
                "pattern_id": "tone_timer2_compa_isr_hint", "sites": tone["sites"],
                "handler": tone["handler"],
            })
            bundle.unsupported.append({
                "what": "tone", "detector": "tone",
                "why": "подсказка-похожий отпечаток tone (Timer2 COMPA ISR с дёргающимся пином) есть, "
                      "но пин/частота/длительность вызова статически не доказаны — вызов не генерируется",
                "sites": tone["sites"][:3],
            })

        for attach in _detect_attach_interrupt(detector_events, program):
            bundle.api_calls.append({
                "api": "attachInterrupt", "certainty": CERT_FINGERPRINT,
                "interrupt": attach["interrupt"], "mode": attach["mode"],
                "pattern_id": "extint_eimsk_eicr", "sites": attach["sites"],
                "handler": attach["handler"],
            })
            bundle.unsupported.append({
                "what": "attachInterrupt", "detector": "attach",
                "why": f"обработчик INT{attach['interrupt']} ({attach['handler']}) не перенесён генератором v1",
                "sites": attach["sites"],
            })

        servo = _detect_servo(detector_events, program, detector_u16)
        if servo is not None:
            add_detector_library("Servo", CERT_FINGERPRINT, "servo_timer1_544_2400", servo["sites"])
            bundle.unsupported.append({
                "what": "Servo", "detector": "servo",
                "why": "отпечаток Servo (Timer1 + 544/2400) есть, но объект Servo и вызовы "
                      "attach/write статически не доказаны — не генерируются",
                "sites": servo["sites"],
            })

        # --- Компиляторный каталог API: точный дайджест пробы ->
        # fingerprint (+ вызов при доказанных аргументах), близость -> hint.
        # Без каталога (probe_catalog=False или нет файла на диске) — тишина:
        # эвристических детекторов pulseIn/shiftOut/shiftIn/SoftwareSerial нет.
        if probe_catalog is False:
            catalog_data: Mapping[str, Any] = {}
        elif probe_catalog is None:
            catalog_data = _load_probe_catalog()
        elif isinstance(probe_catalog, Mapping):
            catalog_data = probe_catalog
        else:
            catalog_data = _load_probe_catalog(probe_catalog)
        catalog_matches = _detect_catalog(program, catalog_data)
        if catalog_matches:
            _apply_catalog_matches(bundle, program, catalog_matches, add_detector_library)

    # --- строки: только подсказки -------------------------------------------------------
    string_hints = [str(s) for s in (strings or []) if str(s).strip()]
    if string_hints:
        bundle.notes.append(
            f"Строк прошивки найдено: {len(string_hints)} (используются только как подсказки, не как API).")

    # --- библиотека: каталог API покрыт регистровыми детекторами частично, остальное честно перечислено -----
    bundle.unsupported.append({
        "what": "прочие внешние библиотеки",
        "why": "Wire/SPI/EEPROM/Servo/tone/attachInterrupt — регистровые детекторы; "
              "pulseIn/shiftOut/shiftIn/SoftwareSerial — только по компиляторному каталогу "
              "отпечатков (core/analysis/arduino_catalog.json, docs/arduino_api_catalog.md): "
              "без каталога или без точного совпадения вызовы не генерируются",
        "sites": [],
    })
    if pin_report is not None:
        for raw in pin_report.unresolved:
            bundle.unsupported.append({"what": "пин/доступ", "why": raw, "sites": []})

    return bundle
