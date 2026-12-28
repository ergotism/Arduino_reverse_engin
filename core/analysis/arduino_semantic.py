# core/analysis/arduino_semantic.py
"""Семантический ярус Arduino: готовый скетч с эвристическими догадками.

Осознанное ослабление fail-closed контракта доказанного эмиттера (решение
пользователя 2026-12-28): вместо пустого ``loop()`` + TODO здесь тело
восстанавливается по шаблонам инструкций — подсчитанные delay-циклы,
мигание бита порта вокруг задержки, чтения АЦП. Каждая догадка помечается
``UNVERIFIED sem_*`` с адресом сайта; файл целиком имеет статус UNVERIFIED
и никогда не выдаётся за доказанный. ``setup()`` при этом строится только
из доказанных вызовов evidence (как в строгом эмиттере), а доказанный
вариант по-прежнему лежит рядом (PARTIAL_SKETCH + native.cpp).
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any, Mapping, Optional

from core.analysis.arduino_emitter import _pin_arg
from core.analysis.arduino_evidence import EvidenceBundle
from core.analysis.dataflow import parse_imm, parse_reg
from core.analysis.ir_native_cpp import _sfr_maps
from core.mcu_profiles import board_fqbn, get_board_preset

SEMANTIC_GENERATOR = "arduino_semantic"
SEMANTIC_GENERATOR_VERSION = "1"
SEMANTIC_MARKER = "// RECONSTRUCTION_STATUS: SEMANTIC_SKETCH_UNVERIFIED"

_MIN_DELAY_US = 50            # короче — не задержка, а служебный цикл


@dataclass
class SemanticResult:
    ino_code: Optional[str]
    status: str = "UNVERIFIED"   # ярус догадок: доказанным не бывает никогда
    idioms: list[dict[str, Any]] = field(default_factory=list)
    problems: list[str] = field(default_factory=list)
    used_api: list[str] = field(default_factory=list)


def is_semantic_source(code: str) -> bool:
    return SEMANTIC_MARKER in str(code or "")


def _as_bundle(evidence: EvidenceBundle | Mapping[str, Any]) -> EvidenceBundle:
    return evidence if isinstance(evidence, EvidenceBundle) else EvidenceBundle.from_dict(evidence)


def _target_int(record: Mapping[str, Any]) -> Optional[int]:
    target = record.get("target")
    if target is None:
        return None
    try:
        return int(str(target), 0)
    except (TypeError, ValueError):
        return None


def _sequence(program: Any, entry: int) -> list[tuple[int, str, list[str], Mapping[str, Any]]]:
    """Инструкции функции по возрастанию адреса: (addr, mnemonic, operands, record)."""
    function = program.functions.get(entry)
    if function is None:
        return []
    out = []
    for address in sorted(function.addresses):
        record = program.records.get(address)
        if not record:
            continue
        mnemonic = str(record.get("mnemonic", "")).lower()
        if mnemonic:
            ops = [str(op).strip() for op in record.get("operands", [])]
            out.append((int(address), mnemonic, ops, record))
    return out


def _sfr_name(record: Mapping[str, Any], mnemonic: str, data_map: dict, io_map: dict) -> Optional[str]:
    """Имя SFR из memory_effects анализа; запасной путь — карты адресов по операнду."""
    for effect in record.get("memory_effects") or []:
        detail = str(effect.get("detail") or "")
        if detail and not detail.startswith(("0x", "0X")):
            return detail
    ops = record.get("operands") or []
    addr = None
    if mnemonic in ("in", "lds") and len(ops) >= 2:
        addr = parse_imm(str(ops[1]))
    elif mnemonic in ("out", "sts", "sbi", "cbi") and ops:
        addr = parse_imm(str(ops[0]))
    if addr is not None:
        return io_map.get(addr) or data_map.get(addr)
    return None


def _const_before(seq, idx: int, reg: Optional[int]) -> Optional[int]:
    """Известная константа регистра перед инструкцией idx (только ldi без перезаписи)."""
    if reg is None:
        return None
    value: Optional[int] = None
    for j in range(idx):
        _addr, mnemonic, ops, _record = seq[j]
        if not ops:
            continue
        if mnemonic == "ldi" and len(ops) >= 2 and parse_reg(ops[0]) == reg:
            imm = parse_imm(ops[1])
            value = (imm & 0xFF) if imm is not None else None
            continue
        # Прочие записи первого операнда константу сносят; out/sts/push регистр не пишут.
        if parse_reg(ops[0]) == reg and not mnemonic.startswith("br") and mnemonic not in (
                "rjmp", "jmp", "call", "rcall", "ret", "reti", "push", "out", "st", "sts"):
            value = None
    return value


def _delay_line(us: int) -> str:
    if us >= 1500:
        return f"delay({max(1, round(us / 1000))});"
    return f"delayMicroseconds({us});"


def _find_delay_loops(seq, f_cpu: int) -> dict[int, tuple[int, int]]:
    """Подсчитанные циклы: {индекс начала: (индекс после цикла, микросекунды)}.

    Шаблоны классического AVR: ``ldi rN,K; dec rN; brne`` (3 цикла/итерация)
    и 16-битный ``ldi/subi/sbci/brne`` (4 цикла). Вложенные циклы оцениваются
    по внутреннему — занижение отражено в шапке скетча.
    """
    found: dict[int, tuple[int, int]] = {}
    if f_cpu <= 0:
        return found
    n = len(seq)

    def reg_of(index: int) -> Optional[int]:
        return parse_reg(seq[index][2][0]) if seq[index][2] else None

    def imm_of(index: int, operand: int = 1) -> Optional[int]:
        ops = seq[index][2]
        return parse_imm(ops[operand]) if len(ops) > operand else None

    index = 0
    while index < n:
        cycles = None
        span = 0
        if (seq[index][1] == "ldi" and index + 4 < n and seq[index + 1][1] == "ldi"
                and seq[index + 2][1] == "subi" and seq[index + 3][1] == "sbci"
                and seq[index + 4][1] == "brne"):
            reg = reg_of(index)
            lo, hi = imm_of(index), imm_of(index + 1)
            if (reg is not None and reg_of(index + 1) == reg + 1 and reg_of(index + 2) == reg
                    and reg_of(index + 3) == reg + 1 and imm_of(index + 2) == 1
                    and imm_of(index + 3) == 0 and lo is not None and hi is not None
                    and _target_int(seq[index + 4][3]) == seq[index + 2][0]):
                count = (lo & 0xFF) | ((hi & 0xFF) << 8)
                cycles, span = 4 * (count or 65536), 5
        if cycles is None and seq[index][1] == "ldi" and index + 2 < n \
                and seq[index + 2][1] == "brne":
            reg = reg_of(index)
            head_ok = (seq[index + 1][1] == "dec" and reg_of(index + 1) == reg) or (
                seq[index + 1][1] == "subi" and reg_of(index + 1) == reg and imm_of(index + 1) == 1)
            value = imm_of(index)
            if (reg is not None and head_ok and value is not None
                    and _target_int(seq[index + 2][3]) == seq[index + 1][0]):
                cycles, span = 3 * ((value & 0xFF) or 256), 3
        if cycles is not None:
            us = cycles * 1_000_000 // f_cpu
            if us >= _MIN_DELAY_US:
                found[index] = (index + span, us)
            index += span
            continue
        index += 1
    return found


def _port_letter(name: str) -> Optional[str]:
    upper = name.upper()
    if upper.startswith("PORT"):
        upper = upper[4:]
    return upper[:1] if upper[:1].isalpha() else None


@dataclass
class _IdiomLine:
    index: int          # позиция в последовательности функции (порядок вывода)
    text: str
    pattern_id: str
    site: int


def _function_idioms(
    seq, *, f_cpu: int, mcu: str, pin_map: dict[tuple[str, int], str],
    data_map: dict, io_map: dict,
) -> list[_IdiomLine]:
    """Все распознанные идиомы одной функции в порядке следования инструкций."""
    lines: list[_IdiomLine] = []
    if not seq:
        return lines
    delays = _find_delay_loops(seq, f_cpu)
    mux_mask = 0x1F if any(tag in mcu.lower() for tag in ("2560", "1280")) else 0x0F

    # --- События записи в PORTx/PINx: (idx, буква порта, бит, 1 | 0 | None=toggle)
    events: list[tuple[int, str, int, Optional[int]]] = []
    admux_channel: Optional[int] = None
    analog_seen: set[int] = set()
    for idx, (addr, mnemonic, ops, record) in enumerate(seq):
        name = _sfr_name(record, mnemonic, data_map, io_map)
        if name is None:
            continue
        upper = name.upper()
        if upper.startswith(("PORT", "PIN")):
            letter = _port_letter(name)
            if letter is None:
                continue
            is_pin = upper.startswith("PIN")
            if mnemonic in ("sbi", "cbi") and len(ops) >= 2 and not is_pin:
                bit = parse_imm(ops[1])
                if bit is not None:
                    events.append((idx, letter, bit & 7, 1 if mnemonic == "sbi" else 0))
            elif mnemonic in ("out", "sts") and len(ops) >= 2:
                value = _const_before(seq, idx, parse_reg(ops[1]))
                if value is None:
                    continue
                if is_pin:
                    for bit in range(8):
                        if value & (1 << bit):
                            events.append((idx, letter, bit, None))
                else:
                    bits = [b for b in range(8) if value & (1 << b)]
                    clear = [b for b in range(8) if not (value & (1 << b))]
                    if len(bits) == 1:
                        events.append((idx, letter, bits[0], 1))
                    elif len(clear) == 1:
                        events.append((idx, letter, clear[0], 0))
            continue
        if upper == "ADMUX" and mnemonic in ("out", "sts") and len(ops) >= 2:
            value = _const_before(seq, idx, parse_reg(ops[1]))
            if value is not None:
                admux_channel = value & mux_mask
            continue
        if upper in ("ADCL", "ADCH") and mnemonic in ("in", "lds") \
                and admux_channel is not None and admux_channel not in analog_seen:
            analog_seen.add(admux_channel)
            lines.append(_IdiomLine(
                idx, f"(void)analogRead(A{admux_channel});", "sem_analog_read", addr))

    consumed_delays: set[int] = set()

    def delay_between(lo: int, hi: int) -> Optional[tuple[int, int]]:
        for start in sorted(delays):
            if lo < start < hi and start not in consumed_delays:
                consumed_delays.add(start)
                return start, delays[start][1]
        return None

    def write_line(letter: str, bit: int, value: int) -> str:
        pin_arg = pin_map.get((letter, bit))
        if pin_arg is not None:
            return f"digitalWrite({pin_arg}, {'HIGH' if value else 'LOW'});"
        if value:
            return f"PORT{letter} |= (1 << {bit});"
        return f"PORT{letter} &= ~(1 << {bit});"

    by_bit: dict[tuple[str, int], list[tuple[int, Optional[int]]]] = {}
    for idx, letter, bit, value in events:
        by_bit.setdefault((letter, bit), []).append((idx, value))

    for (letter, bit), bit_events in by_bit.items():
        for pos, (idx, value) in enumerate(bit_events):
            addr = seq[idx][0]
            if value is None:
                lines.append(_IdiomLine(
                    idx,
                    f"// UNVERIFIED sem_toggle: запись в PIN{letter}{bit} переключает вывод; "
                    f"уровень не восстановлен (см. native.cpp) @0x{addr:04X}",
                    "sem_toggle", addr))
                continue
            lines.append(_IdiomLine(idx, write_line(letter, bit, value), "sem_blink", addr))
            nxt = bit_events[pos + 1][0] if pos + 1 < len(bit_events) else len(seq) + 1
            found = delay_between(idx, nxt)
            if found is not None:
                d_start, us = found
                lines.append(_IdiomLine(
                    d_start, _delay_line(us), "sem_delay_loop", seq[d_start][0]))

    for start in sorted(delays):
        if start not in consumed_delays:
            _end, us = delays[start]
            lines.append(_IdiomLine(start, _delay_line(us), "sem_delay_loop", seq[start][0]))

    lines.sort(key=lambda item: item.index)
    return lines


def _pin_bindings(bundle: EvidenceBundle, mcu: str) -> dict[tuple[str, int], str]:
    """(буква порта, бит) -> аргумент пина Arduino, по pinMode-вызовам ВСЕХ уровней.

    Семантический ярус вправе пользоваться и подсказками: привязка помечается
    догадкой вместе со всей строкой мигания.
    """
    bindings: dict[tuple[str, int], str] = {}
    for call in bundle.api_calls:
        port = str(call.get("port") or "").upper()
        if port.startswith("PORT"):
            port = port[4:]
        bit = call.get("bit")
        if len(port) != 1 or not isinstance(bit, int):
            continue
        arg = _pin_arg(call, mcu)
        if arg is None and isinstance(call.get("pin"), int):
            arg = str(call["pin"])
        if arg is not None:
            bindings.setdefault((port, bit & 7), arg)
    return bindings


def _sanitize_name(name: str, entry: int, taken: set[str]) -> str:
    cleaned = re.sub(r"\W", "_", str(name or "")) or f"sub_{entry:04X}"
    if cleaned[0].isdigit():
        cleaned = f"fn_{cleaned}"
    base, suffix = cleaned, 2
    while cleaned in taken:
        cleaned = f"{base}_{suffix}"
        suffix += 1
    taken.add(cleaned)
    return cleaned


def _loop_candidate(program: Any, entries: list[int]) -> Optional[int]:
    """Функция loop(): доверенное имя — первая улика; иначе обратный безусловный
    переход внутри функции (+ вызов из reset-цепочки)."""
    best: Optional[int] = None
    best_score = -1
    reset_fn = program.functions.get(program.reset_address)
    reset_callees = set(getattr(reset_fn, "callees", ()) or ()) if reset_fn else set()
    for entry in sorted(entries):
        function = program.functions[entry]
        score = 0
        if str(getattr(function, "name", "")).lower() == "loop":
            score += 10
        if entry in reset_callees:
            score += 1
        for addr, mnemonic, _ops, record in _sequence(program, entry):
            target = _target_int(record)
            if mnemonic in ("rjmp", "jmp") and target is not None and entry <= target <= addr:
                score += 2
                break
        if score > best_score:
            best, best_score = entry, score
    return best if best_score > 0 else None


def _format_idiom_line(item: _IdiomLine) -> str:
    """Строка идиомы: код + обязательная пометка догадки с адресом сайта."""
    if item.text.startswith("//"):
        return item.text
    return f"{item.text}  // UNVERIFIED {item.pattern_id} @0x{item.site:04X}"


def emit_semantic_sketch(
    evidence: EvidenceBundle | Mapping[str, Any],
    *,
    project_name: str = "sketch",
    board_id: str = "",
    fqbn: str = "",
    program: Any = None,
) -> SemanticResult:
    """Готовый скетч: setup() доказан, тело loop()/хелперов — догадки по шаблонам."""
    bundle = _as_bundle(evidence)
    board = board_id or bundle.board_id
    preset = get_board_preset(board) or {}
    resolved_fqbn = fqbn or board_fqbn(board) or ""
    mcu = bundle.mcu or str(preset.get("mcu") or "")
    f_cpu = int(getattr(program, "f_cpu", 0) or bundle.f_cpu or 16_000_000)
    problems: list[str] = []
    idioms: list[dict[str, Any]] = []
    used_api: list[str] = []

    core_present = bool((bundle.arduino_core or {}).get("present"))
    if not core_present:
        problems.append("Arduino Core в прошивке не доказан: семантический скетч всё равно "
                        "сгенерирован явно (действие пользователя), но его main() не перенесён.")

    # --- setup(): только доказанные вызовы, как в строгом эмиттере -------------
    generating = bundle.generating_api_calls()
    if bundle.conflicts:
        generating = []
        problems.append("Есть конфликты доказательств — доказуемые вызовы в setup() не вставлены: "
                        + "; ".join(bundle.conflicts[:2]))
    setup_lines: list[str] = []
    seen_setup: set[tuple[str, Any]] = set()
    includes: list[str] = []
    for call in generating:
        api = call.get("api")
        site = " ".join(call.get("sites", [])[:1])
        if api == "pinMode":
            arg = _pin_arg(call, mcu)
            mode = call.get("mode") or "INPUT"
            if arg is None or ("pinMode", arg, mode) in seen_setup:
                continue
            seen_setup.add(("pinMode", arg, mode))
            setup_lines.append(
                f"  pinMode({arg}, {mode});  // {call.get('pattern_id', '')} {site}".rstrip())
            used_api.append("pinMode")
        elif api == "Serial.begin" and call.get("baud"):
            setup_lines.append(f"  Serial.begin({int(call['baud'])});  // UBRR {site}".rstrip())
            used_api.append("Serial.begin")
        elif api == "Wire.begin":
            setup_lines.append(f"  Wire.begin();  // TWCR {site}".rstrip())
            used_api.append("Wire.begin")
            if "#include <Wire.h>" not in includes:
                includes.append("#include <Wire.h>")
        elif api == "Wire.setClock" and call.get("hz"):
            setup_lines.append(f"  Wire.setClock({int(call['hz'])});  // TWBR {site}".rstrip())
            used_api.append("Wire.setClock")
            if "#include <Wire.h>" not in includes:
                includes.append("#include <Wire.h>")
        elif api == "SPI.begin":
            setup_lines.append(f"  SPI.begin();  // SPCR {site}".rstrip())
            used_api.append("SPI.begin")
            if "#include <SPI.h>" not in includes:
                includes.append("#include <SPI.h>")

    # --- Тело: шаблоны инструкций по функциям IR --------------------------------
    data_map, io_map = _sfr_maps(mcu)
    pin_map = _pin_bindings(bundle, mcu)
    helper_blocks: list[str] = []
    helper_calls: list[str] = []
    loop_body: list[str] = []
    taken_names: set[str] = {"setup", "loop", "main"}

    if program is not None and getattr(program, "functions", None):
        entries = [
            entry for entry in sorted(program.functions)
            if not program.functions[entry].is_reset
            and not program.functions[entry].is_isr
            and str(program.functions[entry].name) != "__bad_interrupt"
        ]
        candidate = _loop_candidate(program, entries)
        for entry in entries:
            function = program.functions[entry]
            seq = _sequence(program, entry)
            found = _function_idioms(
                seq, f_cpu=f_cpu, mcu=mcu, pin_map=pin_map,
                data_map=data_map, io_map=io_map)
            name = _sanitize_name(str(function.name), entry, taken_names)
            for item in found:
                idioms.append({
                    "pattern_id": item.pattern_id,
                    "site": f"0x{item.site:04X}",
                    "function": name,
                    "address": f"0x{entry:04X}",
                    "line": item.text,
                })
            if entry == candidate:
                for item in found:
                    loop_body.append(f"  {_format_idiom_line(item)}")
                if not found:
                    loop_body.append(
                        f"  // UNVERIFIED sem_loop_body: тело функции 0x{entry:04X} не распознано; "
                        "см. native.cpp")
                continue
            helper_lines = [f"static void {name}() {{"]
            if found:
                helper_lines.extend(f"  {_format_idiom_line(item)}" for item in found)
            else:
                helper_lines.append(
                    f"  // UNVERIFIED: тело 0x{entry:04X} не распознано; см. native.cpp")
            helper_lines.append("}")
            helper_blocks.append("\n".join(helper_lines))
            helper_calls.append(name)
        if candidate is None and helper_calls:
            loop_body = [f"  {name}();  // UNVERIFIED: порядок вызовов — догадка генератора"
                         for name in helper_calls]
        elif candidate is not None and helper_calls:
            loop_body.append(
                "  // UNVERIFIED: остальные функции выше не вызываются — их вызовы в теле "
                "loop() не восстановлены (см. native.cpp)")
    if not loop_body:
        loop_body.append("// UNVERIFIED: тело loop() не восстановлено (нет IR или шаблонов); "
                         "см. строгий скетч и native.cpp")

    lines = [
        "// Семантический скетч: setup() доказан по evidence; ТЕЛО — догадки по шаблонам.",
        SEMANTIC_MARKER,
        "// UNVERIFIED: строки с sem_* угаданы (эвристика), поведение НЕ доказано. Проверяйте",
        "// в SimulIDE; доказанный вариант — PARTIAL_SKETCH-скетч и native.cpp рядом.",
        "// Оценки delay — по циклам подсчитанных циклов; вложенные циклы занижены.",
        f"// MCU: {mcu}  F_CPU: {f_cpu}  Плата: {board or 'не определена'}  "
        f"FQBN: {resolved_fqbn or 'не выбран'}",
        f"// SHA оригинала: {bundle.firmware_sha256 or 'не зафиксирован'}",
        f"// Генератор: {SEMANTIC_GENERATOR} v{SEMANTIC_GENERATOR_VERSION}  "
        f"EvidenceBundle schema={bundle.schema}",
    ]
    if not core_present:
        lines.append("// ВНИМАНИЕ: Arduino Core в прошивке НЕ доказан; поведение исходного "
                     "main() не перенесено.")
    if idioms:
        lines.append(f"// Догадок: {len(idioms)} (см. пометки sem_* в коде)")
    lines.append("")
    lines.append("#include <Arduino.h>")
    lines.extend(includes)
    lines.append("")
    lines.append("void setup() {")
    lines.extend(setup_lines or ["  // доказанных инициализаций не найдено"])
    lines.append("}")
    lines.append("")
    for block in helper_blocks:
        lines.append(block)
        lines.append("")
    lines.append("void loop() {")
    lines.extend(loop_body)
    lines.append("}")
    lines.append("")

    return SemanticResult(
        ino_code="\n".join(lines), idioms=idioms, problems=problems, used_api=used_api)
