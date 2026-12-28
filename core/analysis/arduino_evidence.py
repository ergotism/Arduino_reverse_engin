# core/analysis/arduino_evidence.py
"""EvidenceBundle: доказательства до кода (реформа R2, PR-2 плана).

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

import re
from dataclasses import dataclass, field
from typing import Any, Iterable, Mapping, Optional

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


def _arduino_pin_number(label: str) -> Optional[int]:
    """'D13 / PB5' -> 13; 'A0'/'PB5' -> None (цифрового номера Arduino нет)."""
    head = label.split(" / ")[0].strip()
    match = re.fullmatch(r"D(\d+)", head)
    return int(match.group(1)) if match else None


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
            arduino_number = _arduino_pin_number(pin.name)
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

    # --- строки: только подсказки -------------------------------------------------------
    string_hints = [str(s) for s in (strings or []) if str(s).strip()]
    if string_hints:
        bundle.notes.append(
            f"Строк прошивки найдено: {len(string_hints)} (используются только как подсказки, не как API).")

    # --- библиотека: волна 1 каталога не доказывает внешние библиотеки ------------------
    bundle.unsupported.append({
        "what": "внешние библиотеки",
        "why": "каталог отпечатков волн 2–3 не построен; библиотека угадывается только по локальной папке пользователя",
        "sites": [],
    })
    if pin_report is not None:
        for raw in pin_report.unresolved:
            bundle.unsupported.append({"what": "пин/доступ", "why": raw, "sites": []})

    return bundle
