# core/analysis/arduino_emitter.py
"""Arduino-emitter: EvidenceBundle -> `.ino` (+ native `.cpp` рядом).

Жёсткие правила (fail-closed):
- API-вызовы генерируются **только** по доказанным записям evidence
  (`user/imported/fingerprint/pattern/pin_explorer`). `hint`/`conflict` —
  никогда: вместо вызова в коде остаётся `TODO` с адресом и причиной.
- `.ino` без доказанного Arduino Core не выдумывается: нужен явный
  `wrap_without_core=True` (действие пользователя в GUI), и тогда шапка
  честно предупреждает, что поведение чужого `main` не перенесено.
- Тело `loop()` генератор за пользователя не придумывает: в v1 там `TODO`
  со списком адресов функций (с native-статусами лифтера, где доступны)
  и указанием IR/native-артефактов. Поэтому статус почти всегда `PARTIAL` —
  это кандидат для доработки и проверки в SimulIDE, а не «готовый скетч».
- Детерминированность: в теле кода нет временных меток; метки — только
  в манифестах сборки.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any, Mapping, Optional

from core.analysis.arduino_evidence import GENERATING_CERTAINTIES, EvidenceBundle
from core.analysis.ir_native_cpp import lift_program
from core.mcu_profiles import board_fqbn, get_board_preset

EMITTER_GENERATOR = "arduino_emitter"
EMITTER_GENERATOR_VERSION = "1"

SKETCH_CANDIDATE_MARKER = "// RECONSTRUCTION_STATUS: OFFLINE_SKETCH_CANDIDATE"
SKETCH_PARTIAL_MARKER = "// RECONSTRUCTION_STATUS: PARTIAL_SKETCH"
NATIVE_PARTIAL_MARKER = "// RECONSTRUCTION_STATUS: PARTIAL_NATIVE_CPP"


@dataclass
class SketchEmitResult:
    ino_code: Optional[str]
    native_code: str
    status: str                       # "PARTIAL" | "CANDIDATE"
    problems: list[str] = field(default_factory=list)
    unsupported: list[dict[str, Any]] = field(default_factory=list)
    used_api: list[str] = field(default_factory=list)


def _as_bundle(evidence: EvidenceBundle | Mapping[str, Any]) -> EvidenceBundle:
    return evidence if isinstance(evidence, EvidenceBundle) else EvidenceBundle.from_dict(evidence)


# Число аналоговых входов A0..A{n-1} у штатных variant Arduino для MCU пресетов.
_ANALOG_INPUT_COUNTS = {"atmega328p": 6, "atmega168p": 6, "atmega2560": 16, "atmega1280": 8}


def _pin_arg(call: Mapping[str, Any], mcu: str = "") -> str | None:
    """Аргумент пина для Arduino API: цифровой номер или A<канал>; иначе None."""
    if call.get("api") == "analogRead":
        channel = call.get("channel")
        if channel is None:
            return None
        return f"A{channel}"
    pin = call.get("pin")
    if isinstance(pin, int):
        return str(pin)
    # Аналоговый пин как цифровой: метка A<N> — валидный макрос там, где
    # вариант платы его определяет (Uno/Nano — A0..A5, Mega2560 — A0..A15).
    # Без известного MCU границу не выдумываем — остаётся отказ эмиттера.
    label = str(call.get("pin_label") or "")
    match = re.fullmatch(r"A(\d+)", label)
    if match and int(match.group(1)) < _ANALOG_INPUT_COUNTS.get(mcu.lower(), 0):
        return label
    match = re.fullmatch(r"D(\d+)", label)
    return match.group(1) if match else None


def is_sketch_source(code: str) -> bool:
    return SKETCH_CANDIDATE_MARKER in str(code or "") or SKETCH_PARTIAL_MARKER in str(code or "")


def emit_sketch(
    evidence: EvidenceBundle | Mapping[str, Any],
    *,
    project_name: str = "sketch",
    board_id: str = "",
    fqbn: str = "",
    wrap_without_core: bool = False,
    program: Any = None,
) -> SketchEmitResult:
    """Генерирует `.ino` и `native.cpp` строго по доказательствам."""
    bundle = _as_bundle(evidence)
    board = board_id or bundle.board_id
    preset = get_board_preset(board) or {}
    resolved_fqbn = fqbn or board_fqbn(board) or ""
    mcu = bundle.mcu or str(preset.get("mcu") or "")
    core_present = bool((bundle.arduino_core or {}).get("present"))
    problems: list[str] = []
    unsupported: list[dict[str, Any]] = list(bundle.unsupported)

    generating = bundle.generating_api_calls()
    if bundle.conflicts:
        # Fail-closed: при конфликте старших доказательств ни один API-вызов
        # не подставляется — иначе скетч молча выдумал бы плату/пины.
        problems.append("Есть конфликты доказательств — генерация по ним запрещена: "
                        + "; ".join(bundle.conflicts[:3]))
        generating = []

    ino_code: str | None = None
    used_api: list[str] = []

    def header(marker: str, title: str) -> list[str]:
        lines = [
            f"// {title} — сгенерировано офлайн по доказательствам из HEX.",
            marker,
            f"// MCU: {mcu}  F_CPU: {bundle.f_cpu}  Плата: {board or 'не определена'}  "
            f"FQBN: {resolved_fqbn or 'не выбран'}",
            f"// SHA оригинала: {bundle.firmware_sha256 or 'не зафиксирован'}",
            f"// Генератор: {EMITTER_GENERATOR} v{EMITTER_GENERATOR_VERSION}  "
            f"EvidenceBundle schema={bundle.schema}",
        ]
        if not core_present:
            lines.append("// ВНИМАНИЕ: Arduino Core в прошивке НЕ доказан; скетч обёрнут явно "
                         "по действию пользователя, поведение исходного main() не перенесено.")
        if unsupported:
            lines.append(f"// Неподдержанного: {len(unsupported)} (см. TODO ниже и evidence.json)")
        return lines

    # --- setup() из доказанных pinMode / Serial.begin -------------------------
    setup_lines: list[str] = []
    seen_setup: set[tuple[str, Any]] = set()
    for call in generating:
        api = call.get("api")
        if api == "pinMode":
            arg = _pin_arg(call, mcu)
            mode = call.get("mode") or "INPUT"
            key = ("pinMode", arg, mode)
            if arg is None:
                problems.append(f"pinMode для пина {call.get('pin_label') or '?'} пропущен: "
                                "цифровой номер платы не доказан (есть только порт/бит).")
                unsupported.append({"what": f"pinMode({call.get('pin_label')})",
                                    "why": "номер пина платы не доказан", "sites": call.get("sites", [])})
                continue
            if key in seen_setup:
                continue
            seen_setup.add(key)
            setup_lines.append(f"  pinMode({arg}, {mode});  // {call.get('pattern_id', '')} "
                               f"{' '.join(call.get('sites', [])[:1])}".rstrip())
            used_api.append("pinMode")
        elif api == "Serial.begin":
            baud = call.get("baud")
            if baud:
                setup_lines.append(f"  Serial.begin({int(baud)});  // UBRR-доказательство "
                                   f"{' '.join(call.get('sites', [])[:1])}".rstrip())
                used_api.append("Serial.begin")
        elif api == "Wire.begin":
            setup_lines.append("  Wire.begin();  // TWCR TWEN-доказательство "
                               f"{' '.join(call.get('sites', [])[:1])}".rstrip())
            used_api.append("Wire.begin")
        elif api == "Wire.setClock" and call.get("hz"):
            setup_lines.append(f"  Wire.setClock({int(call['hz'])});  // SCL по TWBR/TWSR "
                               f"{' '.join(call.get('sites', [])[:1])}".rstrip())
            used_api.append("Wire.setClock")
        elif api == "SPI.begin":
            setup_lines.append("  SPI.begin();  // SPCR SPE|MSTR-доказательство "
                               f"{' '.join(call.get('sites', [])[:1])}".rstrip())
            used_api.append("SPI.begin")

    # --- ISR-заглушки: тело не выдумываем --------------------------------------
    isr_lines: list[str] = []
    for vector in bundle.vectors:
        if not vector.get("handler"):
            continue
        isr_lines.append(
            f"// TODO: обработчик {vector.get('name')} по адресу {vector.get('handler')} "
            "не перенесён в v1 — тело см. в IR/native-артефакте."
        )
        unsupported.append({"what": f"ISR {vector.get('name')}",
                            "why": f"обработчик {vector.get('handler')} не перенесён генератором",
                            "sites": [vector.get("handler")]})

    # --- Доказанные вызовы регистровых детекторов в loop(): только с доказанными аргументами -------
    proven_loop_lines: list[str] = []
    for call in generating:
        api = call.get("api")
        site = " ".join(call.get("sites", [])[:1])
        if api == "EEPROM.write" and isinstance(call.get("address"), int) \
                and isinstance(call.get("value"), int):
            proven_loop_lines.append(
                f"  EEPROM.write({call['address']}, {call['value']});  // {call.get('pattern_id', '')} {site}".rstrip())
            used_api.append("EEPROM.write")
        elif api == "EEPROM.read" and isinstance(call.get("address"), int):
            proven_loop_lines.append(
                f"  EEPROM.read({call['address']});  // {call.get('pattern_id', '')} {site}".rstrip())
            used_api.append("EEPROM.read")
        elif api == "SPI.transfer" and isinstance(call.get("value"), int):
            proven_loop_lines.append(
                f"  SPI.transfer(0x{call['value']:02X});  // {call.get('pattern_id', '')} {site}".rstrip())
            used_api.append("SPI.transfer")
        elif api == "pulseIn" and isinstance(call.get("pin"), int) \
                and call.get("value_name") in ("HIGH", "LOW"):
            args = f"{call['pin']}, {call['value_name']}"
            if isinstance(call.get("timeout"), int):
                args += f", {call['timeout']}"
            proven_loop_lines.append(
                f"  pulseIn({args});  // {call.get('pattern_id', '')} {site}".rstrip())
            used_api.append("pulseIn")
        elif api == "pulseInLong" and isinstance(call.get("pin"), int) \
                and call.get("value_name") in ("HIGH", "LOW") \
                and isinstance(call.get("timeout"), int):
            proven_loop_lines.append(
                f"  pulseInLong({call['pin']}, {call['value_name']}, {call['timeout']});"
                f"  // {call.get('pattern_id', '')} {site}".rstrip())
            used_api.append("pulseInLong")
        elif api == "shiftOut" and call.get("bit_order") in ("MSBFIRST", "LSBFIRST") \
                and all(isinstance(call.get(k), int) for k in ("data_pin", "clock_pin", "value")):
            proven_loop_lines.append(
                f"  shiftOut({call['data_pin']}, {call['clock_pin']}, {call['bit_order']},"
                f" 0x{call['value']:02X});  // {call.get('pattern_id', '')} {site}".rstrip())
            used_api.append("shiftOut")
        elif api == "shiftIn" and call.get("bit_order") in ("MSBFIRST", "LSBFIRST") \
                and all(isinstance(call.get(k), int) for k in ("data_pin", "clock_pin")):
            proven_loop_lines.append(
                f"  (void)shiftIn({call['data_pin']}, {call['clock_pin']}, {call['bit_order']});"
                f"  // результат отброшен генератором v1; {call.get('pattern_id', '')} {site}".rstrip())
            used_api.append("shiftIn")

    # Лифтер считаем один раз: статусы нужны и списку loop(), и native-части ниже.
    lifted = None
    if program is not None:
        try:
            lifted = lift_program(program)
        except Exception as exc:
            # Молчаливый None прятал падение лифтера на реальной прошивке:
            # native.cpp оставался пустой обёрткой без единой строчки тел.
            problems.append(f"native-лифтинг не выполнен ({exc!r}) — тела в native.cpp не перенесены")
            lifted = None
    native_status_by_addr: dict[int, str] = {}
    if lifted is not None:
        for st in lifted.statuses:
            try:
                native_status_by_addr[int(str(st.get("entry")), 16)] = str(st.get("status"))
            except (TypeError, ValueError):
                continue

    # Корни пользовательского кода (setup/loop или монолитный main) — для
    # native.cpp: main обязан вызывать перенесённые тела, а не крутить
    # пустой цикл («222»: логика не воспроизводилась, был TODO и for(;;){}).
    roots_cls = None
    if program is not None:
        try:
            from core.analysis.user_code import classify_program

            roots_cls = classify_program(program)
        except Exception:
            roots_cls = None

    def _lift_defines(addr: Optional[int]) -> bool:
        if lifted is None or addr is None:
            return False
        return re.search(rf"\bfn_0x{addr:04X}\s*\([^)]*\)\s*\{{", lifted.code, re.S) is not None

    def _lift_prototype(addr: int) -> Optional[str]:
        if lifted is None:
            return None
        for line in lifted.code.splitlines():
            s = line.strip()
            if re.search(rf"\bfn_0x{addr:04X}\s*\(", s) and s.endswith(";") and "{" not in s \
                    and not s.startswith("//"):
                return s
        m = re.search(rf"^([^\n]*\bfn_0x{addr:04X}\s*\([^)]*\))", lifted.code, re.M)
        return (m.group(1).strip() + ";") if m else None

    user_funcs = [f for f in bundle.user_functions if f.get("cluster") == "user"]
    loop_todo = [
        "// TODO: тело loop() не восстановлено генератором автоматически.",
        "// Логика прошивки — в IR-скелете и native.cpp по адресам функций:",
    ]
    # Недоказанное регистровыми детекторами называем явно, но вызовы из него не генерируем.
    detector_todo = [
        f"// TODO ({item.get('detector')}): {item.get('what')} — {str(item.get('why') or '')[:150]}"
        for item in unsupported if item.get("detector")
    ]
    if detector_todo:
        loop_todo = detector_todo + loop_todo
    if roots_cls is not None and roots_cls.setup_addr is not None \
            and roots_cls.loop_addr is not None:
        loop_todo.insert(0,
                         f"// Тела setup @0x{roots_cls.setup_addr:04X} и loop "
                         f"@0x{roots_cls.loop_addr:04X} перенесены лифтером в native.cpp "
                         "(транслитерация, PARTIAL) — сюда не вставляются: Arduino IDE "
                         "подключает ядро, а готовый скетч с телами даёт ready_sketch.")
    shown = 0
    for func in user_funcs:
        if func.get("name") == "__bad_interrupt":  # заглушка векторов — не логика пользователя
            continue
        if shown >= 20:
            break
        shown += 1
        suffix = ""
        try:
            addr_int = int(str(func.get("address")), 16)
        except (TypeError, ValueError):
            addr_int = None
        if addr_int is not None and addr_int in native_status_by_addr:
            suffix = f" — {native_status_by_addr[addr_int]} (native.cpp)"
        loop_todo.append(f"//   {func.get('address')} {func.get('name')}{suffix}")
    eligible = sum(1 for f in user_funcs if f.get("name") != "__bad_interrupt")
    if eligible > shown:
        loop_todo.append(f"//   … и ещё {eligible - shown}")

    status = "PARTIAL"  # v1 никогда не доказывает тело loop(); CANDIDATE зарезервирован.

    if core_present or wrap_without_core:
        marker = SKETCH_PARTIAL_MARKER if status == "PARTIAL" else SKETCH_CANDIDATE_MARKER
        lines: list[str] = []
        lines += header(marker, f"Скетч «{project_name}» (кандидат, проверьте в SimulIDE перед прошивкой)")
        lines += ["", "#include <Arduino.h>"]
        for lib in bundle.libraries:
            if lib.get("certainty") in GENERATING_CERTAINTIES \
                    and lib.get("name") in ("Wire", "SPI", "EEPROM", "Servo", "SoftwareSerial"):
                include_line = f"#include <{lib['name']}.h>"
                if include_line not in lines:
                    lines.append(include_line)
        lines += [""]
        lines += ["void setup() {"]
        lines += setup_lines or ["  // TODO: ни один pinMode/Serial.begin не доказан — см. evidence.json"]
        lines += ["}", "", "void loop() {"]
        lines += proven_loop_lines
        lines += [f"  {line}" if not line.startswith("//") else line for line in loop_todo]
        lines += ["}"]
        if isr_lines:
            lines += [""] + isr_lines
        ino_code = "\n".join(lines) + "\n"
    else:
        problems.append(
            "Arduino Core не доказан, поэтому `.ino` не сгенерирован. "
            "Сгенерирован только native.cpp; явная обёртка в скетч доступна "
            "кнопкой генерации (wrap_without_core).")

    # --- native.cpp: те же доказанные инициализации, без Arduino Core ----------
    native_lines: list[str] = []
    native_lines += header(NATIVE_PARTIAL_MARKER,
                             f"Native C++ «{project_name}» (bare-metal, без Arduino Core)")
    native_lines += [
        "",
        "#include <avr/io.h>",
        "#include <avr/interrupt.h>",
        "",
        "#ifndef F_CPU",
        f"#define F_CPU {bundle.f_cpu}UL",
        "#endif",
        "",
        "static void reconstructed_init(void)",
        "{",
    ]
    seen_native: set[tuple[Any, ...]] = set()
    for call in generating:
        if call.get("api") != "pinMode":
            continue
        port, bit, mode = call.get("port"), call.get("bit"), call.get("mode")
        if not isinstance(port, str) or not isinstance(bit, int):
            continue
        key = (port, bit, mode)
        if key in seen_native:
            continue
        seen_native.add(key)
        masked = f"(1 << {bit})"
        if mode == "OUTPUT":
            native_lines.append(f"  DDR{port} |= {masked};  // пин {call.get('pin_label')} OUTPUT")
        elif mode == "INPUT_PULLUP":
            native_lines.append(f"  DDR{port} &= ~{masked};  // пин {call.get('pin_label')} INPUT")
            native_lines.append(f"  PORT{port} |= {masked};  // подтяжка включена")
        elif mode == "INPUT":
            native_lines.append(f"  DDR{port} &= ~{masked};  // пин {call.get('pin_label')} INPUT")
    if not seen_native:
        native_lines.append("  // TODO: ни один режим пина не доказан — см. evidence.json")
    native_lines += ["}", ""]

    # main(): если лифтер перенёс тела корней — вызываем их (setup один раз,
    # loop в бесконечном цикле; монолитный main — один вызов с его же петлёй).
    # Телами ниже в файле идут все функции лифта, включая вызываемые ядром.
    _setup_defined = roots_cls is not None and _lift_defines(roots_cls.setup_addr)
    _loop_defined = roots_cls is not None and _lift_defines(roots_cls.loop_addr)
    if _setup_defined and _loop_defined and not roots_cls.monolithic_main:
        for _a in {roots_cls.setup_addr, roots_cls.loop_addr}:
            _proto = _lift_prototype(int(_a))
            if _proto:
                native_lines.append(_proto)
        native_lines += [
            "// Тела setup()/loop() — транслитерация лифтера ниже в этом файле (PARTIAL):",
            "// регистровые имена и UNVERIFIED-места требуют ручной проверки по IR.",
            "int main(void)",
            "{",
            "  reconstructed_init();",
            f"  fn_0x{roots_cls.setup_addr:04X}();  // setup() @0x{roots_cls.setup_addr:04X}",
            "  for (;;) {",
            f"    fn_0x{roots_cls.loop_addr:04X}();  // loop() @0x{roots_cls.loop_addr:04X}",
            "  }",
            "  return 0;",
            "}",
            "",
        ]
    elif _setup_defined and roots_cls.monolithic_main:
        _proto = _lift_prototype(int(roots_cls.main_addr))
        if _proto:
            native_lines.append(_proto)
        native_lines += [
            "// Монолитный main() перенесён лифтером как тело ниже (PARTIAL);",
            "// бесконечный цикл уже внутри него.",
            "int main(void)",
            "{",
            "  reconstructed_init();",
            f"  fn_0x{roots_cls.main_addr:04X}();  // main @0x{roots_cls.main_addr:04X}",
            "  for (;;) { }",
            "  return 0;",
            "}",
            "",
        ]
    else:
        if roots_cls is not None and roots_cls.setup_addr is not None:
            native_lines.append(
                f"// Корни определены (setup @0x{roots_cls.setup_addr:04X}, loop "
                f"@0x{roots_cls.loop_addr:04X}), но лифтер их тел не перенёс "
                "(fallback_ir) — вызовы не генерируются.")
        native_lines += [
            "int main(void)",
            "{",
            "  reconstructed_init();",
            "  // TODO: основной цикл не восстановлен генератором — см. IR-скелет по адресам функций.",
            "  for (;;) { }",
            "  return 0;",
            "}",
            "",
        ]
    if isr_lines:
        native_lines += isr_lines + [""]

    # --- Native C++ lifter: доказуемые функции — телами, остальные —
    # комментариями fallback с причиной; статусы пишем в evidence.
    # (lifted уже посчитан выше для аннотации loop().)
    if lifted is not None:
        bundle.native_status = lifted.statuses
        native_lines += [""] + lifted.code.rstrip("\n").splitlines() + [""]

    return SketchEmitResult(
        ino_code=ino_code,
        native_code="\n".join(native_lines),
        status=status,
        problems=problems,
        unsupported=unsupported,
        used_api=sorted(set(used_api)),
    )
