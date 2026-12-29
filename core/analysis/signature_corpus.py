"""
Каталог учебных скетчей для автоматического наращивания базы сигнатур.

Идея корпусного метода: по одному скетчу на штатную функцию Arduino/avr-libc,
компиляция каждого для целевой платы, извлечение правил из готового ELF
(`signature_extractor.extract_from_elf`) и слияние в пользовательскую базу.
Шаблон намеренно делает вызов неустранимым для оптимизатора: аргументы —
`volatile` переменные, результат — в `volatile` приёмник, поэтому функция
остаётся в ELF, даже если результат скетчу не нужен.

Чего корпус не даст (честно, ожидается планом):
- макросы и `static inline` из заголовков (`min`/`max`/`constrain`,
  `interrupts()`/`noInterrupts()`, `wdt_disable()`, `lowByte` и т.п.) —
  отдельной функции в ELF нет, учить нечего; такие записи помечены
  `expect_symbol=False`, генератор всё равно создаёт скетч, а отчёт честно
  покажет отсутствие символа;
- функции, которые компилятор инлайнит в точку вызова в данном TU, —
  попадут в отчёт как отсутствующие цели, а не как молчаливый успех.

Каждая запись может отсутствовать целиком и пополняться внешним JSON
(`load_catalog_file`): поля `id`, `title`, `body`, `includes`, `globals`,
`targets`, `expect_symbol` — так добавляются функции популярных библиотек
без правок кода.

Модуль Qt-независимый и не запускает процессы: генерация скетчей — чистая
запись файлов, компиляция — забота `tools/build_signature_corpus.py`.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple

_ENTRY_ID_RE = re.compile(r"^[A-Za-z0-9_-]+$")

_SINK_GLOBALS = """\
volatile uint8_t corpus_pin = 13;
volatile uint8_t corpus_pin2 = 12;
volatile uint8_t corpus_pwm_pin = 9;
volatile int corpus_sink_i = 0;
volatile unsigned int corpus_sink_ui = 0;
volatile unsigned long corpus_sink_ul = 0;
volatile long corpus_sink_l = 0;
volatile uint8_t corpus_sink_b = 0;
volatile void *corpus_sink_p = 0;
volatile uint16_t corpus_u16_a = 7429;
volatile uint16_t corpus_u16_b = 37;
volatile uint8_t corpus_u8_a = 200;
volatile uint8_t corpus_u8_b = 7;
"""


@dataclass(frozen=True)
class CorpusEntry:
    """Один учебный скетч корпуса."""

    entry_id: str
    title: str
    body: str
    includes: Tuple[str, ...] = ()
    globals_code: str = ""
    targets: Tuple[str, ...] = ()
    expect_symbol: bool = True

    def validate(self) -> None:
        if not _ENTRY_ID_RE.match(self.entry_id or ""):
            raise ValueError(f"Недопустимый id записи корпуса: {self.entry_id!r}")
        if not (self.body or "").strip():
            raise ValueError(f"Запись корпуса {self.entry_id} без тела setup().")


def _entry(entry_id: str, title: str, body: str, **kw: Any) -> CorpusEntry:
    return CorpusEntry(entry_id=entry_id, title=title, body=body, **kw)


ARDUINO_AVR_CORPUS: Tuple[CorpusEntry, ...] = (
    # --- Arduino core: wiring_digital / wiring_analog / wiring.c ---
    _entry("pinmode", "pinMode", "pinMode(corpus_pin, OUTPUT);", targets=("pinMode",)),
    _entry("digitalwrite", "digitalWrite",
           "digitalWrite(corpus_pin, HIGH);\ndigitalWrite(corpus_pin, LOW);",
           targets=("digitalWrite",)),
    _entry("digitalread", "digitalRead",
           "pinMode(corpus_pin, INPUT_PULLUP);\ncorpus_sink_i = digitalRead(corpus_pin);",
           targets=("digitalRead",)),
    _entry("analogreference", "analogReference", "analogReference(INTERNAL);",
           targets=("analogReference",)),
    _entry("analogread", "analogRead", "corpus_sink_ui = analogRead(A0);",
           targets=("analogRead",)),
    _entry("analogwrite", "analogWrite", "analogWrite(corpus_pwm_pin, 128);",
           targets=("analogWrite",)),
    _entry("delay", "delay", "delay(10);", targets=("delay",)),
    _entry("delaymicroseconds", "delayMicroseconds", "delayMicroseconds(100);",
           targets=("delayMicroseconds",)),
    _entry("millis", "millis", "corpus_sink_ul = millis();", targets=("millis",)),
    _entry("micros", "micros", "corpus_sink_ul = micros();", targets=("micros",)),
    _entry("shiftout", "shiftOut", "shiftOut(corpus_pin, corpus_pin2, MSBFIRST, 0xA5);",
           targets=("shiftOut",)),
    _entry("shiftin", "shiftIn", "corpus_sink_b = shiftIn(corpus_pin, corpus_pin2, MSBFIRST);",
           targets=("shiftIn",)),
    _entry("pulsein", "pulseIn", "corpus_sink_ul = pulseIn(corpus_pin, HIGH, 1000);",
           targets=("pulseIn",)),
    _entry("tone", "tone", "tone(corpus_pin, 440, 100);", targets=("tone",)),
    _entry("notone", "noTone", "tone(corpus_pin, 440);\nnoTone(corpus_pin);",
           targets=("noTone",)),
    _entry("attachinterrupt", "attachInterrupt",
           "attachInterrupt(0, corpus_isr, RISING);",
           globals_code="void corpus_isr() {}",
           targets=("attachInterrupt",)),
    _entry("detachinterrupt", "detachInterrupt", "detachInterrupt(0);",
           targets=("detachInterrupt",)),
    _entry("random", "random", "corpus_sink_l = random(1000);", targets=("random",)),
    _entry("randomseed", "randomSeed", "randomSeed(42);\ncorpus_sink_l = random(10);",
           targets=("randomSeed",)),
    _entry("mapfn", "map", "corpus_sink_l = map(corpus_sink_i, 0, 1023, 0, 255);",
           targets=("map",)),
    # --- HardwareSerial / Print ---
    _entry("serial_begin", "Serial.begin", "Serial.begin(9600);",
           targets=("HardwareSerial__begin",)),
    _entry("serial_end", "Serial.end", "Serial.begin(9600);\nSerial.end();",
           targets=("HardwareSerial__end",)),
    _entry("serial_available", "Serial.available",
           "Serial.begin(9600);\ncorpus_sink_i = Serial.available();",
           targets=("HardwareSerial__available",)),
    _entry("serial_read", "Serial.read",
           "Serial.begin(9600);\ncorpus_sink_i = Serial.read();",
           targets=("HardwareSerial__read",)),
    _entry("serial_peek", "Serial.peek",
           "Serial.begin(9600);\ncorpus_sink_i = Serial.peek();",
           targets=("HardwareSerial__peek",)),
    _entry("serial_flush", "Serial.flush", "Serial.begin(9600);\nSerial.flush();",
           targets=("HardwareSerial__flush",)),
    _entry("serial_write", "Serial.write",
           "Serial.begin(9600);\nSerial.write(0x41);",
           targets=("HardwareSerial__write",)),
    _entry("serial_print", "Serial.print (Print)",
           "Serial.begin(9600);\nSerial.print(42);",
           targets=("Print__print", "HardwareSerial__print")),
    _entry("serial_println", "Serial.println (Print)",
           "Serial.begin(9600);\nSerial.println(42);",
           targets=("Print__println", "HardwareSerial__println")),
    # --- SPI / Wire / EEPROM / String ---
    _entry("spi_begin_end", "SPI.begin/end", "SPI.begin();\nSPI.end();",
           includes=("<SPI.h>",),
           targets=("SPIClass__begin", "SPIClass__end")),
    _entry("spi_transfer", "SPI.transfer",
           "SPI.begin();\ncorpus_sink_b = SPI.transfer(0x42);",
           includes=("<SPI.h>",), targets=("SPIClass__transfer",)),
    _entry("spi_transaction", "SPI.beginTransaction/endTransaction",
           "SPI.begin();\nSPI.beginTransaction(SPISettings(1000000, MSBFIRST, SPI_MODE0));\nSPI.endTransaction();",
           includes=("<SPI.h>",),
           targets=("SPIClass__beginTransaction", "SPIClass__endTransaction")),
    _entry("wire_begin", "Wire.begin/end", "Wire.begin();\nWire.end();",
           includes=("<Wire.h>",), targets=("WireClass__begin", "WireClass__end")),
    _entry("wire_write", "Wire.write/endTransmission",
           "Wire.begin();\nWire.beginTransmission(8);\nWire.write(0x42);\nWire.endTransmission();",
           includes=("<Wire.h>",),
           targets=("WireClass__write", "WireClass__endTransmission",
                    "WireClass__beginTransmission")),
    _entry("wire_request_read", "Wire.requestFrom/read/available",
           "Wire.begin();\nWire.requestFrom(8, 1);\ncorpus_sink_i = Wire.read();\ncorpus_sink_i = Wire.available();",
           includes=("<Wire.h>",),
           targets=("WireClass__requestFrom", "WireClass__read", "WireClass__available")),
    _entry("eeprom_rw", "EEPROM.read/write/update",
           "EEPROM.write(0, 0x42);\ncorpus_sink_b = EEPROM.read(0);\nEEPROM.update(0, 0x43);",
           includes=("<EEPROM.h>",),
           targets=("EEPROMClass__read", "EEPROMClass__write", "EEPROMClass__update")),
    _entry("string_methods", "String: ctor/length/toInt/operator[]",
           'String corpus_str("12345");\ncorpus_sink_i = corpus_str.length();'
           "\ncorpus_sink_i = corpus_str.toInt();\ncorpus_sink_b = corpus_str[0];",
           targets=("String__String", "String__length", "String__toInt")),
    # --- avr-libc: память и строки ---
    _entry("memcpy_probe", "memcpy",
           "memcpy(corpus_dst, corpus_src, 3);\ncorpus_sink_b = corpus_dst[0];",
           includes=("<string.h>",),
           globals_code='char corpus_dst[16];\nconst char corpus_src[8] = "abc";',
           targets=("memcpy",)),
    _entry("memmove_probe", "memmove",
           "memmove(corpus_dst, corpus_src, 3);\ncorpus_sink_b = corpus_dst[0];",
           includes=("<string.h>",),
           globals_code='char corpus_dst[16];\nconst char corpus_src[8] = "abc";',
           targets=("memmove",)),
    _entry("memset_probe", "memset",
           "memset(corpus_dst, 0x5A, sizeof(corpus_dst));\ncorpus_sink_b = corpus_dst[1];",
           includes=("<string.h>",), globals_code="char corpus_dst[16];",
           targets=("memset",)),
    _entry("strcpy_probe", "strcpy",
           "strcpy(corpus_dst, corpus_src);\ncorpus_sink_b = corpus_dst[0];",
           includes=("<string.h>",),
           globals_code='char corpus_dst[16];\nconst char corpus_src[8] = "abc";',
           targets=("strcpy",)),
    _entry("strncpy_probe", "strncpy",
           "strncpy(corpus_dst, corpus_src, 3);\ncorpus_sink_b = corpus_dst[0];",
           includes=("<string.h>",),
           globals_code='char corpus_dst[16];\nconst char corpus_src[8] = "abc";',
           targets=("strncpy",)),
    _entry("strcat_probe", "strcat",
           "strcpy(corpus_dst, corpus_src);\nstrcat(corpus_dst, corpus_src);\ncorpus_sink_b = corpus_dst[3];",
           includes=("<string.h>",),
           globals_code='char corpus_dst[16];\nconst char corpus_src[8] = "abc";',
           targets=("strcat",)),
    _entry("strcmp_probe", "strcmp",
           "corpus_sink_i = strcmp(corpus_src, corpus_dst);",
           includes=("<string.h>",),
           globals_code='char corpus_dst[16];\nconst char corpus_src[8] = "abc";',
           targets=("strcmp",)),
    _entry("strlen_probe", "strlen", "corpus_sink_ui = strlen(corpus_src);",
           includes=("<string.h>",),
           globals_code='const char corpus_src[8] = "abc";',
           targets=("strlen",)),
    _entry("strchr_probe", "strchr",
           "corpus_sink_p = (void *)strchr(corpus_src, 'b');",
           includes=("<string.h>",),
           globals_code='const char corpus_src[8] = "abc";',
           targets=("strchr",)),
    # --- stdlib ---
    _entry("malloc_free_probe", "malloc/free",
           "void *p = malloc(16);\ncorpus_sink_p = p;\nfree(p);",
           includes=("<stdlib.h>",), targets=("malloc", "free")),
    _entry("calloc_realloc_probe", "calloc/realloc",
           "void *p = calloc(4, 4);\np = realloc(p, 32);\ncorpus_sink_p = p;\nfree(p);",
           includes=("<stdlib.h>",), targets=("calloc", "realloc")),
    _entry("atoi_atol_probe", "atoi/atol",
           "corpus_sink_i = atoi(corpus_num);\ncorpus_sink_l = atol(corpus_num);",
           includes=("<stdlib.h>",),
           globals_code='const char corpus_num[] = "4242";',
           targets=("atoi", "atol")),
    _entry("labs_probe", "labs (abs — макрос/builtin)",
           "corpus_sink_l = labs(corpus_sink_l - 5);",
           includes=("<stdlib.h>",), targets=("labs",)),
    _entry("rand_srand_probe", "rand/srand",
           "srand(123);\ncorpus_sink_i = rand();",
           includes=("<stdlib.h>",), targets=("srand", "rand")),
    # --- libgcc: служебные хелперы арифметики ---
    _entry("udivmodhi4_probe", "деление uint16 (__udivmodhi4)",
           "corpus_sink_ui = corpus_u16_a / corpus_u16_b;",
           targets=("__udivmodhi4",)),
    _entry("umodhi4_probe", "остаток uint16 (__umodhi4)",
           "corpus_sink_ui = corpus_u16_a % corpus_u16_b;",
           targets=("__umodhi4", "__udivmodhi4")),
    _entry("mulhi3_probe", "умножение uint16 (__mulhi3)",
           "corpus_sink_ui = corpus_u16_a * corpus_u16_b;",
           targets=("__mulhi3",)),
    _entry("udivmodqi4_probe", "деление uint8 (__udivmodqi4)",
           "corpus_sink_b = corpus_u8_a / corpus_u8_b;",
           targets=("__udivmodqi4",)),
    _entry("float_add_probe", "сложение float (__addsf3)",
           "corpus_sink_f = corpus_fa + corpus_fb;",
           globals_code="volatile float corpus_sink_f = 0;\n"
                        "volatile float corpus_fa = 1.5f;\nvolatile float corpus_fb = 2.25f;",
           targets=("__addsf3",)),
    # --- AVR-специфика ---
    _entry("eeprom_byte_probe", "eeprom_read/write_byte (avr-libc)",
           "corpus_sink_b = eeprom_read_byte((const uint8_t *)0);\n"
           "eeprom_write_byte((uint8_t *)0, 0x42);",
           includes=("<avr/eeprom.h>",),
           targets=("eeprom_read_byte", "__eeprom_read_byte_1",
                    "eeprom_write_byte", "__eeprom_write_byte_1")),
    _entry("wdt_disable_probe", "wdt_disable (макрос avr/wdt.h)",
           "wdt_disable();",
           includes=("<avr/wdt.h>",), targets=("wdt_disable",), expect_symbol=False),
    # --- макросы Arduino.h: функции в ELF нет в принципе ---
    _entry("arduino_macros_inline", "макросы: min/max/constrain/lowByte/highByte/bitRead",
           "corpus_sink_i = min(corpus_sink_i, 10);\n"
           "corpus_sink_i = max(corpus_sink_i, 1);\n"
           "corpus_sink_i = constrain(corpus_sink_i, 0, 100);\n"
           "corpus_sink_b = lowByte(corpus_sink_ui);\n"
           "corpus_sink_b = highByte(corpus_sink_ui);\n"
           "corpus_sink_b = bitRead(corpus_sink_b, 2);",
           targets=(), expect_symbol=False),
)


def render_sketch(entry: CorpusEntry) -> str:
    """Текст `.ino` для одной записи корпуса."""
    entry.validate()
    lines = [
        f"// MCU Reconstruction IDE - signature corpus entry: {entry.entry_id} ({entry.title})",
        "#include <Arduino.h>",
    ]
    for inc in entry.includes:
        lines.append(f"#include {inc}")
    lines.append("")
    lines.append(_SINK_GLOBALS.rstrip())
    if (entry.globals_code or "").strip():
        lines.append("")
        lines.append(entry.globals_code.strip())
    lines.append("")
    lines.append("void setup() {")
    for body_line in entry.body.strip().splitlines():
        stripped = body_line.strip()
        if stripped:
            lines.append(f"  {stripped}")
    lines.append("}")
    lines.append("")
    lines.append("void loop() {}")
    lines.append("")
    return "\n".join(lines)


def generate_corpus(
    output_dir: str | Path,
    entries: Sequence[CorpusEntry] = ARDUINO_AVR_CORPUS,
) -> Dict[str, Any]:
    """Создать каталоги скетчей `<id>/<id>.ino` и `manifest.json`; вернуть манифест."""
    seen: set = set()
    for entry in entries:
        entry.validate()
        if entry.entry_id in seen:
            raise ValueError(f"Дублирующийся id записи корпуса: {entry.entry_id}")
        seen.add(entry.entry_id)

    root = Path(output_dir)
    manifest_entries: List[Dict[str, Any]] = []
    for entry in entries:
        sketch_dir = root / entry.entry_id
        sketch_dir.mkdir(parents=True, exist_ok=True)
        ino_path = sketch_dir / f"{entry.entry_id}.ino"
        ino_path.write_text(render_sketch(entry), encoding="utf-8")
        manifest_entries.append({
            "id": entry.entry_id,
            "title": entry.title,
            "sketch": str(ino_path),
            "targets": list(entry.targets),
            "expect_symbol": entry.expect_symbol,
            "compiled": None,
            "elf": None,
            "extracted": [],
            "missing_targets": [],
        })
    manifest: Dict[str, Any] = {"entries": manifest_entries}
    root.mkdir(parents=True, exist_ok=True)
    (root / "manifest.json").write_text(
        json.dumps(manifest, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    return manifest


def load_catalog_file(path: str | Path) -> Tuple[CorpusEntry, ...]:
    """Внешний каталог корпуса из JSON (список объектов или {"entries": [...]}).

    Поля записи: id (обязательно), title, body (обязательно), includes,
    globals, targets, expect_symbol. Так добавляются функции библиотек.
    """
    raw = json.loads(Path(path).read_text(encoding="utf-8"))
    items = raw.get("entries", raw) if isinstance(raw, dict) else raw
    if not isinstance(items, list):
        raise ValueError("JSON каталога корпуса должен содержать список записей.")
    out: List[CorpusEntry] = []
    for item in items:
        if not isinstance(item, dict):
            raise ValueError("Запись каталога корпуса должна быть объектом.")
        entry = CorpusEntry(
            entry_id=str(item.get("id") or ""),
            title=str(item.get("title") or item.get("id") or ""),
            body=str(item.get("body") or ""),
            includes=tuple(str(x) for x in (item.get("includes") or ())),
            globals_code=str(item.get("globals") or ""),
            targets=tuple(str(x) for x in (item.get("targets") or ())),
            expect_symbol=bool(item.get("expect_symbol", True)),
        )
        entry.validate()
        out.append(entry)
    return tuple(out)
