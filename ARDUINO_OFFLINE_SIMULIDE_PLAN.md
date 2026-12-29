# План: офлайн-генерация Arduino-скетчей (AVR) и верификация в SimulIDE

> **Заменено политикой.** Действующие политика, требования, ожидания и планы — [docs/POLICY.md](docs/POLICY.md). Этот документ сохранён как история решений и больше не нормативен.


> Аудит выполнен по состоянию ветки `arena/0ce31226-mcu-reconstruction-ide`
> (база `4d86e2e`). Документ — план изменений, а не описание готового функционала.
> Термины статусов ниже: `PASS_наблюдаемых_каналов` — совпали только выбранные
> наблюдаемые входы/выходы; `NOT_VERIFIED` — инструмент/каналы не подтвердили
> результат; полной эквивалентности прошивок эти статусы не доказывают.

---

## 1. Краткий вывод: самый простой реалистичный путь

Не строить «второй LLM офлайн» и не пытаться честно восстановить исходный
`.ino` для произвольного HEX. Вместо этого — детерминированный конвейер:

1. **Компилятор Arduino-скетчей в продукт** (arduino-cli, закреплённые версии).
   Это уже умеет CI (`convey15-build.yml`), но продуктом не является.
2. **Офлайн-детектор доказательств** из уже имеющихся проходов: IR, сигнатуры,
   pin-анализ, dataflow, строки, вычитание пустого скетча.
3. **Native C++ lifter для подмножества** — читаемая версия без виртуальной AVR,
   с fail-closed откатом в существующие IR/exact-артефакты для неподдерживаемых
   функций.
4. **Arduino-emitter**: преобразование только высокодостоверных доказанных
   паттернов в вызовы Arduino API (`pinMode`, `Serial.*`, `millis` и т. д.).
   Всё недоказанное остаётся native C++ с пометками `TODO`/адресами и статусом
   `PARTIAL`, а не выдумывается.
5. **Верификация**: собранный HEX скетча сравнивается с оригиналом в одной и той
   же схеме SimulIDE через существующий managed-runner.

LLM остаётся необязательным помощником для имён/комментариев поверх уже
построенного скетча. Он не нужен для генерации, компиляции и доказательств —
и потому офлайн-режим не зависит ни от сети, ни от доступности модели.

---

## 2. Что уже есть в репозитории (аудит)

| Блок | Где | Статус | Ограничение для задачи |
|---|---|---|---|
| IR-программа, функции, CFG, таблицы переходов | `core/analysis/ir_program.py`, `ir_listing.py` | Работает | Только инвентаризация + основа генераторов; структурированного C++ нет, кроме copy-циклов |
| IR C++ | `core/analysis/ir_cpp_emitter.py`, `ir_cpp_runtime.py` | Работает, fail-closed | Виртуальная AVR (`r[32]`, `sr`, `vsp`, `g_data/g_stack`), собственный `main()`, явный `#error` при `ARDUINO`; медленнее оригинала |
| I/O-вариант IR C++ | `core/analysis/ir_behavioral_cpp.py`, `ir_structured_loops.py` | Работает | Только именует статические адреса SFR; VM и `goto` сохраняются; copy-циклы — единственная структурная перестройка |
| Точный C++ | `core/analysis/ir_exact_emitter.py` | Работает, `verify_exact()` | Один asm-блок по исходным адресам; тайминг точный, читаемости нет; это не скетч |
| C-скелет из AnalysisDB | `core/analysis/c_skeleton.py` | Только API, без GUI-кнопки | `ANALYSIS_SKELETON_NONFUNCTIONAL`, тела — TODO. Полезен как каркас имён/типов, не как логика |
| Pin-анализ | `core/analysis/pin_explorer.py`, `pin_usage.py` | Сильный офлайн-анализ | Даёт доказанные пины/режимы/периферию и честный список `unresolved`; API-вызовы не восстанавливает |
| Dataflow/ABI, struct, PROGMEM, switch, baud, задержки | `core/analysis/dataflow.py`, `deep_passes.py`, `static_analyzer.py` | Есть | Результаты живут комментариями/типами в AnalysisDB, а не единым evidence-объектом для генератора |
| Сигнатуры функций | `core/analysis/signatures.py` | 20 правил | Arduino Core распознаёт только `millis`, `delayMicroseconds`, `arduino_init`; `shiftOut` — пустое правило с `priority=0` (фактически выключено). Нет `Serial.*`, `pinMode`, `digitalWrite`, `analogRead`, `pulseIn`, `String/Print` |
| Вычитание пустого скетча | `core/analysis/firmware_diff.py` (`diff_disasm_functions`, `apply_subtraction_to_db`) | Есть, GUI-диалог есть | Позиционно-независимые отпечатки функций; но базовый скетч пользователь должен принести сам, отпечатков API/библиотек нет |
| Фингерпринты библиотек по ELF→HEX | `tools/avr_library_fingerprints.py` | Пилот, diagnostic only | Точные байтовые спаны функций из известных сборок; не каталог продукта, не доказательство владения в чужом HEX |
| Компилятор C++ | `core/cpp_compiler.py` (`CppCompiler`) | Работает | Bare-metal один файл: `avr-g++ -mmcu -DF_CPU -Os -std=c++14`, запрет include вне тулчейна (трассировка `-H`), проверка Flash, манифест `.build.json` + `stale_build_reason()`. Arduino Core/библиотеки/FQBN не поддерживает |
| Поиск тулчейна | `core/toolchain_finder.py`, `core/config_manager.py` | Есть | Находит `avr-gcc/g++/as/objdump/objcopy/ld`, `avrdude`, `simavr`, в т. ч. в Arduino15/PlatformIO. `arduino-cli` не ищет; настроек путей Arduino-cli/библиотек нет |
| Пресеты плат | `core/mcu_profiles.py` (`ARDUINO_BOARD_PRESETS`) | 19 пресетов AVR/плат | Нет поля FQBN и CPU-options — для arduino-cli непригодны напрямую |
| GUI-конвейер | `gui/main_window.py`, `gui/ir_tabs_mixin.py`, `gui/pipeline_worker.py`, `gui/worker_results.py` | Работает | Правая панель: ASM-скелет / IR-скелет / **один общий редактор C++**. Все три генератора (IR, I/O, exact) пишут в него же — риск перезаписи и путаницы артефактов. Меню «Инструменты» уже содержит компиляцию, проверку синтаксиса, I/O-верификацию и действия SimulIDE |
| Проект | `core/project_manager.py` | Работает | `backup/` (оригинал read-only), `disasm/`, `reconstructed_src/reconstructed.cpp`, `project.json`. Папки/манифеста скетча нет |
| SimulIDE: подготовка схемы | `core/emulator/simulide_controller.py` (`prepare_circuit`, `launch_circuit`) | Работает | Копирует `.sim1/.simu`, подменяет только MCU `Program`/`Auto_Load`, открывает GUI. Автоматического наблюдения нет |
| SimulIDE: инвентаризация | `core/emulator/simulide_inspector.py` (`inspect_circuit`) | Работает офлайн | Компоненты/MCU/сети по endpoint-id; рантайм не опрашивает |
| SimulIDE: auto-верификация | `core/emulator/simulide_automation.py` (протокол `mcu-ide-simulide-runner-v1`), `integrations/simulide_sr2/` | Работает только с отдельно собранной managed SR2 | Штатная SimulIDE 1.1.0-SR2 протокола не имеет. Поддержаны напрямую адресуемые `mega328`/`mega2560`, цифровые входы только через подключённый `Voltage Source` (`pinid`), VCD-каналы явные, опционально `SerialTerm` UART0 с совпадающим baudrate. Вложенные MCU и не-`mega328/2560` не подтверждены |
| SimulIDE: terminal-очередь | `tools/verify_terminal_draft.py`, `tools/compare_simulide_pair.py`, GUI SerialDock «В I/O-тест» | Работает | Startup-маркер + RXEN0 гейты, fail-closed; требует явный маркер пользователя |
| Arduino-сборка в CI | `.github/workflows/convey15-build.yml`, `simulide-line-gpio-diagnostic.yml`, `simulide-pair-diagnostic.yml` | Работает в CI | Закреплено: arduino-cli 1.6.1 (SHA256 `dfc19ec8...`), `arduino:avr@1.8.8`, GyverStepper commit `e9d0a688...`, Servo `2862ad98...`, FQBN `arduino:avr:mega:cpu=atmega2560`. Рецепт надо превратить в продукт |
| Эталонные .ino-фикстуры | `integrations/simulide_sr2/arduino_*_smoke/*.ino`, `convey15.ino` | Есть | Poll/banner/UART/String/static-линия/GPIO + сигнатурные контроли (empty/begin/read/print). Это готовый обучающий набор для каталога паттернов |

Вывод аудита: **не хватает четырёх звеньев** — (1) backend сборки .ino,
(2) детектор Arduino API/библиотек с каталогом доказанных паттернов,
(3) native-семантический подъём пользовательских функций,
(4) связка «скетч → HEX → сценарий SimulIDE → отчёт» одним действием.
Остальная инфраструктура (IR, pin-анализ, вычитание, managed SimulIDE,
fail-closed дисциплина) уже на месте и должна переиспользоваться.

---

## 3. Целевой сценарий пользователя

```text
1. Открыть HEX проекта (ATmega328P/2560, плата Uno/Nano/Mega…)
2. «Инструменты → Arduino: офлайн-анализ»        → отчёт доказательств (JSON+текст)
3. «Инструменты → Arduino: сгенерировать скетч» → папка sketch/*.ino (+ native .cpp рядом)
4. Отредактировать .ino во вкладке «Arduino», «Собрать Arduino» (arduino-cli, офлайн)
5. «Проверить в SimulIDE» → мастер: схема → каналы/входы/UART из доказательств →
   запуск пары HEX → отчёт PASS выбранных каналов / FAIL / NOT_VERIFIED
```

Ни один шаг не ходит в сеть после первичной установки зависимостей (шаг 0 мастера).

---

## 4. Требования

### 4.1 Функциональные

- **FR-1.** Сборка пользовательских `.ino` офлайн через arduino-cli для карт
  «Матрица поддержки»; результат — HEX (+ELF при наличии), манифест сборки, проверка свежести.
- **FR-2.** Детектор Arduino по HEX: наличие Arduino Core, плата-кандидаты,
  baud UART0, используемые API (`pinMode/digital*/analog*/Serial/delay/millis/
  pulseIn/shiftOut/Tone/interrupts` — по мере покрытия каталога), предполагаемые
  библиотеки — только с уровнем достоверности и списком доказательств.
- **FR-3.** Генератор `.ino`: `setup()/loop()`, хелперы, глобалы, ISR-ы
  пользователя; вызовы API — только по доказанным паттернам; недоказанное —
  native C++ фрагменты/`TODO` с адресами, статус `PARTIAL`.
- **FR-4.** Рядом с `.ino` всегда сохраняется native `.cpp` той же версии
  (bare-metal, без Arduino Core) — запасной читаемый артефакт.
- **FR-5.** Верификация сгенерированного HEX в SimulIDE: ручная (stock GUI)
  и автоматическая (managed runner), сценарий собирается из доказательств
  + явного подтверждения пользователя по каналам/входам.
- **FR-6.** Мастер зависимостей: проверка arduino-cli, ядра, библиотек,
  managed-runner; понятные инструкции вместо падений компилятора.

### 4.2 Нефункциональные

- **NFR-1.** После установки зависимостей — полный офлайн: в путях
  генерации/компиляции/проверки запрещены `core update-index`, `lib install`
  и любые сетевые вызовы (проверяется тестом на состав команды).
- **NFR-2.** Детерминированность: одинаковые вход + версии инструментов →
  одинаковые исходники (без временных меток в теле; метки — только в манифестах).
- **NFR-3.** Fail-closed: конфликт доказательств → `unknown`, а не угадывание;
  недоказанный API не подменяется; пустые/тихие наблюдения ≠ PASS.
- **NFR-4.** Существующие пути (IR C++, I/O C++, exact, скелеты) не меняют
  поведения; Arduino — дополнительный артефакт, не замена редактора C++.
- **NFR-5.** Оригинал в `backup/` не изменяется; все генерации — производные
  артефакты с SHA-связкой (оригинал ↔ исходник ↔ HEX ↔ отчёт).
- **NFR-6.** Безопасность сборки: allowlist путей include (скетч, ядро,
  выбранные библиотеки), запрет абсолютных/`..` include (переиспользовать
  `check_cpp_safety`), запуск внешних тулзов только списком аргументов без shell.

### 4.3 Матрица поддержки (поэтапно)

| Этап | Платы/MCU | FQBN (arduino-cli) | SimulIDE auto |
|---|---|---|---|
| Первый | Uno R3 (`atmega328p`), Nano new/old, Pro Mini 5V/3.3V, Mega 2560 (`atmega2560`) | `arduino:avr:uno`, `nano:cpu=atmega328/atmega328old`, `pro:cpu=16MHzatmega328/8MHzatmega328`, `mega:cpu=atmega2560` | `mega328`, `mega2560` (уже поддержаны) |
| Второй | Nano 168, Mega 1280, Leonardo/Micro (`atmega32u4`), Diecimila, NG | по `boards.txt` установленной версии | только если runner подтвердит MCU |
| Отдельно | Nano Every / Uno WiFi Rev2 (`atmega4809`, megaavr core), ATtiny85 (неофициальные ядра) | другой core/package | не обещать без проверки runner |

Точные FQBN брать из `boards.txt` фактически установленного ядра и покрывать
тестом, а не хранить «по памяти» (см. «Выходные файлы»).

---

## 5. Архитектура решения

```text
HEX ──disasm──► IRProgram ──┬─► PinReport (pin_explorer/pin_usage)
                            ├─► StaticAnalysis (sfr/dataflow/baud/strings/struct/PROGMEM)
                            ├─► Signatures (расширенные, «Каталог API-паттернов и библиотек»)
                            └─► Subtraction vs empty-sketch (firmware_diff)
                                       │
                                       ▼
                              EvidenceBundle (JSON, «EvidenceBundle: единый вход генераторов»)  ──конфликты──► unknown
                                       │
              ┌────────────────────────┼─────────────────────────┐
              ▼                        ▼                         ▼
     Native C++ lifter («Native C++ lifter»)    Arduino emitter («Arduino-emitter»)     SimulIDE scenario («Верификация в SimulIDE»)
              │                        │
              └─────────┬──────────────┘
                        ▼
              ArduinoCliCompiler («Backend сборки Arduino») ──► HEX + manifest ──► SimulIDE verify
```

Ключевой принцип: **evidence сначала, код потом**. Генератор никогда не
работает напрямую с ASM-текстом и не угадывает API из одного лишь SFR-доступа.

---

## 6. EvidenceBundle: единый вход генераторов

Новый модуль `core/analysis/arduino_evidence.py` (без Qt). Собирает уже
существующие результаты в один сериализуемый объект:

```jsonc
{
  "schema": 1,
  "firmware_sha256": "…", "mcu": "atmega2560", "f_cpu": 16000000,
  "board_candidates": [{"board_id": "mega_2560", "confidence": 0.9, "why": ["…"]}],
  "arduino_core": {"present": true, "confidence": 0.85,
                   "core_main": "0x…", "init": "0x…", "setup": "0x…", "loop": "0x…"},
  "api_calls": [
    {"api": "Serial.begin", "certainty": "pattern", "baud": 115200,
     "sites": ["0x…"], "pattern_id": "serial_begin_ubrr"},
    {"api": "digitalWrite", "certainty": "pin_explorer", "pin": 38,
     "sites": ["0x…"]}
  ],
  "libraries": [{"name": "Servo", "certainty": "fingerprint",
                 "evidence": ["catalog:servo_pulseTimer@arduino-avr-1.8.8"]}],
  "user_functions": [{"address": "0x…", "name": "sub_…", "cluster": "loop"}],
  "unsupported": [{"what": "pulseIn", "why": "нет доказанного паттерна", "sites": ["0x…"]}],
  "unresolved_pins": ["номер пина вычисляется во время работы"]
}
```

Правила слияния (приоритет доказательств):

1. `user` (ручная разметка) / `imported` (ELF/MAP-символы) — выше всего.
2. Точное совпадение отпечатка функции с каталогом/пустым скетчем (`base_exact`).
3. Доказанный паттерн (pin_explorer, UBRR→baud, сигнатура с контекстом).
4. Эвристики (имена из слоя `auto`, строки) — только `hint`, генератор их не использует.

Конфликт уровней 1–3 → запись помечается `conflict`, в API-подстановку не идёт,
показывается пользователю в отчёте.

Источники данных (всё уже есть): `build_ir_program`, `analyze_pins`/
`PinReport`, `StaticAnalysisPipeline` (слой `auto`: baud/delays/switch/struct/
PROGMEM), `SignatureDatabase`, `diff_disasm_functions` против пустого скетча,
строки (`binary_inspector`/Xrefs). Pin-отчёт уже различает OUTPUT/INPUT/PWM/
analogRead/UART/SPI/I2C/PCINT и честно перечисляет неразрешённое — это готовый
стержень evidence.

---

## 7. Каталог API-паттернов и библиотек (главная новая работа детектора)

Проблема: `pinMode/digitalWrite` в AVR и так инлайнятся компилятором в SFR,
`Serial` — класс с кольцевым буфером и ISR, а сигнатурный поиск по байтам
хрупок при смене версий/оптимизаций. Поэтому каталог строится **пробами**,
а не ручными байтовыми масками:

### 7.1 Метод «probe-скетч → отпечаток»

Новый dev-инструмент `tools/build_arduino_api_catalog.py` (запускается в CI /
вручную, требует тулчейн; в продукт офлайн не ходит):

1. Для каждого API — минимальный `.ino` (по образцу
   `integrations/simulide_sr2/arduino_signature_*`):
   `begin` отдельно, `read` отдельно, `print` отдельно — как уже сделано
   для контроля линковки.
2. Компилирует заданной версией arduino-cli + `arduino:avr@1.8.8` для каждого
   FQBN этапа P0 (как минимум `uno`, `mega:cpu=atmega2560`).
3. Из ELF берёт имена/размеры функций (методология
   `tools/avr_library_fingerprints.py`), из ASM — позиционно-независимые
   отпечатки (переиспользовать логику отпечатков в `firmware_diff`).
4. Пишет `core/analysis/arduino_catalog.json` (в репозитории, текст):
   `{api|library, fqbn, core_version, fingerprint, tokens, elf_symbol?, size}`.

В рантайме детектор: `diff_disasm_functions(probe_asm, target_asm)` +
pin-эксплорер + UBRR-анализ. Совпадение отпечатка = `certainty: fingerprint`;
частичное (Jaccard ≥ порога) = только `hint`.

### 7.2 Порядок наполнения каталога

| Волна | API | Примечание |
|---|---|---|
| 1 | `pinMode`, `digitalWrite`, `digitalRead`, `analogRead`, `analogWrite` | В основном через pin_explorer (таблицы пинов во flash), каталог — подтверждение пути вызова |
| 1 | `Serial.begin/print/println/write/available/read`, `delay`, `delayMicroseconds`, `millis`, `micros` | `millis/delayMicroseconds` сигнатуры уже есть; `begin` — UBRR+конфиг USART; Print-паттерны — пробы `print/read/begin` |
| 2 | `pulseIn`, `shiftOut`, `shiftIn`, `tone/noTone`, `attachInterrupt`, `interrupts/noInterrupts` | `shiftOut`-правило включить заново по пробе; `pulseIn` — только если паттерн устойчив на двух FQBN |
| 2 | `String` (reserve/append/trim/equals) | Пробы String/static уже есть в CI; распознавать осторожно: heap-аллокации видны, но семантику не угадывать |
| 3 | Библиотеки ядра: `Wire`, `SPI`, `EEPROM`, `Servo`, `SoftwareSerial` | Каждая — отдельный набор детекторов с пробами; версии фиксируются |
| 3+ | Внешние библиотеки (AccelStepper, GyverStepper и т. п.) | **Не угадывать.** Только если пользователь указал локальную папку библиотеки: тогда проба компилируется из неё. Иначе — `unsupported: library unresolved` |

### 7.3 Сигнатуры (`core/analysis/signatures.py`)

- Добавить правила только там, где паттерн устойчив (начать с пробных):
  проверить существующие `millis`/`delayMicroseconds`/`arduino_init` на
  сгенерированных пробах обеих плат; `shiftOut` переписать по пробе и
  выставить `priority>0` только после теста.
- Не плодить хрупкие байтовые маски там, где инлайнинг их ломает: для
  `pinMode/digital*` доказательством считать pin_explorer, а не сигнатуру.

---

## 8. Native C++ lifter (подмножество, fail-closed)

Цель: читаемая версия без VM для функций, где это доказуемо. Это база и для
`.ino` (Arduino-emitter работает поверх native-модели, а не поверх ASM).

Новый модуль `core/analysis/ir_native_cpp.py`:

1. **Структурирование CFG**: обобщить `ir_structured_loops.py` (сейчас только
   линейные copy-циклы `st X+…`) на if/else, while/do-while/for, switch,
   ранние return — только для одно-входных регионов с одним обратным ребром;
   остальное остаётся `goto`-блоком с адресами (не выдумывать).
2. **Переменные**: регистры → локальные только при доказанном live-range
   (dataflow + непересечение с ISR/неизвестными вызовами); SRAM-ячейки →
   глобалы из AnalysisDB/структур (`deep_passes` уже находит struct-поля);
   типы — из ABI-сигнатур dataflow и ширины доступов. Неразрешимые указатели
   (`ld/st` по вычисляемому адресу) → функция помечается неподдерживаемой.
3. **Условия отказа функции** (→ fallback в IR/exact, в .ino — `TODO`-заглушка
   с адресом и ссылкой на IR-скелет): косвенные вызовы без целей, рекурсия,
   timed-регистры (WDTCSR/CLKPR/SPMCSR), чтение/запись регистрового файла
   по указателю, непокрытые инструкции эмиттера, запись в SFR по динамическому
   адресу.
4. **Статус каждой функции**: `native_ok | native_partial | fallback_ir`,
   пишется в evidence и в шапку файла. Частичная функция компилируется только
   если fallback-семантика сохранена (метки/адреса), иначе — кандидат не собирается.

Честная граница: это **не универсальный декомпилятор**. Покрытие наращивается
по фикстурам («Тестовая матрица»), а не обещается для произвольной прошивки.

---

## 9. Arduino-emitter (`.ino`)

Новый модуль `core/analysis/arduino_emitter.py`. Вход: `EvidenceBundle` +
native-модель + `AnalysisDB` (имена слоёв user/imported имеют приоритет).

### 9.1 Разбиение на `setup()/loop()` и хелперы

- Если Arduino Core найден (см. «Каталог API-паттернов и библиотек»): точки входа берутся из evidence —
  `core_main → init() → setup() → while(1) loop()`. Если адреса setup/loop
  определены отпечатками пустого скетча/проб или импортированными символами —
  их тела переносятся в `setup()`/`loop()`; остальные пользовательские функции
  (`user_code` по вычитанию) — хелперы.
- Если Core **не** найден: честный native `.cpp` с `int main()`; `.ino` не
  выдумывается (или генерируется только по явному действию пользователя
  «обернуть в Arduino-совместимый скетч» с предупреждением, что поведение
  чужого `main` не перенесено).
- Ручные переопределения: в отчёте доказательств адреса setup/loop можно
  поправить (поле в GUI/диалоге, слой `user` в AnalysisDB) и перегенерировать.

### 9.2 Подстановка API (только доказанное)

| Доказано | Генерируется | Иначе |
|---|---|---|
| pin_mode OUTPUT/INPUT/INPUT_PULLUP + Arduino pad | `pinMode(pin, …)` в setup | native DDR/PORT код + TODO |
| запись/чтение пина, путь через таблицы пинов | `digitalWrite/digitalRead` | native SFR |
| канал ADC | `analogRead(Ax)` | native ADMUX/ADCSRA |
| ШИМ-таймер на пине | `analogWrite(pin, val)` — только если значение/канал доказаны | native OCR |
| USART0 init + UBRR | `Serial.begin(baud)` (baud — ближайший стандартный, иначе кандидат помечается) | native uart_init |
| RX ISR кольца + UDR poll | `Serial.available()/read()` по паттернам каталога | native функции `uart0_getc` и т. п. |
| TX-цикл по строке из flash / Print-паттерн | `Serial.print/println/write` | native putc-цикл |
| сигнатуры `millis/delay*` | прямые вызовы | native таймерный код |
| пользовательский ISR (не core) | `ISR(VECTOR)` | — |

### 9.3 Выходные файлы

```text
reconstructed_src/sketch/<project>/<project>.ino      ← основной артефакт
reconstructed_src/sketch/<project>/native.cpp         ← та же логика без Core
reconstructed_src/sketch/<project>/evidence.json      ← EvidenceBundle («EvidenceBundle: единый вход генераторов»)
reconstructed_src/sketch/<project>/sketch.build.json  ← манифест («Манифест и свежесть»)
```

Шапка `.ino` обязана содержать: MCU/плату/FQBN, SHA оригинала,
статус (`OFFLINE_SKETCH_CANDIDATE` / `PARTIAL`), список неподдержанных мест
с адресами, версию генератора. Маркер статуса — по образцу
`SKELETON_STATUS_MARKER` из `c_skeleton.py`.

---

## 10. Backend сборки Arduino (`ArduinoCliCompiler`)

Новый модуль `core/arduino_compiler.py` (рядом с `cpp_compiler.py`, не вместо него).

### 10.1 Поиск и конфигурация

- `core/toolchain_finder.py`: добавить `arduino_cli` в `ToolchainPaths` —
  поиск: настройка → `PATH` (`arduino-cli`) → Arduino15/PlatformIO-подобные
  расположения. Ключи конфига (`core/config_manager.py`):
  `arduino_cli_path`, `arduino_data_dir`, `arduino_user_dir`,
  `arduino_libraries` (список локальных папок библиотек),
  `arduino_core_version` (ожидаемая, по умолчанию закреплённая).
- `core/mcu_profiles.py`: в `ARDUINO_BOARD_PRESETS` добавить `fqbn`
  каждой плате P0/P1; тест сверяет FQBN с `boards.txt` установленного ядра
  в CI (не в рантайме).

### 10.2 Компиляция (офлайн по построению)

```python
class ArduinoCliCompiler:
    def check_tools(self) -> bool: ...        # arduino-cli найден
    def check_core(self, fqbn: str) -> dict:  # версия ядра без сети: core list
    def compile_sketch(self, sketch_dir: Path, fqbn: str, out_dir: Path,
                       libraries: list[Path] = ()) -> dict: ...
    def check_syntax(self, sketch_dir: Path, fqbn: str) -> dict: ...
```

Команда (только локальные ресурсы, без `update-index/install`):

```bash
arduino-cli compile \
  --fqbn arduino:avr:mega:cpu=atmega2560 \
  --libraries <локальная-папка-библиотеки> \        # повторяется на каждую
  --build-path <project>/verification/arduino/build \
  --output-dir <project>/verification/arduino/output \
  --warnings default \
  <sketch_dir>
```

- Предварительно: `check_cpp_safety` по всем файлам скетча (запрет абсолютных
  include/`..`), проверка allowlist-корней для `--libraries`.
- После: HEX/ELF в `out_dir`, проверка размера Flash через существующий
  `load_intel_hex` + профиль; статика SRAM — как у `CppCompiler`.
- Синтаксис: `arduino-cli compile` с `--build-path` во временный каталог
  (полноценная проверка включает прототипы `.ino` — одной строкой `.ino` не проверить).
- Таймауты и `LC_ALL=C` — как в `CppCompiler._run`.
- Диагностика «нет ядра/библиотеки» превращается в человекочитаемую подсказку
  мастера («Поэтапный план работ»), а не сырой stderr.

### 10.3 Манифест и свежесть

`sketch.build.json` (расширение идеи `.build.json`):

```json
{
  "status": "ok", "kind": "arduino_sketch",
  "source_sha256": {"<project>.ino": "…", "native.cpp": "…"},
  "original_sha256": "…", "hex_sha256": "…",
  "mcu": "atmega2560", "board_id": "mega_2560",
  "fqbn": "arduino:avr:mega:cpu=atmega2560", "f_cpu": 16000000,
  "arduino_cli": "1.6.1", "core": "arduino:avr@1.8.8",
  "libraries": [{"name": "GyverStepper2", "ref": "e9d0a688…"}],
  "command": ["arduino-cli", "compile", "…"], "built_at": "…"
}
```

Новая функция `stale_sketch_reason(...)` по образцу `stale_build_reason`:
любое изменение `.ino`, библиотеки, FQBN или оригинала → HEX для SimulIDE
блокируется до пересборки. Интеграция с `_reconstructed_build_state()` в GUI —
через общий интерфейс «артефакт + причина устаревания».

---

## 11. GUI и проект

### 11.1 Вкладка «Arduino» (не переиспользовать редактор C++)

`gui/ir_tabs_mixin.py`: четвёртая правая вкладка Arduino с отдельным редактором
`.ino` (подсветка C++), селектором платы/FQBN и статусом свежести.
Обновление констант вкладок и `retranslate`.

Действия (меню «Инструменты» + кнопка на вкладке), фон — `PipelineWorker`:

| Действие | Worker action | Результат |
|---|---|---|
| Офлайн-анализ Arduino | `arduino_evidence` | evidence.json + текстовый отчёт пользователю |
| Сгенерировать скетч | `arduino_generate` | папка sketch/, вкладка открыта, статус PARTIAL/OK |
| Проверить синтаксис (.ino) | `arduino_syntax` | диагностика с переходом к строке |
| Собрать Arduino | `arduino_compile` | HEX + манифест, размер Flash/SRAM |
| Проверить в SimulIDE | (существующие simulide_*) | «Верификация в SimulIDE» |

Все генераторы (IR/I/O/exact/Arduino) получают **разные** артефакты; вставка
в общий редактор C++ сохраняется только для IR-семейства, Arduino в него
не пишется.

### 11.2 Проект

`core/project_manager.py`: `save_sketch(name, ino, native_cpp)`,
`get_sketch_dir()`, `save_arduino_manifest(...)`; `verification/arduino/` —
для сборок arduino-cli (по аналогии с `verification/simulide/`).
Проектный Git-трекер: коммитить `.ino`/манифесты, не HEX при желании
пользователя (как сейчас для reconstructed HEX — через существующие правила).

### 11.3 Настройки и «доктор»

`gui/widgets/settings_dialog.py` + новый `core/arduino_toolchain.py`
(или раздел в существующем): пути arduino-cli/data/user/libraries,
ожидаемые версии, кнопка «Проверить» (версия cli, версия ядра, пробная
компиляция пустого скетча во временный каталог — офлайн).

---

## 12. Верификация в SimulIDE

Используются существующие механизмы; новое — только сборка сценария из
доказательств и связка с Arduino-HEX.

### 12.1 Ручной путь (stock SimulIDE)

Существующий `prepare_circuit` + «Открыть HEX в SimulIDE» уже работают для
любого HEX, включая скетчевый. Дополнить: при выборе скетчевого HEX проверять
`stale_sketch_reason` (как сейчас для C++).

### 12.2 Автоматический путь (managed runner)

Мастер «Проверить Arduino-скетч» (`gui` диалог + `tools/verify_arduino_sketch.py`):

1. **Предусловия**: скетч собран и не устарел («Манифест и свежесть»); runner отвечает на
   `--mcu-ide-capabilities`; CircId MCU в схеме совпадает с платой
   (`mega328`/`mega2560`).
2. **Инвентаризация** схемы (`inspect_circuit`): MCU, SerialTerm, Voltage
   Source, существующие проводки.
3. **Предложение каналов/входов из evidence** (подтверждает пользователь):
   - наблюдаемые выходы `PinReport` → VCD `channels` (точные pinid схемы);
   - цифровые входы → только существующие подключённые `Voltage Source`
     (`pinid`); если источника нет — мастер честно говорит «добавьте Voltage
     Source в схему или пропустите вход», сам схему пользователя не переписывает
     (генерация собственной копии — только из шаблонов «Шаблоны схем»);
   - UART0: если evidence нашёл `Serial.begin(baud)` и в схеме есть
     `SerialTerm` с тем же baudrate — блок `serial` с `required_outputs`
     из выбранных пользователем строк/маркеров.
4. **Гейты**: startup-маркер + RXEN0 до ввода (переиспользовать
   `verify_terminal_draft`); иначе `NOT_VERIFIED`, функциональный прогон не идёт.
5. **Прогон пары** `SimulIDEAutomation.verify(original_hex, sketch_hex, scenario)`
   → отчёт в `verification/simulide/<run>/report.json` с интерпретацией:
   `PASS выбранных каналов` / `FAIL (различия)` / `NOT_VERIFIED`.
6. **Повторяемость**: опциональный same-HEX контроль кандидата (как в CI-опытах):
   два запуска одного HEX должны совпасть побайтно по TX-меткам; расхождение —
   `NOT_VERIFIED`, а не PASS/FAIL поведения.

### 12.3 Шаблоны схем (только для сгенерированных копий)

По образцу `integrations/simulide_sr2/{smoke,mega_smoke,uart_smoke,uno_uart_fixture}.py`
сделать `tools/make_simulide_fixture.py --board uno|mega --uart --inputs PD2,…`:
берёт закреплённую штатную схему SR2, добавляет `Voltage Source`/`SerialTerm`
в **копию**, проверяет `inspect_circuit`. Используется только для demo/тестов
и явного действия пользователя «создать тестовую схему».

### 12.4 Чего SimulIDE-автотест не докажет (фиксировать в UI и отчёте)

- неподключённые/ненаблюдаемые выводы; аналоговые входы и датчики
  (HC-SR04 и т. п. — нет модели источника в сценарии) → `NOT_VERIFIED` на канал;
- I2C/SPI-устройства без моделей; вложенные MCU; не-`mega328/2560` чипы;
- физическую плату/механику. Тайминг TX сравнивается только при явном
  `timing_tolerance_s`; совпадение текста UART ≠ совпадение таймингов.

---

## 13. Поэтапный план работ (PR-порядок)

Каждый этап — отдельный PR, предыдущие не ломаются; этапы 2–4 можно пропускать,
пользуясь ручным скетчем (этап 1 уже даёт ценность).

### ArduinoCliCompiler + FQBN + мастер зависимостей (без генератора)

- Файлы: `core/mcu_profiles.py` (поле `fqbn` пресетов P0), `core/config_manager.py`
  (ключи «Поиск и конфигурация»), `core/toolchain_finder.py` (`arduino_cli`),
  новый `core/arduino_compiler.py`, `core/arduino_toolchain.py` (проверки/подсказки).
- GUI: путь в настройках, действие «Собрать Arduino-скетч…» для выбора папки
  с `.ino` пользователем (вне проекта — тоже можно: HEX во временный каталог проекта).
- Тесты: юнит на fake-исполняемый файл (точный argv, отсутствие сетевых команд),
  маппинг FQBN, отказ при отсутствующем ядре с подсказкой. CI-интеграция:
  компиляция всех `arduino_*_smoke` фикстур для `uno` и `mega` (online-этап
  установки — только в CI-настройке, как сейчас в `convey15-build.yml`).
- Готово, когда: пользователь может собрать любой `.ino` кнопкой, офлайн.

### EvidenceBundle и детектор (только отчёт, без генерации кода)

- Файлы: новый `core/analysis/arduino_evidence.py`; подключить
  `analyze_pins`, `StaticAnalysisPipeline`, сигнатуры, строки, вычитание
  пустого скетча; `tools/build_arduino_api_catalog.py` + `arduino_catalog.json`
  («Порядок наполнения каталога»), пустой скетч строится локально arduino-cli в кэш проекта
  (хеш в evidence).
- GUI: действие «Arduino: офлайн-анализ», отчёт текстом + сохранение JSON.
- Тесты: на CI-HEXах фикстур — poll→`Serial.begin/read/write`,
  begin-only→нет `read`, empty→только core; конфликт board-кандидатов → unknown.
- Готово, когда: отчёт по `convey15`-HEX показывает плату/baud/API-гипотезы
  и честный список unresolved.

### Native C++ lifter (подмножество)

- Файлы: новый `core/analysis/ir_native_cpp.py` (обобщение
  `ir_structured_loops`), статус функций, fallback-пометки.
- Тесты: синтетические IR/ASM-кейсы (if/while/switch/for/return, struct-поля),
  негативные (icall без целей, timed-регистры, динамика по указателю →
  fallback с причиной); компиляция native-кандидата `CppCompiler` на фикстурах.
- Готово, когда: простые опрос/ответ и GPIO-фикстуры поднимаются в читаемый
  native C++ без VM; остальное — документированный отказ.

### Arduino-emitter

- Файлы: новый `core/analysis/arduino_emitter.py`; разбиение setup/loop («Разбиение на `setup()/loop()` и хелперы»),
  подстановки «Подстановка API» по каталогу API; выход «Выходные файлы» + маркеры статуса.
- GUI: вкладка «Arduino», действия генерации/синтаксиса/сборки («GUI и проект»).
- Тесты: golden-сниппеты по фикстурам (poll/banner/static-line) — наличие
  `Serial.begin`, пинов из PinReport; негативные: конфликт доказательств ⇒
  в .ino native-кусок + TODO, а не вызов API.
- Готово, когда: poll/banner-фикстуры дают собираемый `.ino`, а `convey15` —
  `PARTIAL`-скетч с unresolved-библиотеками (не ложный «полный» скетч).

### SimulIDE-мастер для скетча

- Файлы: `tools/verify_arduino_sketch.py`, диалог мастера в GUI, интеграция
  `stale_sketch_reason` в существующие SimulIDE-действия.
- Тесты: генератор сценария отклоняет неизвестные pinid, не-VoltageSource
  входы, несовпадение baud; same-HEX/identical-контроли на managed-runner в CI.
- Готово, когда: одна кнопка «собрать скетч → проверить в SimulIDE» даёт отчёт
  PASS выбранных каналов / FAIL / NOT_VERIFIED по фикстурам.

### Библиотеки по регистрам и платы

- Каталог: `pulseIn/shiftOut/tone/interrupts`, затем `Wire/SPI/EEPROM/Servo/SoftwareSerial`
  пробами «Метод probe-скетч → отпечаток»; платы по матрице «Матрица поддержки».
- Каждая библиотека — отдельный набор детекторов с фикстурой и негативным контролем
  (похожее имя ≠ доказательство).

### Усилители поверх готового скетча (опционально)

- Имена переменных/комментарии от локальной LLM (Ollama) — только как
  предложения в слой `ai`, без влияния на компиляцию; не блокирует офлайн-путь.
- Импорт pseudo-C из Rizin/Ghidra как подсказка для native lifter (после
  `normalize_cpp_identifiers`), с той же fail-closed дисциплиной.

---

## 14. Тестовая матрица (минимум)

| Слой | Проверка |
|---|---|
| Юнит | FQBN-список; argv arduino-cli без сети; `stale_sketch_reason`; safety-отказ на абсолютных include; evidence-слияние с конфликтом |
| Детектор | HEXи фикстур empty/begin/read/print/poll/banner/static-line/String-line (Uno+Mega): ожидаемые API на месте, отсутствующие API не появляются |
| Генератор | .ino собирается arduino-cli для сгенерированных poll/banner/static; `convey15` — PARTIAL; выдуманных вызовов API нет (проверка по списку unsupported) |
| Native | синтетические кейсы структурирования + отказы по причинам; компиляция при `native_ok` |
| SimulIDE | same-HEX PASS; изменённый HEX FAIL; тихий канал → NOT_VERIFIED; сценарий с чужим pinid/baud → отказ до запуска |
| Регрессия | существующие IR/I/O/exact тесты и host-контракты CI — без изменений поведения |

---

## 15. Риски и границы обещаний

1. **Исходники не восстанавливаются полностью.** Имена переменных, структура
   библиотек и версии в чужом HEX принципиально недоопределены. Продукт обещает
   «доказуемо собираемый кандидат с отчётом», а не «ваш оригинальный скетч».
2. **Инлайнинг и LTO** ломают сигнатуры; поэтому доказательства — стек
   (pin-эксплорер + отпечатки проб + вычитание), а не одна маска.
3. **Тайминги**: native C++ и скетч не обязаны совпадать по тактам с оригиналом;
   SimulIDE сравнивает выбранные каналы/байты и (явно) TX-метки. Молчаливый
   канал — NOT_VERIFIED.
4. **Модели компонентов SimulIDE** ограничены (нет аналоговых/датчикных
   источников в автосценарии); HC-SR04-подобные контуры проверяются только
   вручную в stock GUI.
5. **Зависимости не бандлятся в репозиторий** (arduino-cli, ядра, библиотеки,
   managed SimulIDE — внешние, с закреплёнными версиями и SHA в CI-рецепте).
   Онлайн-шаг — только первичная установка через мастера.
6. **Лицензии**: при сборке/распространении managed-SimulIDE соблюдать AGPL-3.0
   (уже отмечено в `integrations/simulide_sr2/README.md`).

---

## 16. Решения по умолчанию и открытые вопросы

Принятые по умолчанию (можно изменить до начала работ):

- Приоритет плат: Uno/Nano (328P) и Mega 2560; ATmega4809/ATtiny85 — позже.
- Первая версия генератора — только Arduino Core API; библиотеки — набором детекторов.
- `.ino` создаётся только при найденном Arduino Core; иначе native `.cpp`.
- Мастер SimulIDE не правит схему пользователя; правки — только в копии/шаблоне.

Открытые вопросы к владельцу проекта:

1. Бандировать ли arduino-cli для Windows в дистрибутив IDE (размер/лицензии),
   или оставить внешнюю установку с мастером? (Рекомендация: внешняя + доктор.)
2. Нужен ли в P0 FQBN для Nano 168/Pro Mini 3V3 на 168P, или достаточно 328P-вариантов?
3. Допустим ли автоматический `core install` из мастера при наличии сети
   (с подтверждением), или только инструкция пользователю?

---

## Приложение A. Соответствие пресетов и FQBN (этап P0)

| `board_id` | MCU | F_CPU | FQBN |
|---|---|---|---|
| `uno_r3` | atmega328p | 16 МГц | `arduino:avr:uno` |
| `nano_new` | atmega328p | 16 МГц | `arduino:avr:nano:cpu=atmega328` |
| `nano_old` | atmega328p | 16 МГц | `arduino:avr:nano:cpu=atmega328old` |
| `pro_mini_5v` | atmega328p | 16 МГц | `arduino:avr:pro:cpu=16MHzatmega328` |
| `pro_mini_3v3` | atmega328p | 8 МГц | `arduino:avr:pro:cpu=8MHzatmega328` |
| `mega_2560` | atmega2560 | 16 МГц | `arduino:avr:mega:cpu=atmega2560` |

Проверка истины — `boards.txt` установленного `arduino:avr@1.8.8` в CI.

## Приложение B. Пример сценария SimulIDE из доказательств (Mega UART)

```json
{
  "duration_s": 0.5,
  "tolerance_s": 0.00002,
  "inputs": [],
  "channels": {"mega2560-63-PORTD7": "mega2560-63-PORTD7"},
  "serial": {
    "terminal_id": "SerialTerm-901",
    "baudrate": 115200,
    "capture_from_s": 0,
    "timing_tolerance_s": 0.00002,
    "inputs": [{"time_s": 0.25, "text": "G5 S1000\n"}],
    "required_outputs": ["READY"]
  }
}
```

IDs — только из конкретной схемы пользователя; baudrate обязан совпадать
с `SerialTerm` в схеме (валидирует `validate_scenario`).

## Приложение C. Definition of Done для фичи в целом

- [ ] этапы влиты, существующие тесты зелёны.
- [ ] Офлайн-прогон без сети: анализ → скетч → сборка → SimulIDE-отчёт на poll-фикстуре.
- [ ] `convey15.ino` собирается из UI; его HEX даёт `PARTIAL`-скетч без ложных API.
- [ ] Ни один путь не вызывает сетевой CLI в рантайме (тест состава команды).
- [ ] Документация: раздел в README/help про установку зависимостей и границы проверки.