# AGENTS.md — MCU Reconstruction IDE

Руководство для агента-разработчика, работающего с этим репозиторием.

> Действующая продуктовая политика, требования, ожидания и планы — [docs/POLICY.md](docs/POLICY.md) (прежние плановые документы ею заменены и сохранены как история). Этот файл — инженерный процесс разработки; при противоречии продуктовая часть решается POLICY.md, процессная — здесь.

## 1. Разделение двух агентов

В проекте существуют **два разных агента** — не смешивать их роли и код:
1. **Агент разработки (внешний):** редактирует код самой IDE, тесты, конфиги и документацию.
2. **Внутренний AI-агент анализа прошивок (`core/ai/`):** работает внутри приложения поверх дизассемблированного/декомпилированного кода прошивок МК (аннотации, комментарии, имена функций и переменных, поиск багов, реконструкция C/C++).

Внутренний агент не должен напрямую трогать виджеты `gui/` или перезаписывать защищённый оригинал прошивки и ручную разметку пользователя.

## 2. Текущая структура проекта

- `main.py` — точка входа GUI (PySide6).
- `core/hex_utils.py` — безопасная загрузка Intel HEX / BIN с проверкой размера файла и адресного разрыва (защита от OOM).
- `core/config_manager.py` — `ConfigManager` (хранит `settings.json` портативно в `<приложение>/config/`, откат в каталог ОС при недоступной записи; локальные инструменты — `<приложение>/tools/`; оба каталога в `.gitignore`; переопределение env `MCU_IDE_CONFIG_DIR`/`MCU_IDE_TOOLS_DIR`; атомарная запись, `0o600` на POSIX).
- `core/toolchain_finder.py` — автообнаружение тулчейнов: PATH, Arduino15 (Boards Manager ставит туда avr-gcc/avrdude), PlatformIO, WinAVR, явные пути из настроек; установка Arduino IDE 2.x находится по реестру Windows и стандартным каталогам ОС (env `ARDUINO_IDE_DIR` в приоритете) — встроенный `arduino-cli` берётся из `resources/app/lib/backend/resources/` установки, найденные `arduino_ide_dir`/`arduino15_dir` отдаются в `ToolchainPaths` для диагностики (диалог «Зависимости»).
- `core/project_manager.py` — создание/открытие проектов, валидация имени (без path traversal), read-only бэкап оригинала прошивки, сохранение C++ и AI-аннотаций.
- `core/analysis/analysis_db.py` — постоянная база анализа `AnalysisDB` (`disasm/analysis_db.json`) со слоями `user > imported > ai > auto`, `verbosity` (`compact`/`verbose`), `xrefs` и `bookmarks`, транзакциями `undo()`/`redo()`, `clear_layer()`, `delete_comment()`, безопасным наложением аннотаций (`render_annotated_asm` с визуальной подменой операндов и `hidden_layers`) и экспортом переименований (`export_renamed_asm`).
- `core/analysis/avr_hardware_defs.py` — встроенные карты SFR (I/O, ext I/O, AVRxt `atmega4809`), битов, границ SRAM (`AVR_SRAM_BOUNDS`) и распиновки Arduino для всех 9 профилей AVR, плюс опциональный парсер `avr/io*.h`.
- `core/analysis/static_analyzer.py` — детерминированный оффлайн-анализатор `StaticAnalysisPipeline` (7 проходов: SFR/SVD-MMIO, Xrefs/SRAM-переменные, идиомы/строки, `DataFlowAndAbiPass`, функции/CRT/UART baudrate/задержки/находки `isr_nesting` и `isr_race`, `SignatureMatchPass`, `StructuresAndTablesPass`). Пишет строго в слой `"auto"`, всегда запускается пользователем вручную по кнопке.
- `core/analysis/dataflow.py` — внутрипроцедурный Data-Flow анализ AVR (CFG, forward constant propagation с решёткой `UNDEF`/`0..255`/`TOP`, 16-битными парами, переносом `subi`/`sbci` и символьной базой `base+idx`, backward liveness, детектор стекового фрейма `Y` и вывод сигнатур AVR-GCC ABI `FunctionSignature`).
- `core/analysis/deep_passes.py` — проходы Stage 6B (`DataFlowAndAbiPass` и `StructuresAndTablesPass`): расшифровка битовых масок SFR (`format_bitmask`), уточнение `UBRR` и вложенных `_delay_ms`, polling-циклы и находки `wdt_busy_wait`, прототипы ABI и константные аргументы на вызовах, `switch/case` (`ijmp` и каскады `cpi+breq`), структуры (`ldd`/`std`) и `PROGMEM`-таблицы (`lpm`/`elpm`).
- `core/analysis/signatures.py` — база маскированных байтовых и мнемонических сигнатур `SignatureDatabase` (`avr-libc`, `libgcc`, Arduino Core + загрузка пользовательских `.json`) и `run_signature_pass` (пишет в слой `"auto"`).
- `core/analysis/signature_extractor.py` — автоматическое извлечение сигнатур там, где имена функций уже известны: ELF с `.symtab` (`extract_from_elf`: символы из `symbol_importer`, инструкции — переданный дизассемблер GUI-воркера на avr-objdump либо capstone) и текущая прошивка по IR + карте адрес→имя без слоя `"auto"` (`rules_from_ir_program`). Обобщение: операнды переходов → `*`, абсолютный адрес `lds/sts` → `<addr>`; `main/setup/loop` и `sub_*` пропускаются, C++-методы сводятся минимальным деманглером `demangle_simple` к `Class__method` (неразобранное пропускается). Слияние в пользовательскую базу `signatures_custom.json` в `config/` приложения (`merge_rules_into_file`, атомарно, варианты одного имени сосуществуют, битый JSON не затирается); GUI подхватывает файл при старте и после извлечения.
- `core/analysis/signature_corpus.py` + `tools/build_signature_corpus.py` — пакетный корпус сигнатур: каталог учебных скетчей (`ARDUINO_AVR_CORPUS`, по одному на штатную функцию Arduino/avr-libc/libgcc; `volatile`-аргументы и приёмники против dead-code elimination; макросы/inline помечены `expect_symbol=False`), генерация корпусов, внешние JSON-каталоги функций библиотек (`load_catalog_file`), CLI `build_signature_corpus.py` (--compile: arduino-cli -> ELF -> `extract_from_elf` -> слияние; GUI-действие «Собрать корпус сигнатур» — та же петля в воркере с подтверждением).
- `core/analysis/symbol_importer.py` — парсеры `.elf` (чистый Python ELF32/ELF64 LE/BE с лимитами и маппингом AVR Flash/SRAM/EEPROM), `.map` (GNU `ld`) и `.sym` (`nm` / IDA) с транзакционным применением `apply_imported_symbols` в слой `"imported"`.
- `core/analysis/device_desc.py` — безопасные XML-парсеры официальных **ATDF** (AVR) и **CMSIS-SVD** (ARM Cortex-M / RISC-V, включая `derivedFrom`, `dim`/`dimIncrement`, 3 формата битовых полей) с блокировкой `<!DOCTYPE`/`<!ENTITY` и лимитом 32 МБ.
- `core/analysis/firmware_diff.py` — побайтовый diff образов `.hex`/`.bin` (`diff_firmware_files`) и позиционно-независимое сравнение функций ASM / «вычитание пустого скетча» Arduino (`diff_disasm_functions`, `apply_subtraction_to_db`).
- `core/representations.py` — реестр архитектуры представлений объекта: ровно три представления (`pseudo_c`→`pseudo.c`, `sketch`→`<проект>.ino`, `native`→`native.cpp`), варианты генерации A (детерминированный) и B (недетерминированный: догадки/LLM/сторонний декомпилятор, только с доказательством эквивалентности), нормализация legacy-имён старых проектов (strict/heuristic/merged/c_skeleton/cpp → ближайшее представление) для чтения/диагностик. Прежние треки представлениями не являются: страницы и файлы strict/heuristic/merged/c_skeleton удалены, движки — внутренние стратегии.
- `core/analysis/readable_cpp.py` — презентационный слой читаемости C++ на границах вывода (`readable_cpp_code`/`readable_section`/`readable_body_lines`): SSA-имена лифтера (`v_0x…_rN`/`j_0x…_rN`) свёрнуты в одну переменную на регистр, версионированные флаги — словами (`carry`), прототипы/вызовы и `#include` выровнены, недостижимые локальные хвосты вырезаны. Идемпотентен; движки/SMT/DREAD работают с сырым выводом, readable применяется только при записи файлов и показе в редакторах (конвейер + представления pseudo-C/native/sketch в GUI и файлах).
- `core/analysis/code_tools.py` — Qt-независимые хелперы навигации и оглавления для ASM и C/C++.
- `core/analysis/binary_inspector.py` — `BinaryInspector`: чтение байт и декодирование `u16/u32` (LE/BE), извлечение строк ASCII/UTF-16LE/UTF-16BE с адресами, расчёт энтропии Шеннона по блокам.
- `core/analysis/chunker.py` — разбиение больших листингов и функций на чанки с перекрытием (`chunk_text`, `chunk_asm_by_functions`).
- `core/git_tracker.py` — `ProjectGitTracker`: изолированный Git-репозиторий внутри папки проекта (исключает и блокирует `backup/`, коммиты, лог, diff, восстановление файлов).
- `tools/install_rizin.py` — безопасный установщик официальных релизов Rizin + `rz-ghidra` (только с `https://github.com/rizinorg/`, защита от ZIP/TAR-slip; на Windows ставит официальный архив Cutter с `rizin.exe` и `core_ghidra.dll`).
- `core/backends/base_backend.py` — абстрактный контракт `BaseBackend` (`check_tools`, `disassemble`, `assemble`, `round_trip_verify`, `verify_asm_file`, `capabilities`).
- `core/backends/registry.py` — `BackendRegistry` для автовыбора доступного бэкенда под профиль МК/ЭБУ (`avr`, `objdump`, `capstone`, `rizin`, `ghidra`).
- `core/backends/avr_backend.py` — реализация `BaseBackend` для AVR (полный round-trip бит-в-бит + legacy-алиасы).
- `core/backends/{objdump,capstone,rizin,ghidra}_backend.py` — read-only бэкенды для ARM Cortex-M, RISC-V, Infineon TriCore (MED17/EDC17) и NXP PowerPC (MED9).
- `core/binary_verifier.py` — каноническое побитовое сравнение образов `compare_files()` (dict) и `verify_bit_exact()` (tuple).
- `core/ai/prompts.py` — шаблоны промптов (`SYSTEM_PROMPT_FIRMWARE_AGENT` + промпты оркестратора, плейсхолдеры вида `__NAME__`, однопроходная подстановка).
- `core/ai/tools.py` — `AgentToolRegistry` и Pydantic-валидируемые инструменты внутреннего агента (read-only + write строго в слой `"ai"`).
- `core/ai/firmware_agent.py` — отдельный внутренний AI-агент `FirmwareAgent` (`native_tools` / `json_loop` / `auto`, транзакционный запуск в `AnalysisDB`, кооперативная отмена, переиспользование политики `local_only` / HTTPS из `AIOrchestrator`).
- `core/ai/ai_orchestrator.py` — `AIOrchestrator` (по умолчанию `ai_provider="offline"`, блокирует сетевые вызовы LLM `PermissionError`; Pydantic-валидация, строгая изоляция ключей по провайдерам, политика `local_only`, префиксы LiteLLM).
- `core/artifacts.py` — реестр артефактов проекта (`artifacts.json`): Artifact (kind/path/SHA/inputs/generator), VerificationRecord с вердиктами слоёв (`PASS/FAIL/NOT_VERIFIED/STALE/EXACT_IMAGE/...`), `stale_reason`/`verdict_for` по входным SHA. Прежний PASS не переносится на изменённые входы.
- `core/arduino_compiler.py` — офлайн `ArduinoCliCompiler` (arduino-cli compile; сетевые подкоманды запрещены тестом состава команды), манифест `<hex>.arduino.build.json`, `stale_sketch_reason`, доктор-подсказки с закреплёнными версиями CI (CLI 1.6.1, `arduino:avr@1.8.8`).
- `core/analysis/arduino_evidence.py` — `EvidenceBundle` (плата/Core/API/библиотеки/конфликты) из IR+pin+сигнатур+UBRR-скана; уровни `user>imported>fingerprint>pattern/pin_explorer>hint`; конфликт блокирует генерацию API. Регистровые детекторы `_scan_register_detectors` (адреса из `avr_hardware_defs.HardwareDefs`) детектируют SPI/Wire/EEPROM/tone/Servo/attachInterrupt только при доказанных аргументах; `pulseIn/shiftOut/shiftIn` эвристиками НЕ детектируются — они закрыты компиляторным каталогом отпечатков `arduino_catalog.json` (см. `docs/arduino_api_detectors.md`, `docs/arduino_api_catalog.md`).
- `core/analysis/arduino_emitter.py` — `.ino`+`native.cpp` только по доказанным вызовам (статус `PARTIAL`; недоказанное — TODO с адресами); без Core `.ino` требует явного `wrap_without_core`. Готовый скетч (представление sketch) из внутренних тел собирает `core/verification/sketch_ready.py`; представление native пишется readable-слоем на границе файла.
- `core/pipeline.py` (+ `tools/reconstruct.py`) — последовательный конвейер IR→пины→evidence→генерация→сборка→verify с отчётом по этапам; fail-closed, Qt-независимый.
- `core/debugger.py` + `core/system_monitor.py` + док `gui/widgets/debug_monitor_dock.py` — хост-отладчик (breakpoints, step/step-over/step-out, call stack, coverage) поверх `avr_executor` и история снимков монитора; неподдержанная инструкция — явный стоп, не пропуск.
- `core/analysis/flow_graphs.py` — IR-графы: вызовы с корнями reset/ISR, прерывания (вектор→обработчик→вызовы), блок-схема CFG функции с обратными рёбрами; GUI-режимы в `GraphWidget`.
- `core/cpp_compiler.py` — сборка восстановленного C++ и быстрая проверка синтаксиса `check_syntax()` (`-fsyntax-only`) с проверкой директив `check_cpp_safety()`.
- `core/emulator/emulator_engine.py` — запуск `simavr`; при его отсутствии возвращает `is_mock=True, success=False` (запрещены фиктивные 100% PASS).
- `core/emulator/simulide_controller.py` — файловый адаптер SimulIDE SR2: копии `.sim1/.simu` с указанным HEX, явная проверка MCU, запуск внешнего окна; в SR2 нет удалённого API для автоматического сравнения I/O.
- `core/emulator/simulide_trace.py` — ограниченное сравнение цифровых трасс CSV (фронты, допуск по времени, без утверждений о происхождении данных).
- `core/emulator/simulide_vcd.py` — мультиканальное офлайн-сравнение VCD для произвольных цифровых сигналов без предположений о распиновке и без утверждений об автоматическом управлении SimulIDE.
- `core/emulator/simulide_automation.py` — строгий контракт для отдельного runner управляемой SimulIDE с проверкой capabilities, изоляции и захватов; сам бинарник runner не поставляется (см. `docs/SIMULIDE_AUTOMATION.md`).
- `core/emulator/simulide_sketch_verify.py` (+ `tools/verify_arduino_sketch.py`) — SimulIDE-мастер для скетча. Сценарий строится только из EvidenceBundle + инвентаризации схемы пользователя (OUTPUT-каналы, входы только от подключённого Voltage Source, UART только при доказанном `Serial.begin`, совпадающем `SerialTerm` и явных строках), проходит `validate_scenario`, same-HEX контроль обязателен, вердикт регистрируется в `ArtifactRegistry` с входными SHA. Схему пользователя не правит, команды не выдумывает (см. `docs/simulide_sketch_verification.md`).
- `core/emulator/simulide_inspector.py` — офлайн-инвентаризация сохранённых схем (компоненты, MCU, параметры, соединения и подсказки для наблюдения); не получает данные запущенного SimulIDE.
- `core/behavioral_verifier.py` — `BehavioralVerifier` (`compare_executions`, `run_full_verification`, `verify_io_equivalence`).
- `core/hardware_manager.py` — обёртка над `avrdude` (чтение lock/fuse-битов вкл. UPDI `fuse0..fuse8`, Flash, EEPROM, запись Flash с защитой бутлоадера, 1200-bps touch для 32U4/Nano Every, динамические таймауты).
- `core/terminal/serial_transport.py` — Qt-free транспорт (`SerialConfig`, `open_serial`, `read_chunks`); `gui/widgets/serial_client.py` — Qt-обёртка `SerialClient` с сигналами (`open_port` / `close_port`, не перекрывать `QObject.connect` / `disconnect`).
- `gui/` — окно `MainWindow` (левые вкладки: ASM, Строки, Hex & Энтропия, Граф Call/CFG `GraphWidget`), доки (`AIDockWidget` с 4 вкладками: Аудит/AI-Агент/Символы/Xrefs `XrefsPanelWidget`, `SerialDockWidget`), отдельное немодальное окно Git (`GitWindow` + безопасный `GitTerminalDialog`), редактор `CodeEditor` + `FindReplaceBar`, диалоги `XrefsDialog` и `FirmwareDiffDialog`, подсветка, темы.

## 3. Обязательные правила безопасности и качества

- Никакого `shell=True` в `subprocess.run`; всегда задавать `timeout` и валидировать аргументы CLI.
- Любые файлы Intel HEX читать через `core/hex_utils.py` до материализации плоского буфера.
- Никогда не подмешивать API-ключ одного AI-провайдера в другой (в частности, не передавать `OPENAI_API_KEY` в `ollama` / `anthropic` / `deepseek`).
- Не отключать проверку `local_only` и запрет отправки API-ключа по открытому `http://` на внешний хост.
- Вывод LLM в `QTextEdit` вставлять только через `setPlainText()`, не через `setText()` / `setHtml()`.
- Сохранять SHA-256 в нижнем регистре.
- При запуске `QThread` в GUI запрещать параллельный перезапуск без завершения предыдущего потока и корректно останавливать потоки в `closeEvent`.
- Любое изменение контракта в `core/` сопровождать обновлением вызовов в `gui/` и тестов в `tests/`.
- Внутренний AI-агент (`core/ai/tools.py`, `firmware_agent.py`) всегда пишет только в слой `"ai"` и не имеет доступа к `gui/`, `backup/`, файловой системе и `subprocess`.
- В `MainWindow` при запуске `FirmwareAgent` и `StaticAnalysisPipeline` в `QThread` передавать изолированную копию `AnalysisDB` (`from_dict(to_dict())`), чтобы исключить гонки данных с UI-потоком.
- Статический автоанализ (`StaticAnalysisPipeline`) всегда запускается пользователем вручную по кнопке — никогда автоматически после дизассемблирования.

## 4. Запуск тестов

```bash
QT_QPA_PLATFORM=offscreen python -m pytest -q tests/
python tools/gen_module_docs.py --check   # свежесть справочника модулей
```
