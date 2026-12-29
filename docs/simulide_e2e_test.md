# Настоящий прогон SimulIDE-мастера (env-gated e2e)

`tests/test_simulide_e2e.py` гоняет пару HEX через **реальную managed-сборку
SimulIDE** и схему пользователя. В CI и на машинах без SimulIDE оба теста
пропускаются (skip) — это нормально. Задавать переменные окружения нужно
только осознанно: с ними отказ раннера или `NOT_VERIFIED` — это **fail**
теста с причиной в сообщении (прогон не состоялся по-настоящему).

> Нужна именно **managed-сборка** SimulIDE (протокол `--mcu-ide-capabilities`
> / `--mcu-ide-run`, JSON по stdio). Штатный SimulIDE этот протокол не
> поддерживает — capabilities-тест скажет об этом прямо.

## Что нужно подготовить

1. **Managed-раннер**: путь к исполняемому файлу управляемой сборки.
2. **Схема пользователя** (`.sim1`/`.simu`) — см. чек-лист ниже.
3. **Оригинальный HEX** прошивки (тот, что реконструировали).
4. **Candidate HEX**: сгенерированный скетч, собранный тем же FQBN, что
   оригинал (кнопка сборки в GUI / `ArduinoCliCompiler`), файл `.hex`
   из результата компиляции.
5. **`evidence.json`** из анализа и генерации (лежит рядом со сгенерированным
   скетчем в выводе реконструкции).

## Минимальная схема (чек-лист)

1. В SimulIDE создать схему с платой под свой MCU (Uno/ATmega328P или
   Mega2560) — тип из evidence (`SIMULIDE_TEST_MCU`, по умолчанию
   `atmega328p`).
2. Добавить **LED + резистор ~220 Ω** между пином платы и GND. Пин лучше
   брать из evidence: сначала сделай реконструкцию и посмотри, какие
   OUTPUT-пины доказаны (предложение мастера печатает их на старте).
   Мастер предложит каналы только для пинов, чей точный pinid есть в
   схеме; отсутствующие перечислит как пропущенные.
3. Опционально: **SerialTerm** — только если нужен UART-канал; baud в
   терминале должен совпадать с `Serial.begin(baud)` из evidence.
4. Опционально: **Voltage Source** на входном пине — только через него
   разрешены цифровые входные события (файлом `SIMULIDE_TEST_INPUTS_JSON`).
5. Схему **не нужно** нигде специально именовать;CircId MCU узнаётся либо
   автоматически (в схеме ровно один MCU), либо явно:

   ```python
   from core.emulator.simulide_inspector import inspect_circuit
   print(list(inspect_circuit("schema.sim1").get("mcu_pins", {})))
   ```

## Запуск

bash:

```bash
SIMULIDE_RUNNER=/path/to/managed-simulide \
SIMULIDE_TEST_CIRCUIT=./schema.sim1 \
SIMULIDE_TEST_ORIGINAL_HEX=./original.hex \
SIMULIDE_TEST_CANDIDATE_HEX=./build/demo.ino.hex \
SIMULIDE_TEST_EVIDENCE=./reconstructed_src/sketch/demo/evidence.json \
python -m pytest tests/test_simulide_e2e.py -v
```

PowerShell:

```powershell
$env:SIMULIDE_RUNNER = "C:\path\to\managed-simulide.exe"
$env:SIMULIDE_TEST_CIRCUIT = ".\schema.sim1"
$env:SIMULIDE_TEST_ORIGINAL_HEX = ".\original.hex"
$env:SIMULIDE_TEST_CANDIDATE_HEX = ".\build\demo.ino.hex"
$env:SIMULIDE_TEST_EVIDENCE = ".\reconstructed_src\sketch\demo\evidence.json"
python -m pytest tests/test_simulide_e2e.py -v
```

Опциональные переменные (`SIMULIDE_TEST_CIRC_ID`, `_MCU`, `_CHANNELS`,
`_INPUTS_JSON`, `_SERIAL_INPUTS_JSON`, `_REQUIRED_OUTPUTS`, `_OUTPUT_DIR`,
`_PROJECT_DIR`, `_DURATION_S`, `_TOLERANCE_S`, `_SKIP_SAME_HEX=1`) описаны
в docstring файла теста. Тот же прогон без pytest — CLI:
`python tools/verify_arduino_sketch.py --help` (коды выхода 0/1/2 =
PASS/FAIL/NOT_VERIFIED).

## Как читать результат

| Исход | Смысл |
|---|---|
| 2 skipped | env не задан — прогона не было (норма для CI) |
| capabilities fail | раннер не отвечает по протоколу или не заявил MCU — проверь путь и сборку |
| pair **PASS** | выбранные наблюдаемые каналы (и UART, если задан) совпали в допуске на этой схеме/сценарии |
| pair **FAIL** | каналы реально разошлись — детали (`mismatches`) в отчёте прогона |
| pair fail-тест c `NOT_VERIFIED` | прогон не состоялся как доказательство: раннер отказал до вердикта, same-HEX нестабилен или наблюдения неполны — причина в поле `detail`, отчёт в `SIMULIDE_TEST_OUTPUT_DIR` (или временном каталоге pytest) |

PASS означает совпадение **только выбранных каналов** на этой схеме и
сценарии (поле `scope_note` в отчёте), а не полную эквивалентность прошивок.
Same-HEX контроль не отключай без причины: два запуска одного HEX обязаны
совпадать, иначе вердикт пары недостоверен.
