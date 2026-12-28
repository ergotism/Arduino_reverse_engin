# new — SimulIDE-мастер для сгенерированного скетча (реформа R7)

Дата: 2026-12-28. Этап R7 плана `docs/REFORM_PLAN.md` (SimulIDE sketch master).

## Что построено

`core/emulator/simulide_sketch_verify.py` собирает сценарий проверки пары
«оригинал HEX ↔ HEX сгенерированного скетча» из доказательств и конкретной
схемы пользователя, а затем запускает существующий управляемый runner
(`SimulIDEAutomation.verify`) и честно интерпретирует результат.

Принципы (fail-closed, без выдумок):

- VCD-каналы предлагаются **только** для доказанных OUTPUT-пинов
  (`pinMode(..., OUTPUT)` уровня `pattern/pin_explorer/user/imported/fingerprint`),
  чей точный pinid MCU реально есть в выбранной схеме. Пины evidence,
  отсутствующие в схеме, перечисляются в предложении как пропущенные —
  канал для них не выдумывается и остаётся `NOT_VERIFIED`.
- Цифровые входы разрешены только через уже подключённый в схеме
  `Voltage Source` на той же сети. Мастер схему пользователя не правит.
- UART0-блок включается только если одновременно: evidence доказал
  `Serial.begin(baud)`; в схеме ровно один `SerialTerm` с тем же baudrate;
  пользователь явно задал строки ввода. Команды из прошивки не извлекаются
  и не изобретаются.
- Собранный сценарий обязательно проходит существующий строгий
  `validate_scenario` (неизвестные pinid/поля/baud → отказ до запуска).
- Обязательный **same-HEX контроль**: два запуска одного HEX кандидата
  обязаны совпасть; иначе вердикт `NOT_VERIFIED` («прибор нестабилен»),
  а не PASS/FAIL поведения.
- Вердикты: `PASS` = совпали только выбранные наблюдаемые каналы
  (и UART, если задан) на этой схеме/сценарии; `FAIL` = расхождение;
  `NOT_VERIFIED` = неполные/неоднозначные наблюдения или отказ runner.
  Полная эквивалентность никогда не утверждается (`equivalence_proven=False`
  в отчёте runner сохраняется).
- Отчёт `sketch_verify_report.json` регистрируется в `ArtifactRegistry`
  (`simulide_report`, проверка `simulide_sketch_io`) с SHA-256 оригинала,
  кандидата, схемы и сценария: любая правка входных данных делает
  вердикт `STALE`.

## Точки входа

- GUI: меню «Инструменты → Arduino: проверить скетч в SimulIDE…»
  (`MainWindow.action_verify_sketch_simulide`). Берёт свежий HEX скетча
  (манифест `stale_sketch_reason` обязан быть чист), `evidence.json`
  из каталога скетча (SHA должен совпадать с оригиналом проекта),
  сохранённую схему/ MCU (`_simulide_setup()`), runner из настроек.
  Предложение мастер показывает пользователю на подтверждение.
  Необязательные файлы входов: `verification/simulide/sketch_inputs.json`
  (список `{time_s,pinid,value}`) и `sketch_serial_inputs.json`
  (список `{time_s,text}` или объект с `inputs`/`required_outputs`).
  Фон — действие воркера `simulide_sketch_verify`.
- CLI: `tools/verify_arduino_sketch.py` (коды выхода 0/1/2 = PASS/FAIL/NOT_VERIFIED).
- Конвейер: `make_pipeline_verifier(...)` — адаптер под
  `PipelineOptions.simulide_verifier(original, candidate, evidence)`
  стадии `verify_simulide` в `core/pipeline.py`.

## Пример CLI

```bash
python tools/verify_arduino_sketch.py \
  --circuit schema.sim1 --circ-id mega328-109 --mcu atmega328p \
  --original backup/original_firmware.hex \
  --candidate verification/arduino/output/demo.ino.hex \
  --evidence reconstructed_src/sketch/demo/evidence.json \
  --runner /path/to/managed-simulide \
  --output-dir verification/simulide/sketch \
  --project-dir .            # необязательно: регистрация в artifacts.json
```

Каналы по умолчанию — все доказанные OUTPUT из схемы; явный список —
`--channels pinid1,pinid2`. События входов и UART-строки — только файлами
(`--inputs-json`, `--serial-inputs-json`), `--skip-same-hex` отключает
контроль стабильности (не рекомендуется).

## Тесты

`tests/test_reform_r7_simulide.py` — 15 тестов: предложение каналов из
evidence+схемы, отказ по неизвестному каналу/без канала, входы только от
Voltage Source, UART только при совпадении baud и заданных строках,
hint-вызовы не становятся каналами, матрица интерпретации, PASS с
same-HEX контролем, нестабильный same-HEX → NOT_VERIFIED, FAIL,
отказ runner → NOT_VERIFIED, устаревший кандидат не запускается,
реестр + STALE, адаптер конвейера, CLI целиком с fake runner
(протокол `mcu-ide-simulide-runner-v1`), наличие GUI-действия.
Штатная SimulIDE SR2 этим протоколом не обладает — тесты честны про это.

## Честные ограничения

- Проверяется только то, что видно на выбранной схеме: неподключённые
  пины, механика, тайминги вне допуска — `NOT_VERIFIED`, не PASS.
- Подпись runner принимается на веру (аттестация в протоколе), как и у
  всего автоматизированного пути SimulIDE в проекте.
- Известный дефект convey15 (рассинхрон фронтов GPIO ~14 мс при допуске
  20 мкс) этим мастером не закрывается: он будет честно давать FAIL
  на таких сценариях, пока не исправлен сам генератор/тайминг.
