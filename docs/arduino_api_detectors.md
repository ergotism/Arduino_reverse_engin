# Детекторы API по регистрам: Wire/SPI/EEPROM/Servo/tone/attachInterrupt

Дата: 2026-12-28. Расширение каталога API пробами; см. исторические планы
(`REFORM_PLAN.md`, `ARDUINO_OFFLINE_SIMULIDE_PLAN.md`; в репозиторий не включены).

## Принцип

Как и UBRR-скан evidence (→ `Serial.begin`), новые детекторы работают
линейным проходом по IR с отслеживанием `ldi`/`mov`-констант и известных
бит SFR (через `sbi`/`cbi` и связку `in → sbr/cbr/andi → out`). Адреса
регистров берутся из `core/analysis/avr_hardware_defs.py` (`HardwareDefs`)
по имени — для ATmega328P и ATmega2560. Запись через указатель (`std`)
доказательством не является. Вызовы (`call`/`rcall`) сбрасывают знания.

## Что детектируется и с какой достоверностью

| API / библиотека | Паттерн | Certainty | Генерация в `.ino` |
|---|---|---|---|
| `SPI.begin()` | SPCR: биты SPE+MSTR известны = 1 | `pattern` | `SPI.begin();` в setup + `#include <SPI.h>`; SPSR SPI2X — поле `spi2x`, вызова `setBitOrder`/делителя не выдумываем |
| `SPI.transfer(v)` | запись константы в SPDR после доказанного begin | `pattern` | `SPI.transfer(0xVV);` в loop() — только с доказанным значением; неизвестное → unsupported TODO |
| `Wire.begin()` | TWCR: бит TWEN известен = 1 | `pattern` | `Wire.begin();` в setup + include |
| `Wire.setClock(400000)` | TWBR/TWSR дают SCL ≈ 400 кГц (±0,5%) | `pattern` | только для 400 кГц (100 кГц — умолчание `Wire.begin()`); нестандартный SCL — note в evidence |
| Транзакции Wire | записи в TWDR | — | не генерируются: адрес/`beginTransmission`/`write`-последовательность не доказаны → unsupported |
| `EEPROM.write(addr, val)` | EECR: EEMPE затем EEPE (как в ядровой библиотеке), EEARL/EEARH/EEDR — константы | `pattern` | вызов с доказанными addr/value; иначе unsupported |
| `EEPROM.read(addr)` | EECR: EERE=1 при EEPE=0, EEAR — константы | `pattern` | вызов с доказанным addr |
| `tone(...)` | одна функция: TCCR2A без COM2A-toggle + TCCR2B + OCR2A + TIMSK2 OCIE2A; ISR TIMER2_COMPA дёргает пин (вызов или запись PORT) | `hint` | **не генерируется**: пин/частота/длительность не доказаны; TODO в loop() |
| Servo | Timer1 + TIMSK1 OCIE1A + константы 544 и 2400 в одной сборке + вектор TIMER1_COMPA | `fingerprint` (библиотека) | только `#include <Servo.h>` + TODO; объект и `attach`/`write` не выдумываются |
| `attachInterrupt(n, …, mode)` | EIMSK бит INTn=1, EICR ISC-пара → режим, вектор INTn с обработчиком | `fingerprint` | не генерируется (тело ISR — TODO генератора v1); mode (LOW/CHANGE/FALLING/RISING) в evidence |

## Чего сознательно НЕТ: pulseIn / shiftOut / shiftIn / SoftwareSerial

План «Порядок наполнения каталога» требует для них компиляторных проб на двух FQBN
(`pulseIn` — «только если паттерн устойчив на двух FQBN»;
`shiftOut`-правило «переписать по пробе»). В офлайн-контуре песочницы
нет ни arduino-cli, ни avr-gcc с ядром Arduino, поэтому построить честную
пробу нечем: структурная эвристика по памяти о скомпилированном ядре
была бы выдумкой. Эти API **не детектируются**, а перечислены в
evidence как общий unsupported с причиной. Когда пробы станут возможны
(локально у пользователя с arduino-cli), детекторы добавляются тем же
механизмом `_scan_wave_registers` + фикстура на двух платах +
негативный контроль.

Урок фикстуры `ir_timer_table.asm`: её Timer2-демо (TCCR2A/B + OCR2A +
TIMSK2 + TIMER2_COMPA ISR-счётчик) сначала ложно совпало с отпечатком
tone. Поэтому условие «ISR дёргает пин» стало обязательным, а certainty
tone понижена до `hint` — периодика Timer2 без проб неотличима от tone()
достоверно. Фикстура теперь даёт ноль генерирующих записей регистровых детекторов
(тест-негативный контроль).

## Тесты

`tests/test_arduino_api_detectors.py` — 20 тестов: SPI (sbi и out-пути, SPI2X,
ведомый режим — не begin, неизвестный transfer), Wire (100 кГц без
setClock, 400 кГц с setClock, TWDR-транзакция → TODO), EEPROM
(запись/чтение с константами, недоказанный адрес → unsupported),
tone (hint никогда не генерируется; три негативных контроля: ISR без
дёргания пина, COM2A-toggle, нет OCIE2A), Servo (fingerprint-библиотека
без сгенерированных вызовов; без константы 544 — отказ),
attachInterrupt (INT1+RISING), негативный контроль на реальной фикстуре,
pulseIn/shiftOut не выдумываются, render полей.

## Ограничения

- Линейный скан не идёт по ветвлениям: значение, известное только на
  одной ветке, может считаться известным шире — как у UBRR-скана evidence.
- `SPI.begin` по SPCR-паттерну не различает ручную настройку регистров
  пользователем и вызов библиотеки — тот же уровень доверия, что у
  `pinMode` по DDR в evidence (certainty `pattern`).
- Транзакции Wire/SPI с переменными данными, Servo-объекты и tone-аргументы
  остаются TODO: генератор v1 честно не выдумывает то, что не доказано.

> Дополнение (пробы): инструмент снятия отпечатков — `tools/build_arduino_api_catalog.py` + CI workflow; рецепт и статус — в `docs/arduino_api_catalog.md`.
