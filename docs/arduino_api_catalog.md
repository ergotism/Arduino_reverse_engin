# pulseIn/shiftOut/shiftIn/SoftwareSerial: компиляторные пробы

Дата: 2026-12-28. Продолжение `docs/arduino_api_detectors.md`: там эти API
сознательно не детектируются эвристиками. Здесь — рецепт фикса и статус.

## Почему эвристики нельзя (именно для этих четырёх)

- `shiftOut`/`shiftIn` (ядро 1.8.8, `wiring_shift.c`) — циклы на 8 итераций
  с вызовами `digitalWrite`/`digitalRead`. Структурно похожее тело легко
  написать вручную (bitbang по-своему), и ложное «это shiftOut» будет
  порождать неверный evidence. Уже был урок: Timer2-фикстура ложно
  совпала с отпечатком `tone` (см. детекторы API).
- `pulseIn` (1.8.8) делегирует в inline-asm `countPulseASM`
  (`wiring_pulse.S`) с двумя временны́ми петлями по PIN-регистру;
  `pulseInLong` — три micros-цикла. Таймерные петли с такой формой есть
  и в пользовательской логике измерения длительности.
- `SoftwareSerial` — класс: конструктор, PCINT/таймер, буферы; без пробы
  отличить от самодельного bitbang-UART нельзя.

План «Метод probe-скетч → отпечаток»/«Сигнатуры» требует: отпечаток снят с настоящего скомпилированного
ядра → совпадение = `certainty: fingerprint`; частичное (Jaccard) = только
`hint`; `pulseIn` — лишь если отпечаток устойчив на двух платах.

## Что мешает сделать пробы прямо здесь и сейчас (проверено 2026-12-28)

- В песочнице агента нет avr-gcc/arduino-cli; поставить их неоткуда:
  codeload.github.com (исходники ядра) доступен, а release-ассеты GitHub
  уходят на `release-assets.githubusercontent.com`, который в allowlist
  песочницы не входит (проверено curl: соединение обрывается сразу).
- Вне песочницы нужен именно закреплённый тулчейн проекта — arduino-cli
  1.6.1 (SHA256 `dfc19ec8...`) + `arduino:avr@1.8.8` (avr-gcc 7.3), как в
  `.github/workflows/convey15-build.yml`. Чужие версии GCC дают другие
  тела функций — отпечатки были бы «не от того компилятора».

## Готовый путь (инструмент и CI уже в репозитории)

`tools/build_arduino_api_catalog.py` (план «Метод probe-скетч → отпечаток») + workflow
`.github/workflows/arduino-api-catalog.yml`:

1. Минимальные probe-скетчи: pulseIn, pulseInLong, shiftOut, shiftIn
   (с константными аргументами — заодно видны call-site загрузки),
   SoftwareSerial (begin/read/write), пустой скетч (база для diff).
2. Компиляция arduino-cli для `arduino:avr:uno` и
   `arduino:avr:mega:cpu=atmega2560`.
3. `avr-nm -S` (адрес+размер символа; методология
   `tools/avr_library_fingerprints.py`) + `avr-objdump -d`.
4. Отпечатки — существующий `firmware_diff.fingerprint_asm_functions`
   (позиционно-независимая нормализация: call→`<ADDR>`, branch→`<BR>`,
   RAM→`<RAM>`). Каталог JSON: api/fqbn/symbol/fingerprint/insn_count/
   size/tokens.
5. `--check`: отпечаток обязан совпасть между платами (иначе API уходит
   только в hint — честный исход для нестабильных тел).

Локально (у кого есть arduino-cli и ядро):
```bash
python3 tools/build_arduino_api_catalog.py                 # пишет core/analysis/arduino_catalog.json
python3 tools/build_arduino_api_catalog.py --check core/analysis/arduino_catalog.json
```
В CI workflow делает то же на PR по путям инструмента и публикует
`arduino_catalog.json` артефактом прогона (автокоммита в ветку нет).

## Реализованный детектор (этот PR)

Рантайм-матчинг в `core/analysis/arduino_evidence.py` (`_detect_catalog`):
для каждой функции прошивки токены тем же `_norm_asm_insn`, дайджест —
`sha256(join)[:20]`, ровно как в каталоге.

- точный дайджест совпал с записью каталога → `fingerprint`;
- нет точного, но Jaccard биграмм ≥ 0.80 (и ≥ 5 инструкций) → `hint`,
  вызов никогда не генерируется;
- нет каталога (`arduino_catalog.json` отсутствует) → детектор молчит.

Аргументы вызова доказываются линейным проходом по вызывающей функции
(`ldi/clr/ser/mov` в ABI-регистры r24/r22/r20/r18, сброс на любом вызове):

- `shiftOut(dataPin, clockPin, bitOrder, val)` / `shiftIn(...)` — все
  константы → генерация (bitOrder 0/1 → LSBFIRST/MSBFIRST);
- `pulseIn(pin, state[, timeout])`: таймаут читается из r18..r21
  (младший байт — в младшем регистре младшей пары; тем же правилом в ядре
  лежит `maxloops` у `countPulseASM`: r16..r19 после трёх байтовых
  аргументов, `wiring_pulse.S`). Доказанный таймаут 1000000 → двухаргументная
  форма; иной доказанный → явный третий аргумент; недоказанный → вызова нет
  (честный unsupported), даже если пин/состояние доказаны;
- `pulseInLong` — таймаут обязателен, без него вызова нет;
- совпадение только движка `countPulseASM` без точной обёртки `pulseIn` —
  fingerprint-присутствие API, вызов не генерируется;
- `SoftwareSerial`: точное совпадение методов → библиотека + `#include`,
  но имя объекта и вызовы не выдумываются никогда (unsupported с причиной).

Негативные контроли (`tests/test_api_catalog_detector.py`): фикстура
`ir_timer_table.asm` при синтетическом каталоге не даёт ни одной
`probe_catalog`-записи; без каталога детектор молчит полностью.

## Результаты настоящего CI-прогона (run 52325773243, success)

Каталог собран закреплённым тулчейном (arduino-cli 1.6.1 + core 1.8.8,
uno + mega2560) и опубликован артефактом `arduino-api-catalog`.
Устойчивость дайджестов между платами (по `--check`):

- устойчивы (один дайджест на обеих платах): `countPulseASM`, `shiftOut`,
  `shiftIn`, большинство методов `SoftwareSerial`;
- неустойчивы: обёртка `pulseIn` (Jaccard 0.617 — тела wrappers на платах
  различаются; в каталоге обе платы по отдельности, точное совпадение
  с одной из них по-прежнему fingerprint), `pulseInLong` (0.862),
  `SoftwareSerial::begin` (0.281), `peek` (0.80), `read` (0.852),
  служебные символы пустой пробы (`__vectors`, `main`, … — контроль diff, не API).

Уроки конвейера, оплаченные итерациями CI: ядро собирается с `-flto`,
одиночные вызовы инлайнятся в `loop()` — пробы вызывают через
`volatile`-указатели на функции; размеры символов у avr-gcc 7.3 ненадёжны
(`nm -S`/readelf size) — адреса берёт классический `avr-nm`, границы —
заголовки objdump.

Артефакт нельзя скачать из песочницы агента (blob-хранилище Actions
невидимо), поэтому последний шаг — вручную: на странице прогона 52325773243
скачать артефакт `arduino-api-catalog`, положить
`arduino_catalog.json` в `core/analysis/` и закоммитить отдельным PR
(текст, проверяемо). До этого детектор в репозитории молчит — честно.

## Статус

- [x] Инструмент проб + тесты механики (`tests/test_api_catalog_tool.py`)
- [x] CI workflow с закреплённым тулчейном; каталог собран настоящим
      тулчейном в CI (run 52325773243, артефакт `arduino-api-catalog`)
- [x] Детектор каталога (exact → fingerprint, Jaccard → hint) + генерация
      доказанных вызовов pulseIn/pulseInLong/shiftOut/shiftIn в emitter
- [x] Негативные контроли на фикстурах (`tests/test_api_catalog_detector.py`)
- [x] `core/analysis/arduino_catalog.json` в репозитории (артефакт run
      52325773243 закоммичен; детектор при этом игнорирует контрольную пробу
      `__empty__` и тривиальные однострочные функции — `flush()==ret`
      коллидировал бы с любой пустой функцией)
