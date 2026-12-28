# new — Как честно закрыть pulseIn/shiftOut/shiftIn/SoftwareSerial: компиляторные пробы

Дата: 2026-12-28. Продолжение `docs/new_api_waves_2_3.md` (R8): там эти API
сознательно не детектируются эвристиками. Здесь — рецепт фикса и статус.

## Почему эвристики нельзя (именно для этих четырёх)

- `shiftOut`/`shiftIn` (ядро 1.8.8, `wiring_shift.c`) — циклы на 8 итераций
  с вызовами `digitalWrite`/`digitalRead`. Структурно похожее тело легко
  написать вручную (bitbang по-своему), и ложное «это shiftOut» будет
  порождать неверный evidence. Уже был урок: Timer2-фикстура ложно
  совпала с отпечатком `tone` (см. R8).
- `pulseIn` (1.8.8) делегирует в inline-asm `countPulseASM`
  (`wiring_pulse.S`) с двумя временны́ми петлями по PIN-регистру;
  `pulseInLong` — три micros-цикла. Таймерные петли с такой формой есть
  и в пользовательской логике измерения длительности.
- `SoftwareSerial` — класс: конструктор, PCINT/таймер, буферы; без пробы
  отличить от самодельного bitbang-UART нельзя.

План §7.1/§7.3 требует: отпечаток снят с настоящего скомпилированного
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

`tools/build_arduino_api_catalog.py` (план §7.1) + workflow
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

## Следующий шаг после каталога (отдельный PR)

1. Рантайм-детекторы в evidence: для каждой функции целевой прошивки —
   отпечаток тем же `fingerprint_asm_functions`; точное совпадение с
   каталогом → `fingerprint`, Jaccard биграмм ≥ порога → `hint` (по §7.1).
2. Аргументы на call-site: перед `call` к найденной функции в вызывающей
   функции ищем последние `ldi` в регистры ABI (r24, r22, r20, r18…):
   - `pulseIn(pin, state[, timeout])`: pin/state константами → генерация;
     таймаут по умолчанию (1000000) → двухаргументная форма, иной
     доказанный → явный третий аргумент, недоказанный → TODO;
   - `shiftOut(dataPin, clockPin, bitOrder, val)` / `shiftIn(...)`:
     все четыре/три константами → генерация (bitOrder 0/1 → LSBFIRST/MSBFIRST);
   - `SoftwareSerial(rx, tx)`: объект с именем не выдумываем — даже с
     доказанными пинами это TODO + include, пока нет политики имён объектов.
3. Негативные контроли: пустой скетч и фикстуры без этих API не должны
   давать fingerprint-записей; существующая фикстура ir_timer_table —
   обязательный контроль.
4. Каталог `core/analysis/arduino_catalog.json` коммитится в репозиторий
   тем же PR, что и детекторы (текст, проверяемо), с указанием версий.

## Статус

- [x] Инструмент проб + тесты механики (`tests/test_api_catalog_tool.py`)
- [x] CI workflow с закреплённым тулчейном (конвейер собран, каталог —
      артефакт прогона; автоматической записи в ветку нет намеренно)
- [ ] Каталог, снятый настоящим тулчейном (CI-артефакт или локальный запуск)
- [ ] Детекторы pulseIn/shiftOut/shiftIn (+ SoftwareSerial по результатам
      устойчивости) и генерация аргументов в emitter
- [ ] Негативные контроли на фикстурах
