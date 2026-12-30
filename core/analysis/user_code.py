# core/analysis/user_code.py
"""Классификация функций прошивки: пользовательский скетч vs ядро/библиотеки.

Компилятор Arduino встраивает в прошивку всё ядро (init, HardwareSerial,
Print, Stream, WString, wiring), библиотеки и загрузчик: лифтинг «всего
подряд» даёт 19 тысяч строк ради 151-строчного исходного скетча. Этот
модуль разделяет функции по происхождению эвристиками поверх IR:

- граф вызовов (прямые рёбра и замыкание с косвенными целями);
- точка входа: reset -> main() ядра -> init(); setup(); for(;;) loop();
  (монолитный main без Arduino-паттерна считается пользовательским);
- «кластер объекта скетча»: непрерывный интервал функций вокруг
  setup/loop до ближайшего якоря (сильная сигнатура / icall / vtable),
  с лимитом длины расширения (в сборке Arduino объект скетча
  (.ino.cpp.o) линкуется одним блоком перед библиотеками и ядром;
  достижимость из setup/loop сама по себе не даёт «пользовательскости» —
  иначе тела библиотек снова заполнят скетч);
- сильные сигнатуры ядра по регистрам периферии (UART/TWI/SPI/EEPROM/ADC),
  flash-таблицам портов (port_to_mode/output/input_PGM — uint16-адреса
  DDR/PORT/PIN), паттернам millis/micros, ISR TIMER0_OVF;
- достижимость: недостижимые из reset и не являющиеся обработчиками
  векторов функции (загрузчик, мёртвый код) исключаются целиком.

Тела функций ядра/библиотек в читаемые треки не попадают: вместо тел —
внешние объявления и, где сигнатура распознана уверенно, настоящие имена
Arduino API (pinMode, Serial.write, millis...), которыми Arduino IDE
подключит ядро при сборке. Классификация — эвристика: пограничные случаи
(свои драйверы на регистрах UART/SPI внутри скетча) честно видны в
code_map и могут быть поправлены флагом --full-code (полный вывод).
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any, Optional

_STRONG_GROUPS = {"i2c", "spi", "eeprom", "adc"}


@dataclass
class CodeClassification:
    user: set[int] = field(default_factory=set)
    core: dict[int, str] = field(default_factory=dict)       # addr -> причина
    library: dict[int, str] = field(default_factory=dict)    # addr -> причина
    unreachable: set[int] = field(default_factory=set)       # загрузчик/недостижимые
    names: dict[int, str] = field(default_factory=dict)      # addr -> имя Arduino API
    reset_addr: Optional[int] = None
    main_addr: Optional[int] = None
    setup_addr: Optional[int] = None
    loop_addr: Optional[int] = None
    monolithic_main: bool = False
    # Диагностика определения входа (почему setup/loop не нашлись, какие
    # фазы упали) — чтобы отказ фильтра был виден, а не молчаливым откатом.
    diagnostics: list[str] = field(default_factory=list)

    @property
    def excluded(self) -> dict[int, str]:
        out: dict[int, str] = {}
        out.update(self.library)
        out.update(self.core)
        for a in self.unreachable:
            out.setdefault(a, "недостижимо из reset (загрузчик/не используется)")
        return out

    @property
    def excluded_addrs(self) -> set[int]:
        return set(self.core) | set(self.library) | set(self.unreachable)

    def summary(self) -> dict[str, Any]:
        return {
            "user_functions": len(self.user),
            "core_functions": len(self.core),
            "library_functions": len(self.library),
            "unreachable_functions": len(self.unreachable),
            "main": f"0x{self.main_addr:04X}" if self.main_addr is not None else None,
            "setup": f"0x{self.setup_addr:04X}" if self.setup_addr is not None else None,
            "loop": f"0x{self.loop_addr:04X}" if self.loop_addr is not None else None,
            "monolithic_main": self.monolithic_main,
            "named_api": len(self.names),
            "diagnostics": list(self.diagnostics),
        }

    def to_dict(self) -> dict[str, Any]:
        return {
            **self.summary(),
            "user": [f"0x{a:04X}" for a in sorted(self.user)],
            "core": {f"0x{a:04X}": r for a, r in sorted(self.core.items())},
            "library": {f"0x{a:04X}": r for a, r in sorted(self.library.items())},
            "unreachable": [f"0x{a:04X}" for a in sorted(self.unreachable)],
            "api_names": {f"0x{a:04X}": n for a, n in sorted(self.names.items())},
            "reset": f"0x{self.reset_addr:04X}" if self.reset_addr is not None else None,
        }


def _try_int(token: Any) -> Optional[int]:
    try:
        return int(str(token).strip(), 0)
    except (TypeError, ValueError):
        return None


def _record(program: Any, addr: int) -> dict[str, Any]:
    try:
        return (getattr(program, "records", None) or {}).get(addr) or {}
    except Exception:
        return {}


def _target_of(record: dict[str, Any]) -> Optional[int]:
    t = _try_int(record.get("target"))
    if t is not None:
        return t
    for succ in record.get("successors") or []:
        if isinstance(succ, dict):
            v = _try_int(succ.get("to"))
            if v is not None:
                return v
    for op in record.get("operands") or []:
        v = _try_int(op)
        if v is not None:
            return v
    return None


def _call_sites(program: Any, entry: int) -> list[tuple[int, int]]:
    """(адрес инструкции вызова, цель) для прямых call/rcall/jmp-хвостов функции."""
    fn = (getattr(program, "functions", None) or {}).get(entry)
    out: list[tuple[int, int]] = []
    if fn is None:
        return out
    for addr in sorted(fn.addresses):
        rec = _record(program, int(addr))
        if str(rec.get("mnemonic", "")).lower() in ("call", "rcall", "jmp"):
            tgt = _target_of(rec)
            if tgt is not None:
                out.append((int(addr), tgt))
    return out


def _rewind_target(program: Any, entry: int) -> Optional[int]:
    """Цель безусловного обратного перехода внутри функции (голова цикла main)."""
    fn = (getattr(program, "functions", None) or {}).get(entry)
    if fn is None:
        return None
    own = {int(a) for a in fn.addresses}
    for addr in sorted(fn.addresses):
        rec = _record(program, int(addr))
        if str(rec.get("mnemonic", "")).lower() in ("rjmp", "jmp"):
            tgt = _target_of(rec)
            if tgt is not None and entry <= tgt < int(addr) and tgt in own:
                return tgt
    return None


def _api_entries_split(program: Any, functions: dict) -> tuple[set[int], set[int]]:
    """(сильные, слабые) точки входа Arduino API/проводки ядра.

    Сильные: таблица портов или уверенное имя (_api_name) — pinMode,
    digitalWrite, Serial.begin… Слабые: только wiring_atomic (cli+lpm в
    теле). Слабая сигнатура не должна ветировать настоящие setup()/loop():
    тело склеенной setup() на Mega содержит lpm (float-константы
    setMaxSpeed(500.0) в PROGMEM) и вызовы ядра, но это пользовательский
    код, а не wiring («222»: setup/loop исключались как wiring_digital,
    а корнями назначались фрагменты у общего хвоста).
    """
    try:
        defs = _defs_for(program)
        reg_sets = _port_register_sets(defs)
        sigs = _signals(program, defs, reg_sets)
    except Exception:
        return set(), set()
    strong: set[int] = set()
    weak: set[int] = set()
    for entry, sig in sigs.items():
        if entry not in functions:
            continue
        if sig.port_table or _api_name(entry, sig, bool(getattr(functions[entry], "is_isr", False)), ""):
            strong.add(entry)
        elif sig.wiring_atomic:
            weak.add(entry)
    return strong, weak


def _api_entries(program: Any, functions: dict) -> set[int]:
    """Точки входа, уверенно распознанные как Arduino API/проводка ядра.

    main() ядра вызывает setup()/loop() — они не могут оказаться функциями
    pinMode/digitalWrite/millis: те распознаются по таблицам портов и
    регистрам () и не должны назначаться setup/loop даже если их вызов
    стоит в голове какого-нибудь цикла.
    """
    strong, weak = _api_entries_split(program, functions)
    return strong | weak


_CALL_MNEMS = {"call", "rcall", "icall", "eicall"}


def _fallthrough_predecessor(program: Any, entry: int) -> bool:
    """Точка входа — фрагмент внутри чужой функции?

    Предыдущий по адресу рекорд имеет successor kind=fallthrough ровно в
    entry: поток проваливается в entry из тела предыдущей функции, значит
    entry — не граница функции, а блок внутри неё (разбиение по jump-
    target). Настоящая граница функции после ret/jmp fallthrough не даёт.
    """
    records = getattr(program, "records", None) or {}
    prev: Optional[int] = None
    for addr in records:
        try:
            a = int(addr)
        except (TypeError, ValueError):
            continue
        if a < entry and (prev is None or a > prev):
            prev = a
    if prev is None:
        return False
    rec = records.get(prev)
    if rec is None:
        rec = records.get(str(prev)) or records.get(f"0x{prev:04X}")
    if not isinstance(rec, dict):
        return False
    for succ in (rec.get("successors") or []):
        if not isinstance(succ, dict) or succ.get("kind") != "fallthrough":
            continue
        try:
            if int(str(succ.get("to")), 0) == entry:
                return True
        except (TypeError, ValueError):
            continue
    return False


def _plausible_setup_loop(program: Any, functions: dict, entry: int,
                          api_entries: set[int], *,
                          allow_no_ret: bool = False,
                          weak_entries: Optional[set[int]] = None) -> bool:
    """setup()/loop() — обычные вызываемые функции: не ядро/ISR и не хвост.

    Общий хвост (shared tail) вида «Z*=2; RAMPZ; elpm; eijmp» не имеет ret
    и заканчивается косвенным переходом — это не точка входа, хотя на него
    ведут jmp из многих функций и его легко принять за setup. pinMode /
    digitalWrite (таблицы портов) — ядро, не loop().

    api_entries — СИЛЬНЫЕ API-сигнатуры; weak_entries (только wiring_atomic)
    ветируют лишь при отсутствии вызовов в теле: настоящая setup() с
    float-константами (lpm) и вызовами pinMode/Serial — не wiring.
    Тело setup()/loop() практически всегда содержит вызовы (pinMode,
    Serial.begin, delay…): бесколловая средняя/крупная точка — фрагмент
    разбитой функции («222»: setup/loop назначались в 8-инструкционные
    осколки у общего хвоста с адресами 0x234C/0x235C).
    """
    fn = functions.get(entry)
    if fn is None or entry in api_entries:
        return False
    if getattr(fn, "is_isr", False):
        return False
    addresses = getattr(fn, "addresses", ()) or ()
    mnems = {
        str(_record(program, int(a)).get("mnemonic", "")).lower()
        for a in addresses
    }
    has_call = bool(mnems & _CALL_MNEMS)
    if weak_entries and entry in weak_entries and not has_call:
        return False
    # Настоящие setup()/loop() вызываются из main() и обязаны возвращаться:
    # ret в (разбитом по границам) теле есть всегда — общий эпилог после
    # разбиения остаётся внутри тела. Фрагменты pinMode/digitalWrite после
    # разбиения ret теряют (он в соседнем фрагменте) — это и отсекает их
    # вместе с проверкой api_entries (lpm+cli на Mega).
    # Исключение — монолитный main (allow_no_ret): bare-metal main крутит
    # бесконечный цикл и не возвращается никогда.
    if not (mnems & {"ret", "reti"}):
        if not (allow_no_ret and not (mnems & {"ijmp", "eijmp", "icall", "eicall"})):
            return False
    if not allow_no_ret and not has_call:
        # Пустой setup()/loop() (ret-тел ≤3 инструкций без fallthrough-
        # предшественника) допустим; всё остальное без единого вызова —
        # осколок чужого тела, а не корень скетча.
        if len(addresses) > 3 or _fallthrough_predecessor(program, entry):
            return False
    return True


def _only_called_by(functions: dict, entry: int, cand: int) -> bool:
    """setup()/loop() вызывает только main() ядра.

    Методы библиотек (AccelStepper::run) и float-хелперы либgcc вызывают
    из многих мест — setup()/loop() они быть не могут («222», 3-е изд.:
    loop назначался в AccelStepper::run, setup — во float-хелпер).
    Пустой callers = граф вызовов недоступен (синтетика) — не ветируем.
    """
    callers = getattr(functions.get(entry), "callers", None) or set()
    return not callers or callers <= {cand}


def _detect_entries(program: Any, cls: CodeClassification) -> None:
    """reset/main/setup/loop по графу вызовов и рекордам (без текстов тел)."""
    functions = getattr(program, "functions", None) or {}
    reset = next((a for a, fn in sorted(functions.items())
                  if getattr(fn, "is_reset", False)), None)
    if reset is None:
        reset = _try_int(getattr(program, "reset_address", None))
    cls.reset_addr = reset
    try:
        api_entries, weak_entries = _api_entries_split(program, functions)
    except Exception:
        api_entries, weak_entries = set(), set()
    candidates: list[int] = []
    if reset is not None and reset in functions:
        for _site, tgt in _call_sites(program, reset):
            if tgt in functions and tgt != reset and tgt not in candidates:
                candidates.append(tgt)
    elif reset is not None:
        # reset — только stub в векторе: цель берём из рекорда по адресу reset
        rec = _record(program, int(reset))
        tgt = _target_of(rec)
        if tgt in functions:
            candidates.append(tgt)

    def _size(e: int) -> int:
        return len(getattr(functions.get(e), "addresses", ()) or ())

    # Arduino-паттерн собираем по ВСЕМ кандидатам (reset-цели + фолбэк-скан)
    # и выбираем лучший по размеру тел setup+loop, а не первый совпавший:
    # осколки разбитых функций у общего хвоста тоже проходят паттерн
    # («222»: main @0x232E с setup/loop-фрагментами 0x234C/0x235C выигрывал
    # у настоящего main только порядком обхода). Ничья — раньше по порядку:
    # reset-кандидаты приоритетнее фолбэк-скана.
    matches: list[tuple[int, int, int, int, int]] = []  # (score, order, cand, setup, loop)
    order = 0
    seen_cands: set[int] = set()
    for cand in candidates:
        seen_cands.add(cand)
        found = _arduino_main_pattern(program, cand, functions, api_entries, weak_entries)
        if found is not None:
            matches.append((_size(found[0]) + _size(found[1]), order, cand, found[0], found[1]))
        order += 1
    # Фолбэк: паттерн main ищем по всем функциям (reset мог вызывать
    # сначала CRT-хелперы, и кандидат промахнулся).
    for cand in sorted(functions):
        if cand == reset or cand in seen_cands:
            continue
        found = _arduino_main_pattern(program, cand, functions, api_entries, weak_entries)
        if found is not None:
            matches.append((_size(found[0]) + _size(found[1]), order, cand, found[0], found[1]))
        order += 1
    if matches:
        _score, _ord, cand, setup_addr, loop_addr = min(matches, key=lambda m: (-m[0], m[1]))
        cls.main_addr = cand
        cls.setup_addr, cls.loop_addr = setup_addr, loop_addr
        return
    # Монолитный main (bare-metal / фикстуры): лучшая из целей reset —
    # первая цель часто CRT-хелпер (clear bss), а не main: предпочитаем
    # функцию с бесконечным циклом и несколькими вызовами внутри.
    if candidates:
        def _mono_score(c: int) -> int:
            score = 0
            try:
                if _rewind_target(program, c) is not None:
                    score += 2
            except Exception:
                pass
            if len(getattr(functions[c], "callees", ()) or ()) >= 2:
                score += 1
            return score
        best = max(candidates, key=_mono_score)
        cls.main_addr = best
        cls.setup_addr = best
        cls.loop_addr = best
        cls.monolithic_main = True
    else:
        cls.diagnostics.append(
            f"IR-детект: целей вызовов из reset не найдено "
            f"(reset={cls.reset_addr})")


def _return_site(program: Any, site: int) -> Optional[int]:
    """Адрес возврата вызова (successor kind=return-site), если записан."""
    rec = _record(program, site)
    for succ in (rec.get("successors") or []):
        if isinstance(succ, dict) and succ.get("kind") == "return-site":
            try:
                return int(str(succ.get("to")), 0)
            except (TypeError, ValueError):
                return None
    return None


def _arduino_main_pattern(program: Any, cand: int,
                          functions: dict,
                          api_entries: Optional[set[int]] = None,
                          weak_entries: Optional[set[int]] = None) -> Optional[tuple[int, int]]:
    """(setup, loop), если cand — main() ядра Arduino, иначе None.

    Кандидаты setup/loop дополнительно проходят проверку правдоподобия
    (возврат ret, не Arduino API, не ISR): без неё паттерн назначал
    loop() в pinMode, а setup() — в общий хвост с eijmp.
    """
    if api_entries is None:
        try:
            api_entries, weak_entries = _api_entries_split(program, functions)
        except Exception:
            api_entries, weak_entries = set(), set()
    sites = [(s, t) for (s, t) in _call_sites(program, cand) if t in functions]
    if len(sites) < 2:
        return None
    head = _rewind_target(program, cand)
    if head is None:
        # IR-билдер может выбросить блок обратного перехода после вызова
        # loop(): тогда return-site ведёт на rjmp/jmp, прыгающий назад на
        # голову цикла, а иногда return-site вообще не записан, и вызов
        # loop() оказывается последним в функции без продолжения.
        by_addr = {s: t for (s, t) in sites}
        for (s, _t) in sites:
            rs = _return_site(program, s)
            if rs is None:
                continue
            rs_rec = _record(program, rs)
            if str(rs_rec.get("mnemonic", "")).lower() in ("rjmp", "jmp"):
                tgt = _target_of(rs_rec)
                if tgt is not None and cand <= tgt <= s and tgt in by_addr:
                    head = tgt
                    break
        if head is None:
            # Вызов без return-site — последний вызов main и есть loop().
            s0, t0 = sites[-1]
            if _return_site(program, s0) is None:
                pre = [t for (s, t) in sites[:-1]
                       if t != t0 or s < s0]
                if pre and _plausible_setup_loop(program, functions, pre[-1], api_entries, weak_entries=weak_entries) \
                        and _plausible_setup_loop(program, functions, t0, api_entries, weak_entries=weak_entries) \
                        and _only_called_by(functions, pre[-1], cand) \
                        and _only_called_by(functions, t0, cand):
                    return (pre[-1], t0)
            return None
    loop_at_head = [t for (s, t) in sites if s == head]
    if not loop_at_head:
        return None
    pre = [t for (s, t) in sites
           if s < head and t != loop_at_head[0]]
    if not pre:
        return None  # монолитный main: вызовов до цикла нет
    if not _plausible_setup_loop(program, functions, pre[-1], api_entries, weak_entries=weak_entries) \
            or not _plausible_setup_loop(program, functions, loop_at_head[0], api_entries, weak_entries=weak_entries) \
            or not _only_called_by(functions, pre[-1], cand) \
            or not _only_called_by(functions, loop_at_head[0], cand):
        return None
    return (pre[-1], loop_at_head[0])  # ближайший к циклу вызов — setup()


def _bfs(roots: list[int], edges: dict[int, set[int]]) -> set[int]:
    seen: set[int] = set()
    stack = [r for r in roots if r is not None]
    while stack:
        cur = stack.pop()
        if cur in seen:
            continue
        seen.add(cur)
        stack.extend(edges.get(cur, ()) - seen)
    return seen


@dataclass
class _FnSignals:
    groups: set[str] = field(default_factory=set)          # uart0/i2c/spi/adc/...
    read_regs: set[str] = field(default_factory=set)
    write_regs: set[str] = field(default_factory=set)
    mnemonics: set[str] = field(default_factory=set)
    port_table: Optional[str] = None                       # DDR/PORT/PIN
    wiring_atomic: bool = False  # lpm/elpm под cli: wiring_digital на Mega
    # (таблицы адресуются арифметикой pin-база, ldi-пары нет — port_table молчит)
    lds_count: int = 0           # число lds (32-битные чтения millis — маркер)
    immediates: set[int] = field(default_factory=set)      # ldi-константы (адреса в ctor)


def _defs_for(program: Any):
    try:
        from core.analysis.avr_hardware_defs import get_hardware_defs
        return get_hardware_defs(str(getattr(program, "mcu_type", "") or ""))
    except Exception:
        return None


def _port_register_sets(defs: Any) -> dict[str, set[int]]:
    """{DDR|PORT|PIN: {data-адреса регистров портов этого МК}}."""
    out: dict[str, set[int]] = {"DDR": set(), "PORT": set(), "PIN": set()}
    if defs is None:
        return out
    offset = int(getattr(defs, "io_mem_offset", 0x20) or 0)
    for addr, info in (getattr(defs, "mem_regs", None) or {}).items():
        if getattr(info, "port_kind", "") in out:
            out[info.port_kind].add(int(addr))
    for addr, info in (getattr(defs, "io_regs", None) or {}).items():
        if getattr(info, "port_kind", "") in out:
            out[info.port_kind].add(int(addr) + offset)
    return out


def _flash_word(flash: Any, byte_addr: int) -> Optional[int]:
    if flash is None:
        return None
    try:
        lo = flash.get(byte_addr) if hasattr(flash, "get") else (
            flash[byte_addr] if 0 <= byte_addr < len(flash) else None)
        hi = flash.get(byte_addr + 1) if hasattr(flash, "get") else (
            flash[byte_addr + 1] if 0 <= byte_addr + 1 < len(flash) else None)
    except Exception:
        return None
    if lo is None or hi is None:
        return None
    return (int(lo) & 0xFF) | ((int(hi) & 0xFF) << 8)


def _port_table_kind(program: Any, seq: list[tuple[int, str, list[str]]],
                     reg_sets: dict[str, set[int]]) -> Optional[str]:
    """Тип таблицы портов (DDR/PORT/PIN), на которую ссылается функция.

    Ищем пары ldi r30/r31 (база Z) перед lpm/elpm и читаем uint16-значения
    таблицы из flash: port_to_mode/output/input_PGM хранят data-адреса
    регистров портов (с дырками NOT_A_PORT=0).
    """
    if not any(mn in ("lpm", "elpm") for _a, mn, _o in seq):
        return None
    flash = getattr(program, "flash", None)
    bases: set[int] = set()
    r30: Optional[int] = None
    r31: Optional[int] = None
    for _a, mn, ops in seq:
        if mn == "ldi" and len(ops) >= 2:
            reg = ops[0].strip()
            val = _try_int(ops[1])
            if val is None:
                continue
            if reg == "r30":
                r30 = val & 0xFF
            elif reg == "r31":
                r31 = val & 0xFF
            if r30 is not None and r31 is not None:
                bases.add((r31 << 8) | r30)
        elif mn in ("lpm", "elpm"):
            r30 = r31 = None
    for base in sorted(bases):
        values = []
        for i in range(16):
            v = _flash_word(flash, base + 2 * i)
            if v is None:
                break
            values.append(v)
            if len(values) >= 4 and values[-1] == 0 and values[-2] == 0:
                break
        nonzero = [v for v in values if v]
        if len(nonzero) < 3:
            continue
        for kind, addrs in reg_sets.items():
            if not addrs:
                continue
            hits = sum(1 for v in nonzero if v in addrs)
            if hits >= 3 and hits / len(nonzero) >= 0.8:
                return kind
    return None


def _vtable_members(program: Any, entries: set[int]) -> set[int]:
    """Функции-члены vtable: в flash лежат >=4 подряд указателя на функции."""
    flash = getattr(program, "flash", None)
    members: set[int] = set()
    if flash is None or not entries:
        return members
    try:
        words = {int(a): int(v) & 0xFFFF for a, v in flash.items()} \
            if hasattr(flash, "items") else {i: int(v) & 0xFF for i, v in enumerate(flash)}
    except Exception:
        return members
    run: list[int] = []
    addr = 0
    max_addr = (max(words) + 1) if words else 0
    while addr + 1 < max_addr:
        v = words.get(addr)
        v = None if v is None else (v | (words.get(addr + 1, 0) << 8))
        if v is not None and v in entries:
            run.append(v)
            if len(run) >= 4:
                members.update(run)
        else:
            run = []
        addr += 2
    return members


def _signals(program: Any, defs: Any, reg_sets: dict[str, set[int]]) -> dict[int, _FnSignals]:
    functions = getattr(program, "functions", None) or {}
    name_periph: dict[str, str] = {}
    if defs is not None:
        for mapping in (getattr(defs, "mem_regs", None) or {},
                        getattr(defs, "io_regs", None) or {}):
            for info in mapping.values():
                if info.name and info.peripheral:
                    name_periph.setdefault(info.name, str(info.peripheral))
    out: dict[int, _FnSignals] = {}
    for entry, fn in sorted(functions.items()):
        sig = _FnSignals()
        seq: list[tuple[int, str, list[str]]] = []
        for addr in sorted(fn.addresses):
            rec = _record(program, int(addr))
            mn = str(rec.get("mnemonic", "")).lower()
            if not mn:
                continue
            ops = [str(o).strip() for o in (rec.get("operands") or [])]
            seq.append((int(addr), mn, ops))
            sig.mnemonics.add(mn)
            if mn == "lds":
                sig.lds_count += 1
            if mn == "ldi" and len(ops) >= 2:
                v = _try_int(ops[1])
                if v is not None:
                    sig.immediates.add(v & 0xFF)
            # (имя регистра, peripheral, направление)
            accesses: list[tuple[str, str, str]] = []
            for eff in rec.get("memory_effects") or []:
                if not isinstance(eff, dict) or eff.get("space") != "peripheral":
                    continue
                # У memory_effects адрес direct-io — IO-адрес, а detail уже
                # несёт имя регистра дизассемблера; lookup_mem по такому
                # адресу даст чужой регистр, поэтому приоритет у detail.
                name = str(eff.get("detail") or "")
                peripheral = name_periph.get(name, "") or _group_of(name) if name else ""
                if not name:
                    data_addr = _try_int(eff.get("address"))
                    info = None
                    if defs is not None and data_addr is not None:
                        info = defs.lookup_mem(data_addr) or defs.lookup_io(data_addr)
                    if info:
                        name, peripheral = info.name, str(info.peripheral or "")
                if name:
                    accesses.append((name, peripheral,
                                     "write" if eff.get("access") == "write" else "read"))
            io_ops: list[tuple[int, str]] = []
            if mn == "in" and len(ops) >= 2:
                v = _try_int(ops[1])
                if v is not None:
                    io_ops.append((v, "read"))
            elif mn == "out" and ops:
                v = _try_int(ops[0])
                if v is not None:
                    io_ops.append((v, "write"))
            elif mn in ("sbi", "cbi") and ops:
                v = _try_int(ops[0])
                if v is not None:
                    io_ops.append((v, "write"))
            elif mn in ("sbic", "sbis") and ops:
                v = _try_int(ops[0])
                if v is not None:
                    io_ops.append((v, "read"))
            elif mn == "lds" and len(ops) >= 2:
                v = _try_int(ops[1])
                if v is not None and defs is not None:
                    info = defs.lookup_mem(v)
                    if info:
                        accesses.append((info.name, info.peripheral, "read"))
            elif mn == "sts" and ops:
                v = _try_int(ops[0])
                if v is not None and defs is not None:
                    info = defs.lookup_mem(v)
                    if info:
                        accesses.append((info.name, info.peripheral, "write"))
            for io_addr, direction in io_ops:
                info = defs.lookup_io(io_addr) if defs is not None else None
                if info:
                    accesses.append((info.name, info.peripheral, direction))
            for name, peripheral, direction in accesses:
                if not name:
                    continue
                (sig.write_regs if direction == "write" else sig.read_regs).add(name)
                if peripheral:
                    sig.groups.add(peripheral)
                else:
                    sig.groups.add(_group_of(name))
        sig.port_table = _port_table_kind(program, seq, reg_sets)
        sig.wiring_atomic = ("cli" in sig.mnemonics
                             and bool(sig.mnemonics & {"lpm", "elpm"}))
        out[entry] = sig
    return out


def _group_of(reg_name: str) -> str:
    up = reg_name.upper()
    m = re.match(r"(UCSR|UBRR|UDR)(\d)", up)
    if m:
        return f"uart{m.group(2)}"
    if up.startswith(("TW",)) and len(up) <= 6:
        return "i2c"
    if up.startswith(("SPCR", "SPSR", "SPDR")):
        return "spi"
    if up.startswith(("EECR", "EEAR", "EEDR")):
        return "eeprom"
    if up.startswith(("ADCS", "ADMUX", "ADCL", "ADCH")):
        return "adc"
    return ""


_SERIAL_NAMES = {0: "Serial", 1: "Serial1", 2: "Serial2", 3: "Serial3"}


def _api_name(entry: int, sig: _FnSignals, is_isr: bool,
              vector_name: str) -> Optional[str]:
    """Уверенно распознаваемое имя Arduino API по регистрам/паттерну."""
    if is_isr:
        return None
    if sig.port_table == "DDR":
        return "pinMode"
    if sig.port_table == "PORT":
        return "digitalWrite"
    if sig.port_table == "PIN":
        return "digitalRead"
    # UART-ы: HardwareSerialN ядра.
    for idx in range(4):
        a, h, l, udr = f"UCSR{idx}A", f"UBRR{idx}H", f"UBRR{idx}L", f"UDR{idx}"
        if f"uart{idx}" not in sig.groups and a not in sig.read_regs \
                and a not in sig.write_regs and udr not in sig.read_regs \
                and udr not in sig.write_regs and h not in sig.write_regs \
                and l not in sig.write_regs:
            continue
        obj = _SERIAL_NAMES[idx]
        if h in sig.write_regs or l in sig.write_regs:
            return f"{obj}.begin"
        if udr in sig.write_regs:
            return f"{obj}.write"
        if udr in sig.read_regs:
            return f"{obj}.read"
        if a in sig.write_regs:
            return f"{obj}.flush"
        if a in sig.read_regs:
            return f"{obj}.available"
    # wiring_digital под cli (lpm-таблицы) — не таймерное время: без гарда
    # lds-счётчик millis-правила называл digitalWrite «millis» («222» 3-е изд.).
    if sig.wiring_atomic:
        return None
    # Таймерное время ядра. micros() читает TCNT0 под cli; сдвиг <<8
    # компилятор на -Os часто делает через add, а не lsl, — мнемонику
    # сдвига не требуем (иначе micros() назывался millis, см. «222»).
    # millis() TCNT0 не читает: под cli читает 32-битные счётчики (≥2 lds).
    if "TCNT0" in sig.read_regs and "lds" in sig.mnemonics \
            and ("cli" in sig.mnemonics or "sei" in sig.mnemonics):
        return "micros"
    if "TCNT0" not in sig.read_regs and sig.lds_count >= 2 \
            and ("cli" in sig.mnemonics or "sei" in sig.mnemonics):
        return "millis"
    # Аналоговые функции wiring_analog.
    if "ADCL" in sig.read_regs or "ADCH" in sig.read_regs:
        return "analogRead"
    if any(r.startswith("OCR") for r in sig.write_regs) \
            and any(r.startswith("TCCR") for r in sig.read_regs | sig.write_regs) \
            and "cli" in sig.mnemonics:
        return "analogWrite"
    if "ADMUX" in sig.write_regs:
        return "analogReference"
    return None


def _uart_register_addrs(defs: Any) -> dict[int, set[int]]:
    """{idx: {data-адреса регистров UART idx}} по справочнику МК."""
    out: dict[int, set[int]] = {}
    if defs is None:
        return out
    offset = int(getattr(defs, "io_mem_offset", 0x20) or 0)
    wanted = {}
    for idx in range(4):
        for nm in (f"UCSR{idx}A", f"UCSR{idx}B", f"UCSR{idx}C",
                   f"UBRR{idx}L", f"UBRR{idx}H", f"UDR{idx}"):
            wanted[nm] = idx
    for addr, info in (getattr(defs, "mem_regs", None) or {}).items():
        if info.name in wanted:
            out.setdefault(wanted[info.name], set()).add(int(addr))
    for addr, info in (getattr(defs, "io_regs", None) or {}).items():
        if info.name in wanted:
            out.setdefault(wanted[info.name], set()).add(int(addr) + offset)
    return out


def _uart_ctor_index(sig: _FnSignals, uart_addrs: dict[int, set[int]]) -> Optional[int]:
    """Конструктор HardwareSerialN хранит адреса регистров UART в полях объекта.

    Методы класса при этом дёргают регистры через указатели (прямых
    обращений к SFR нет) — ctor по ldi-константам адресов единственный
    надёжный маркер объекта SerialN.
    """
    # Настоящий ctor сохраняет ВСЕ шесть адресов регистров UARTn
    # (UCSRnA/B/C, UBRRnL/H, UDRn). Порог 3–4 давал ложные срабатывания
    # на случайных ldi-константах больших фрагментов («222»: setup/loop
    # метились ctor HardwareSerial1) — требуем ≥5 из 6.
    for idx, addrs in sorted(uart_addrs.items()):
        if all(a <= 0xFF for a in addrs):
            if len(sig.immediates & addrs) >= 5:
                return idx
        else:
            # адреса >0xFF: ldi несёт младший байт; требуем ≥5 совпадений
            if len(sig.immediates & {a & 0xFF for a in addrs}) >= 5:
                return idx
    return None


_INF_LOOP_LINE_RE = re.compile(
    r"^\s*(for\s*\(\s*;\s*;\s*\)|while\s*\(\s*(1|true)\s*\))")
_FN_CALL_RE = re.compile(r"\bfn_0x([0-9A-Fa-f]+)\s*\(")


def _body_inf_loop_index(lines: list[str]) -> Optional[int]:
    """Строка начала бесконечного цикла в тексте тела (for(;;)/while(1)/L: goto L)."""
    for j, ln in enumerate(lines):
        if _INF_LOOP_LINE_RE.match(ln):
            return j
        m = re.match(r"^\s*([\w]+):\s*$", ln)
        if m:
            # Классическая форма Arduino-main в транслитерации:
            # L: (void)fn_loop(); goto L; — между меткой и goto стоит вызов,
            # мгновенный `L: goto L` ловил только пустые петли.
            seen = 0
            k = j + 1
            while k < len(lines) and seen < 8:
                s = lines[k].strip()
                if s and not s.startswith("//") and not s.startswith("/*"):
                    seen += 1
                    if re.fullmatch(
                            rf"goto\s+{re.escape(m.group(1))}\s*;", s):
                        return j
                k += 1
    return None


def _detect_from_bodies(cls: CodeClassification, bodies: dict[int, str],
                        functions: dict, program: Any = None) -> None:
    """Фолбэк определения main/setup/loop по текстам тел эвристики.

    Нужен, когда рекорды IR не дают целей вызовов (нет target/successors):
    текстовая эвристика та же, что исторически работала в sketch_ready
    (тело с бесконечным циклом, вызов loop() в его голове, setup() —
    последний вызов перед циклом).
    """
    def calls_in(text: str, exclude: int) -> list[int]:
        out: list[int] = []
        for mm in _FN_CALL_RE.finditer(text):
            t = int(mm.group(1), 16)
            if t in functions and t != exclude and t not in out:
                out.append(t)
        return out

    ordered = sorted(bodies)
    try:
        api_entries, weak_entries = _api_entries_split(program, functions)
    except Exception:
        api_entries, weak_entries = set(), set()
    # Сначала кандидаты из тела reset (как _find_main_addr в sketch_ready).
    if cls.reset_addr is not None and cls.reset_addr in bodies:
        reset_calls = calls_in(bodies[cls.reset_addr], cls.reset_addr)
        with_loop = [a for a in reset_calls
                     if a in bodies and _body_inf_loop_index(
                         bodies[a].splitlines()) is not None]
        ordered = with_loop + [a for a in ordered if a not in with_loop]

    def _body_lines(e: int) -> int:
        if e in bodies:
            return len(bodies[e].splitlines())
        return len(getattr(functions.get(e), "addresses", ()) or ())

    # Собираем ВСЕ матчи и выбираем по размеру тел setup+loop, а не первый:
    # осколки у общего хвоста матчились раньше настоящего main («222»).
    found_matches: list[tuple[int, int, int, int, int]] = []
    mono_candidate: Optional[int] = None
    for order_idx, addr in enumerate(ordered):
        if addr == cls.reset_addr:
            continue
        if addr in api_entries:
            continue
        lines = bodies[addr].splitlines()
        loop_idx = _body_inf_loop_index(lines)
        if loop_idx is None:
            continue
        pre_calls = calls_in("\n".join(lines[:loop_idx]), addr)
        head_calls = calls_in("\n".join(lines[loop_idx:loop_idx + 5]), addr)
        if head_calls and pre_calls:
            if pre_calls[-1] in api_entries or head_calls[0] in api_entries:
                continue
            if program is not None and not (
                    _plausible_setup_loop(program, functions, pre_calls[-1], api_entries, weak_entries=weak_entries)
                    and _plausible_setup_loop(program, functions, head_calls[0], api_entries, weak_entries=weak_entries)
                    and _only_called_by(functions, pre_calls[-1], addr)
                    and _only_called_by(functions, head_calls[0], addr)):
                continue
            found_matches.append((_body_lines(pre_calls[-1]) + _body_lines(head_calls[0]),
                                  order_idx, addr, pre_calls[-1], head_calls[0]))
            continue
        if not pre_calls and not head_calls and mono_candidate is None \
                and cls.main_addr is None:
            mono_candidate = addr
    if found_matches:
        _score, _ord, addr, setup_addr, loop_addr = min(
            found_matches, key=lambda m: (-m[0], m[1]))
        cls.main_addr = addr
        cls.setup_addr = setup_addr
        cls.loop_addr = loop_addr
        cls.monolithic_main = False
        cls.diagnostics.append(
            f"main/setup/loop по текстам тел: main @0x{addr:04X}")
        return
    if mono_candidate is not None:
        cls.main_addr = mono_candidate
        cls.setup_addr = mono_candidate
        cls.loop_addr = mono_candidate
        cls.monolithic_main = True
        cls.diagnostics.append(
            f"монолитный main по текстам тел: @0x{mono_candidate:04X}")


def classify_program(program: Any, bodies: Optional[dict[int, str]] = None) -> CodeClassification:
    """Разделить функции программы на user/core/library/unreachable."""
    cls = CodeClassification()
    functions = getattr(program, "functions", None) or {}
    if not functions:
        return cls
    entries = sorted(functions)
    entry_set = set(entries)
    # Детект входа не имеет права ронять классификацию: тела/диагностика
    # позже объяснят, что именно не нашлось.
    try:
        _detect_entries(program, cls)
    except Exception as exc:
        cls.diagnostics.append(f"детект входа по IR упал: {exc!r}")
    if bodies:
        # Текстовый детект по телам запускаем всегда, когда тела есть, но
        # принимаем его корни лишь если их суммарный размер больше IR-корней:
        # IR-детект мог выбрать осколки у общего хвоста (setup/loop по 8
        # инструкций), а тела настоящего main крупны. Равенство/меньше —
        # оставляем IR-результат (он структурнее). Монолит по телам IR-
        # паттерн не перебивает.
        def _roots_score(setup_e: Optional[int], loop_e: Optional[int]) -> int:
            total = 0
            for e in (setup_e, loop_e):
                if e is None:
                    continue
                if e in bodies:
                    total += len(bodies[e].splitlines())
                else:
                    total += len(getattr(functions.get(e), "addresses", ()) or ())
            return total

        _snap = (cls.main_addr, cls.setup_addr, cls.loop_addr,
                 cls.monolithic_main, list(cls.diagnostics))
        _ir_score = _roots_score(cls.setup_addr, cls.loop_addr)
        try:
            _detect_from_bodies(cls, bodies, functions, program)
        except Exception as exc:
            (cls.main_addr, cls.setup_addr, cls.loop_addr,
             cls.monolithic_main, cls.diagnostics) = _snap
            cls.diagnostics.append(f"детект входа по телам упал: {exc!r}")
        else:
            _adopt = (
                cls.setup_addr is not None
                and not cls.monolithic_main
                and _roots_score(cls.setup_addr, cls.loop_addr) > _ir_score
            )
            if not _adopt and _snap[1] is not None:
                (cls.main_addr, cls.setup_addr, cls.loop_addr,
                 cls.monolithic_main, cls.diagnostics) = _snap

    # Графы: прямые вызовы (для user-достижимости) и полное замыкание
    # (callees_of с косвенными целями — для «достижимо вообще»).
    direct: dict[int, set[int]] = {}
    full: dict[int, set[int]] = {}
    for entry in entries:
        fn = functions[entry]
        direct[entry] = {c for c in (getattr(fn, "callees", set()) or set())
                         if c in entry_set}
        try:
            full[entry] = {c for c in program.callees_of(entry) if c in entry_set}
        except Exception:
            full[entry] = set(direct[entry])
    vector_handlers = {v.handler for v in (getattr(program, "vectors", None) or [])
                       if getattr(v, "handler", None) is not None}
    vector_by_handler = {v.handler: str(getattr(v, "name", "") or "")
                         for v in (getattr(program, "vectors", None) or [])
                         if getattr(v, "handler", None) is not None}
    reach_app = _bfs([r for r in (cls.reset_addr, cls.main_addr) if r is not None]
                     + sorted(vector_handlers), full)
    user_roots = [r for r in (cls.setup_addr, cls.loop_addr) if r is not None]

    defs = _defs_for(program)
    reg_sets = _port_register_sets(defs)
    try:
        signals = _signals(program, defs, reg_sets)
    except Exception as exc:
        cls.diagnostics.append(f"сигнатуры функций не собраны: {exc!r}")
        signals = {}
    for _e in entries:
        signals.setdefault(_e, _FnSignals())
    try:
        vtable = _vtable_members(program, entry_set)
    except Exception as exc:
        cls.diagnostics.append(f"vtable-скан упал: {exc!r}")
        vtable = set()

    # main-вызовы ядра (init/initVariant/USB/serialEventRun): все прямые
    # цели main, кроме setup/loop.
    main_core_callees: set[int] = set()
    init_addr: Optional[int] = None
    if cls.main_addr is not None and not cls.monolithic_main:
        main_core_callees = {c for c in direct.get(cls.main_addr, ())
                             if c not in (cls.setup_addr, cls.loop_addr)}
        sites = _call_sites(program, cls.main_addr)
        ordered = [t for (_s, t) in sorted(sites)]
        for t in ordered:
            if t in main_core_callees:
                init_addr = t
                break

    # --- сильные сигнатуры ядра -------------------------------------------
    try:
        uart_addrs = _uart_register_addrs(defs)
    except Exception as exc:
        cls.diagnostics.append(f"карта регистров UART не построена: {exc!r}")
        uart_addrs = {}
    strong: dict[int, str] = {}
    for entry in entries:
        fn = functions[entry]
        sig = signals[entry]
        vec = vector_by_handler.get(entry, "")
        if entry == cls.reset_addr:
            strong[entry] = "reset (CRT-код avr-libc)"
        elif entry == cls.main_addr and not cls.monolithic_main:
            strong[entry] = "main() ядра Arduino"
        elif entry in main_core_callees:
            strong[entry] = ("init() ядра" if entry == init_addr
                             else "вызов из main() ядра (initVariant/serialEventRun/…)")
        elif vec.upper() in ("TIMER0_OVF", "TIM0_OVF"):
            strong[entry] = f"ISR {vec} — millis-таймер ядра"
        elif vec and re.match(r"(USART|UART)\d+_(RX|UDRE|TX)", vec.upper()):
            strong[entry] = f"ISR {vec} — HardwareSerial ядра"
        elif _uart_ctor_index(sig, uart_addrs) is not None:
            strong[entry] = (f"ctor HardwareSerial{_uart_ctor_index(sig, uart_addrs)} "
                             "(сохраняет указатели на регистры UART)")
        elif sig.port_table:
            strong[entry] = f"таблица портов {sig.port_table} (wiring_digital ядра)"
        elif sig.wiring_atomic:
            strong[entry] = ("wiring_digital ядра (lpm-таблица под cli; "
                             "тип таблицы не разрешён)")
        elif any(g in _STRONG_GROUPS or re.fullmatch(r"uart\d+", g or "")
                 for g in sig.groups):
            labels = []
            for g in sorted(sig.groups):
                if g == "i2c":
                    labels.append("TWI/Wire")
                elif g == "spi":
                    labels.append("SPI")
                elif g == "eeprom":
                    labels.append("EEPROM")
                elif g == "adc":
                    labels.append("ADC (wiring_analog)")
                elif re.fullmatch(r"uart\d+", g or ""):
                    labels.append(f"HardwareSerial{g[4:]}")
            suffix = f"ISR {vec}: " if vec else ""
            strong[entry] = (f"{suffix}{', '.join(labels)} — ядро/библиотека"
                             if labels else "периферия ядра/библиотеки")
    # Имена API (только уверенные; ISR и корни setup/loop не именуем).
    for entry in entries:
        if entry in user_roots:
            continue
        name = _api_name(entry, signals[entry],
                         bool(getattr(functions[entry], "is_isr", False)),
                         vector_by_handler.get(entry, ""))
        if name:
            cls.names[entry] = name
            if entry not in strong and entry not in (cls.setup_addr, cls.loop_addr):
                strong[entry] = f"Arduino API: {name}"
    if init_addr is not None and init_addr not in cls.names:
        cls.names[init_addr] = "init"

    # --- распознаватели второго прохода (по именам callees) ----------------
    # pulseIn(): читает PIN-таблицу (как digitalRead), но в отличие от него
    # вызывает micros() в таймаут-цикле. delay(): вызывает только micros()
    # в цикле ожидания (micros() - start >= 1000, --ms) — тело крошечное,
    # SFR/портов не трогает. Оба имени — Arduino API ядра (wiring.c):
    # без распознавателя delay() оставался fn_0x… и мог попасть в user.
    def _has_backward_branch(entry: int) -> bool:
        for a in (getattr(functions[entry], "addresses", ()) or ()):
            rec = _record(program, int(a))
            mn = str(rec.get("mnemonic", "")).lower()
            if mn in ("rjmp", "jmp") or (mn.startswith("br") and mn != "break"):
                t = _try_int(rec.get("target"))
                if t is not None and t < int(a):
                    return True
        return False

    def _only_micros_callees(entry: int) -> bool:
        cs = direct.get(entry, set())
        if not cs:
            return False
        named = [cls.names.get(c, "") for c in cs]
        if "micros" not in named:
            return False
        for c, nm in zip(sorted(cs), named):
            if nm in ("micros", "millis"):
                continue
            # yield() ядра — пустой колли (≤4 инструкций), не в счёт
            if nm == "" and len(getattr(functions[c], "addresses", ()) or ()) <= 4:
                continue
            return False
        return True

    _root_idx = [entries.index(r) for r in user_roots if r in entries]
    _span_lo, _span_hi = (min(_root_idx), max(_root_idx)) if _root_idx else (-1, -1)
    _idx_of = {e: i for i, e in enumerate(entries)}
    for entry in entries:
        if entry in user_roots:
            continue
        sig = signals[entry]
        callees = direct.get(entry, set())
        callee_names = {cls.names.get(c, "") for c in callees}
        n_insn = len(getattr(functions[entry], "addresses", ()) or ())
        # pulseIn уже мог получить strong/names=digitalRead по PIN-таблице —
        # вызов micros() отличает его от настоящего digitalRead.
        if (sig.port_table == "PIN" or sig.wiring_atomic) \
                and callee_names & {"micros", "millis"} \
                and _only_micros_callees(entry):
            cls.names[entry] = "pulseIn"
            strong[entry] = "Arduino API: pulseIn (PIN-таблица + micros-цикл)"
            continue
        if entry in strong:
            continue
        # delay(): не трогаем внутренность span корней — там пользовательские
        # хелперы, которых вызов micros() в цикле не делает ядром.
        if _span_lo <= _idx_of.get(entry, -1) <= _span_hi:
            continue
        if (_only_micros_callees(entry)
                and not sig.port_table and not sig.groups
                and n_insn <= 80 and _has_backward_branch(entry)):
            cls.names[entry] = "delay"
            strong[entry] = "Arduino API: delay (цикл ожидания по micros())"

    # --- кластер объекта скетча --------------------------------------------
    # span = функции между setup и loop (внутренность объекта скетча —
    # защищена всегда). expanded = расширение за span до первого якоря
    # (сильная сигнатура / icall / vtable) с лимитом длины: без лимита
    # расширение «съедало» библиотеки и целые объектные файлы ядра
    # (Print/WString без прямых сигнатур), давая тысячи лишних строк.
    icall_set = {e for e in entries
                 if signals[e].mnemonics & {"icall", "eicall"}}
    expand_anchors = set(strong) | icall_set | vtable
    span: set[int] = set()
    expanded: set[int] = set()
    # Корни обязаны быть правдоподобными setup/loop: без ret (общий хвост
    # с eijmp) или узнанное Arduino API в корнях = неверный детект, и тогда
    # интервал между корнями отравлен (84 «пользовательские» функции).
    try:
        roots_api, roots_weak = _api_entries_split(program, functions)
    except Exception:
        roots_api, roots_weak = set(), set()
    # Правдоподобие корней — только _plausible (ret + не-API + не-ISR):
    # ложные strong-метки (напр. ctor по случайным ldi-константам) не должны
    # ветировать уже проверенные детектом корни. Члены span по strong
    # по-прежнему отсекаются в финальном проходе.
    roots_ok = bool(user_roots) and all(
        _plausible_setup_loop(program, functions, r, roots_api,
                              allow_no_ret=cls.monolithic_main,
                              weak_entries=roots_weak)
        for r in user_roots
    )
    if not roots_ok and user_roots:
        cls.diagnostics.append(
            "корни setup/loop не прошли проверку правдоподобия "
            f"({[hex(r) for r in sorted(user_roots)]}): интервал между ними "
            "не trusted, классификация только по сильным сигнатурам")
    if roots_ok:
        root_idx = [entries.index(r) for r in user_roots if r in entries]
        lo_i, hi_i = min(root_idx), max(root_idx)
        span.update(entries[lo_i:hi_i + 1])
        expanded.update(span)
        # Кап расширения жёсткий: объект скетча крошечный относительно окна
        # в 32 функции — без якоря расширение утаскивало первые ~32 функции
        # соседнего библиотечного .o в скетч (тысячи строк тел библиотек).
        cap = max(12, (hi_i - lo_i + 1) + 4)
        taken = 0
        i = lo_i
        while i - 1 >= 0 and taken < cap \
                and entries[i - 1] not in expand_anchors \
                and entries[i - 1] != cls.reset_addr:
            i -= 1
            taken += 1
            expanded.add(entries[i])
        taken = 0
        i = hi_i
        while i + 1 < len(entries) and taken < cap \
                and entries[i + 1] not in expand_anchors \
                and entries[i + 1] != cls.main_addr:
            i += 1
            taken += 1
            expanded.add(entries[i])
        expanded.update(r for r in user_roots if r in entry_set)

    # --- кластерное соседство ядра (второй проход) --------------------------
    # Якоря кластера: сильные сигнатуры + icall + члены vtable. Окно из
    # объектного файла ядра (Print.o, WString.o...) набито якорями даже
    # там, где у конкретной функции прямых сигнатур нет.
    anchors_all = set(strong) | icall_set | vtable
    idx_of = {e: i for i, e in enumerate(entries)}
    cluster_core: set[int] = set()
    for entry in entries:
        if entry in strong or entry in span or entry in user_roots:
            continue
        if entry in vector_handlers:
            continue  # ISR — собственная точка входа, не «сосед по кластеру»
        i = idx_of[entry]
        window = entries[max(0, i - 5): i + 6]
        hits = sum(1 for w in window if w in anchors_all)
        if window and hits / len(window) >= 0.55:
            cluster_core.add(entry)

    # --- итоговая классификация ---------------------------------------------
    # Пользовательский код = корни + span + ограниченное расширение кластера
    # объекта скетча. Всё остальное — ядро/библиотеки: достижимость из
    # setup/loop сама по себе «пользовательскости» не даёт (иначе тела
    # библиотек и классов ядра снова заполнят скетч).
    for entry in entries:
        fn = functions[entry]
        if entry == cls.reset_addr:
            cls.core[entry] = strong.get(entry, "reset (CRT-код avr-libc)")
            continue
        if roots_ok and entry in user_roots:
            cls.user.add(entry)
            continue
        if entry in strong:
            cls.core[entry] = strong[entry]
            continue
        if entry in user_roots:
            cls.user.add(entry)
            continue
        if entry in span and roots_ok:
            cls.user.add(entry)
            continue
        if entry not in expanded and entry not in reach_app \
                and entry not in vector_handlers:
            cls.unreachable.add(entry)
            continue
        if entry in cluster_core:
            cls.core[entry] = "кластер ядра Arduino (соседство с сигнатурными функциями)"
            continue
        # C++-методы (vtable/icall) не становятся user-ом по соседству:
        # это тела классов библиотек/ядра, объект скетча ими не является.
        if entry in vtable or entry in icall_set:
            cls.library[entry] = ("C++-метод класса (vtable/icall) вне объекта "
                                  "скетча — библиотека/ядро")
            continue
        if signals[entry].port_table or signals[entry].wiring_atomic \
                or cls.names.get(entry) in (
                "pinMode", "digitalWrite", "digitalRead", "millis", "micros",
                "delay", "pulseIn"):
            cls.core[entry] = "Arduino API ядра"
            continue
        if entry in expanded:
            cls.user.add(entry)
            continue
        # Достижимо из приложения, но вне объекта скетча: библиотеки,
        # C++-классы ядра (Print/Stream/WString), avr-libc и служебные хелперы.
        cls.library[entry] = ("вне объекта скетча (библиотека/ядро); "
                              "вызывается из пользовательского кода, тело не перенесено")
    if not cls.user:
        cls.diagnostics.append(
            "пользовательский код не выделен: setup/loop не определены "
            f"(reset={cls.reset_addr}, main={cls.main_addr}, "
            f"функций всего {len(entries)}) — фильтр отключён, вывод полный")
    return cls


_API_SIGNATURES: dict[str, tuple[int, int]] = {
    # имя -> (ширина возврата в байтах AVR ABI, число аргументов C++ API);
    # ширина 0 — void (присваивание результата недопустимо)
    "pinMode": (0, 2),
    "digitalWrite": (0, 2),
    "analogWrite": (0, 2),
    "analogReference": (0, 1),
    "delay": (0, 1),
    "delayMicroseconds": (0, 1),
    "init": (0, 0),
    "digitalRead": (1, 1),
    "analogRead": (1, 1),
    "micros": (4, 0),
    "millis": (4, 0),
    "pulseIn": (4, 2),
}
for _serial_obj in ("Serial", "Serial1", "Serial2", "Serial3"):
    _API_SIGNATURES[f"{_serial_obj}.begin"] = (0, 1)
    _API_SIGNATURES[f"{_serial_obj}.write"] = (1, 1)
    _API_SIGNATURES[f"{_serial_obj}.read"] = (1, 0)
    _API_SIGNATURES[f"{_serial_obj}.flush"] = (0, 0)
    _API_SIGNATURES[f"{_serial_obj}.available"] = (1, 0)

_ABI_BYTE_ORDER = (24, 25, 22, 23, 18, 19, 20, 21)
_ABI_BYTE_INDEX = {r: i for i, r in enumerate(_ABI_BYTE_ORDER)}


def _split_call_args(text: str) -> list[str]:
    """Аргументы вызова по запятым верхнего уровня (с учётом вложенности)."""
    if not text.strip():
        return []
    out: list[str] = []
    depth = 0
    cur: list[str] = []
    quote = ""
    i = 0
    while i < len(text):
        ch = text[i]
        if quote:
            cur.append(ch)
            if ch == "\\" and i + 1 < len(text):
                cur.append(text[i + 1])
                i += 2
                continue
            if ch == quote:
                quote = ""
            i += 1
            continue
        if ch in ("'", '"'):
            quote = ch
        elif ch in "([{":
            depth += 1
        elif ch in ")]}":
            depth -= 1
        elif ch == "," and depth == 0:
            out.append("".join(cur).strip())
            cur = []
            i += 1
            continue
        cur.append(ch)
        i += 1
    tail = "".join(cur).strip()
    if tail or out:
        out.append(tail)
    return out


def _matching_paren(code: str, open_idx: int) -> Optional[int]:
    """Индекс закрывающей скобки для '(' в open_idx (строки/комментарии пропускаются)."""
    depth = 0
    quote = ""
    i = open_idx
    while i < len(code):
        ch = code[i]
        nxt = code[i + 1] if i + 1 < len(code) else ""
        if quote:
            if ch == "\\":
                i += 2
                continue
            if ch == quote:
                quote = ""
            i += 1
            continue
        if ch == "/" and nxt == "/":
            nl = code.find("\n", i)
            i = len(code) if nl < 0 else nl
            continue
        if ch == "/" and nxt == "*":
            end = code.find("*/", i + 2)
            i = len(code) if end < 0 else end + 2
            continue
        if ch in ("'", '"'):
            quote = ch
        elif ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
            if depth == 0:
                return i
        i += 1
    return None


def _compose_abi_args(args: list[str], arity: int) -> Optional[str]:
    """Собрать аргументы C++ API из байтовых ABI-регистров (r24/r25/r22/…).

    Транслитерация эмитит вызов регистровыми аргументами; для настоящего
    Arduino API нужен один аргумент на параметр. Один широкий аргумент
    собирается из байтов по позициям ABI, несколько — по парам регистров.
    """
    regs: list[int] = []
    for a in args:
        m = re.fullmatch(r"r(\d+)", a.strip())
        if not m or int(m.group(1)) not in _ABI_BYTE_INDEX:
            return None
        regs.append(int(m.group(1)))
    if arity == 1:
        terms = []
        for r in regs:
            shift = _ABI_BYTE_INDEX[r] * 8
            terms.append(f"((unsigned long)r{r} << {shift})" if shift
                         else f"(unsigned long)r{r}")
        return " | ".join(terms) if terms else None
    groups: list[list[tuple[int, int]]] = [[] for _ in range(arity)]
    for r in regs:
        idx = _ABI_BYTE_INDEX[r]
        g = idx // 2
        if g >= arity:
            continue
        groups[g].append(((idx % 2) * 8, r))
    out: list[str] = []
    for grp in groups:
        if not grp:
            out.append("0")
        elif len(grp) == 1:
            out.append(f"r{grp[0][1]}")
        else:
            out.append(" | ".join(
                f"(r{r} << {shift})" if shift else f"r{r}" for shift, r in grp))
    return ", ".join(out)


def _normalize_api_call_args(name: str, args_text: str) -> str:
    sig = _API_SIGNATURES.get(name)
    if sig is None:
        return args_text
    arity = sig[1]
    args = _split_call_args(args_text)
    if len(args) == arity:
        return args_text
    if arity == 0:
        return ""
    composed = _compose_abi_args(args, arity)
    if composed is not None:
        return composed
    args = args[:arity]
    while len(args) < arity:
        args.append("0")
    return ", ".join(args)


def _normalize_api_calls(code: str) -> str:
    """Привести вызовы известных Arduino API к их настоящим сигнатурам.

    Транслитерация не знает API: `r24 = (uint8_t)delay(r24, r22);` — void
    функция с двумя аргументами вместо одного unsigned long. Нормализация:
    число аргументов — по таблице API (байтовые регистры компонуются),
    присваивание результата void-API убирается.
    """
    for name in _API_SIGNATURES:
        if name not in code:
            continue
        pat = re.compile(rf"\b{re.escape(name)}\s*\(")
        for m in reversed(list(pat.finditer(code))):
            open_idx = m.end() - 1
            close_idx = _matching_paren(code, open_idx)
            if close_idx is None:
                continue
            inner = code[open_idx + 1:close_idx]
            new_inner = _normalize_api_call_args(name, inner)
            if new_inner != inner:
                code = code[:open_idx + 1] + new_inner + code[close_idx:]
    for name, (width, _arity) in _API_SIGNATURES.items():
        if width != 0 or name not in code:
            continue
        pat = re.compile(
            rf"^([ \t]*)[A-Za-z_]\w*\s*=\s*(?:\([^()]*\)\s*)?"
            rf"{re.escape(name)}\s*\((.*)\);[ \t]*$", re.M)
        code = pat.sub(lambda m: f"{m.group(1)}{name}({m.group(2)});", code)
    return code


def apply_api_names(code: str, names: dict[int, str]) -> str:
    """Переименовать вызовы fn_0x… в узнанные имена Arduino API.

    После переименования вызовы известных API приводятся к настоящим
    сигнатурам (см. _normalize_api_calls): иначе `delay(r24, r22)` с
    присваиванием void-результата не компилируется в Arduino IDE.
    """
    if not code or not names:
        return code
    for addr, name in sorted(names.items()):
        code = re.sub(rf"\bfn_0x{addr:04X}\s*\(", f"{name}(", code)
    return _normalize_api_calls(code)


_FN_HEADER_RE = re.compile(r"^// fn_0x([0-9A-Fa-f]+) \(")
_FN_FALLBACK_RE = re.compile(r"^/\* fn_0x([0-9A-Fa-f]+) \(")
_PROTO_LINE_RE = re.compile(r"^static\s+[\w:\*]+\s+fn_0x([0-9A-Fa-f]+)\([^)]*\)\s*;\s*$")


def filter_lifted_code(code: str, excluded: set[int]) -> str:
    """Убрать из текста строгого лифта тела (и прототипы) исключённых функций."""
    if not code or not excluded:
        return code
    lines = code.splitlines()
    out: list[str] = []
    skip = False
    for line in lines:
        stripped = line.strip()
        m = _FN_HEADER_RE.match(stripped) or _FN_FALLBACK_RE.match(stripped)
        if m:
            skip = int(m.group(1), 16) in excluded
            if skip:
                continue
        if skip:
            # тело исключённой функции: до следующего заголовка функции
            if _FN_HEADER_RE.match(stripped) or _FN_FALLBACK_RE.match(stripped):
                skip = int((_FN_HEADER_RE.match(stripped)
                            or _FN_FALLBACK_RE.match(stripped)).group(1), 16) in excluded
                if not skip:
                    out.append(line)
            continue
        pm = _PROTO_LINE_RE.match(stripped)
        if pm and int(pm.group(1), 16) in excluded:
            continue
        out.append(line)
    text = "\n".join(out)
    text = re.sub(r"\n{3,}", "\n\n", text)
    return text if text.endswith("\n") else text + "\n"
