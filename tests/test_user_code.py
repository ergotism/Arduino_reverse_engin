"""Фильтр пользовательского кода: классификация ядро/библиотеки/загрузчик.

Синтетическая программа имитирует реальную раскладку прошивки Arduino:
reset -> main(init, setup, loop, serialEventRun), объект скетча
(setup/helper/loop/ISR), wiring (pinMode/digitalWrite по flash-таблицам
портов), HardwareSerial, millis, SPI-библиотека, TIMER0_OVF ISR ядра и
недостижимый загрузчик в конце flash.
"""
from pathlib import Path
from types import SimpleNamespace

from core.analysis.avr_hardware_defs import get_hardware_defs
from core.analysis.heuristic_cpp import _stub_definition, build_heuristic_cpp
from core.analysis.ir_program import build_ir_program
from core.analysis.user_code import (
    apply_api_names, classify_program, filter_lifted_code,
)

FIXTURE = Path(__file__).parent / "fixtures" / "ir_timer_table.asm"


def _rec(mnemonic, ops=(), effects=(), target=None):
    return {
        "mnemonic": mnemonic,
        "operands": list(ops),
        "target": target,
        "memory_effects": [
            {"space": sp, "access": acc, "address": addr, "detail": det}
            for (sp, acc, addr, det) in effects
        ],
    }


def _fn(entry, addresses, callees=(), is_isr=False, is_reset=False):
    return SimpleNamespace(
        entry=entry, name=f"sub_{entry:04x}", addresses=list(addresses),
        callees=set(callees), callers=set(), is_isr=is_isr, is_reset=is_reset,
    )


def _port_data_addrs(kind):
    defs = get_hardware_defs("atmega2560")
    out = set()
    for addr, info in defs.mem_regs.items():
        if info.port_kind == kind:
            out.add(addr)
    for addr, info in defs.io_regs.items():
        if info.port_kind == kind:
            out.add(addr + defs.io_mem_offset)
    return sorted(out)


def _flash_table(flash, base, values):
    for i, v in enumerate(values):
        flash[base + 2 * i] = v & 0xFF
        flash[base + 2 * i + 1] = (v >> 8) & 0xFF


def _synthetic_program():
    # reset @0x0000 -> main @0x0100
    # main: init @0x0200, setup @0x0300, loop-head call loop @0x0340,
    #       serialEventRun @0x0240, rjmp назад на голову цикла
    # скетч: setup 0x0300, helper 0x0320, loop 0x0340, ISR 0x0360
    # ядро: pinMode 0x0400 (DDR-таблица), digitalWrite 0x0420 (PORT-таблица),
    #       Serial.begin 0x0500, Serial.write 0x0520, millis 0x0600,
    #       SPI 0x0700, TIMER0_OVF 0x0800; загрузчик 0x2000 ->
    flash: dict[int, int] = {}
    _flash_table(flash, 0x1000, [0] + _port_data_addrs("DDR")[:7])
    _flash_table(flash, 0x1100, [0] + _port_data_addrs("PORT")[:7])
    records: dict[int, dict] = {}


    def put(addr, rec):
        records[addr] = rec

    put(0x0010, _rec("call", ["sub_0100"], target="0x0100"))
    put(0x0102, _rec("call", ["init"], target="0x0200"))
    put(0x0106, _rec("call", ["setup"], target="0x0300"))
    put(0x010A, _rec("call", ["loop"], target="0x0340"))
    put(0x010E, _rec("call", ["serialEventRun"], target="0x0240"))
    put(0x0112, _rec("rjmp", ["0x010A"], target="0x010A"))
    put(0x0200, _rec("sts", ["0x0044", "r24"],
                     effects=[("peripheral", "write", "0x0044", "TCCR0A")]))
    put(0x0202, _rec("ret"))
    put(0x0240, _rec("ret"))
    put(0x0300, _rec("call", ["pinMode"], target="0x0400"))
    put(0x0302, _rec("call", ["helper"], target="0x0320"))
    put(0x0304, _rec("ret"))
    put(0x0320, _rec("call", ["millis"], target="0x0600"))
    put(0x0322, _rec("ret"))
    put(0x0340, _rec("call", ["digitalWrite"], target="0x0420"))
    put(0x0342, _rec("call", ["SerialWrite"], target="0x0520"))
    put(0x0344, _rec("rjmp", ["0x0340"], target="0x0340"))
    put(0x0346, _rec("ret"))
    put(0x0360, _rec("lds", ["r24", "0x0200"]))
    put(0x0364, _rec("reti"))
    # pinMode: Z = &port_to_mode_PGM (таблица DDR), lpm при cli
    put(0x0400, _rec("cli"))
    put(0x0402, _rec("ldi", ["r30", "0x00"]))
    put(0x0404, _rec("ldi", ["r31", "0x10"]))
    put(0x0406, _rec("lpm", ["r24", "Z"]))
    put(0x0408, _rec("ret"))
    # digitalWrite: Z = &port_to_output_PGM (таблица PORT)
    put(0x0420, _rec("cli"))
    put(0x0422, _rec("ldi", ["r30", "0x00"]))
    put(0x0424, _rec("ldi", ["r31", "0x11"]))
    put(0x0426, _rec("lpm", ["r24", "Z"]))
    put(0x0428, _rec("ret"))
    # Serial.begin: sts UBRR0H/UBRR0L
    put(0x0500, _rec("sts", ["0x00C5", "r24"],
                     effects=[("peripheral", "write", "0x00C5", "UBRR0H")]))
    put(0x0504, _rec("sts", ["0x00C4", "r24"],
                     effects=[("peripheral", "write", "0x00C4", "UBRR0L")]))
    put(0x0508, _rec("ret"))
    # Serial.write: читает UCSR0A, пишет UDR0
    put(0x0520, _rec("lds", ["r24", "0x00C0"],
                     effects=[("peripheral", "read", "0x00C0", "UCSR0A")]))
    put(0x0524, _rec("sts", ["0x00C6", "r25"],
                     effects=[("peripheral", "write", "0x00C6", "UDR0")]))
    put(0x0528, _rec("ret"))
    # millis: cli; lds счётчик; in TCNT0; sei
    put(0x0600, _rec("cli"))
    put(0x0602, _rec("lds", ["r24", "0x0200"]))
    put(0x0604, _rec("lds", ["r25", "0x0201"]))
    put(0x0606, _rec("lds", ["r26", "0x0202"]))
    put(0x0608, _rec("sei"))
    put(0x060A, _rec("ret"))
    # SPI-библиотека: sts SPCR
    put(0x0700, _rec("sts", ["0x004C", "r24"],
                     effects=[("peripheral", "write", "0x004C", "SPCR")]))
    put(0x0704, _rec("ret"))
    # TIMER0_OVF ядра (вектор)
    put(0x0800, _rec("lds", ["r24", "0x0200"]))
    put(0x0804, _rec("subi", ["r24", "0x01"]))
    put(0x0806, _rec("reti"))
    # загрузчик: достижим только сам из себя
    put(0x2000, _rec("call", ["boot2"], target="0x2010"))
    put(0x2010, _rec("ret"))

    functions = {
        0x0000: _fn(0x0000, [0x0010], callees={0x0100}, is_reset=True),
        0x0100: _fn(0x0100, [0x0102, 0x0106, 0x010A, 0x010E, 0x0112],
                    callees={0x0200, 0x0240, 0x0300, 0x0340}),
        0x0200: _fn(0x0200, [0x0200, 0x0202]),
        0x0240: _fn(0x0240, [0x0240]),
        0x0300: _fn(0x0300, [0x0300, 0x0302, 0x0304], callees={0x0400, 0x0320}),
        0x0320: _fn(0x0320, [0x0320, 0x0322], callees={0x0600}),
        0x0340: _fn(0x0340, [0x0340, 0x0342, 0x0344, 0x0346], callees={0x0420, 0x0520}),
        0x0360: _fn(0x0360, [0x0360, 0x0364], is_isr=True),
        0x0400: _fn(0x0400, [0x0400, 0x0402, 0x0404, 0x0406, 0x0408]),
        0x0420: _fn(0x0420, [0x0420, 0x0422, 0x0424, 0x0426, 0x0428]),
        0x0500: _fn(0x0500, [0x0500, 0x0504, 0x0508]),
        0x0520: _fn(0x0520, [0x0520, 0x0524, 0x0528]),
        0x0600: _fn(0x0600, [0x0600, 0x0602, 0x0604, 0x0606, 0x0608, 0x060A]),
        0x0700: _fn(0x0700, [0x0700, 0x0704]),
        0x0800: _fn(0x0800, [0x0800, 0x0804, 0x0806], is_isr=True),
        0x2000: _fn(0x2000, [0x2000], callees={0x2010}),
        0x2010: _fn(0x2010, [0x2010]),
    }
    vectors = [
        SimpleNamespace(number=20, name="TIMER0_OVF", address=0x28, handler=0x0800),
        SimpleNamespace(number=8, name="TIMER2_COMPA", address=0x10, handler=0x0360),
    ]
    return SimpleNamespace(
        mcu_type="atmega2560", reset_address=0x0000, f_cpu=16_000_000,
        functions=functions, records=records, flash=flash, vectors=vectors,
    )


def test_classify_arduino_layout():
    cls = classify_program(_synthetic_program())
    assert cls.main_addr == 0x0100
    assert cls.setup_addr == 0x0300
    assert cls.loop_addr == 0x0340
    assert not cls.monolithic_main
    # пользовательский код: объект скетча целиком
    assert cls.user == {0x0300, 0x0320, 0x0340, 0x0360}
    # ядро распознано по сигнатурам
    for addr in (0x0000, 0x0100, 0x0200, 0x0240, 0x0400, 0x0420,
                 0x0500, 0x0520, 0x0600, 0x0700, 0x0800):
        assert addr in cls.core, hex(addr)
    # загрузчик недостижим из приложения
    assert cls.unreachable == {0x2000, 0x2010}
    # уверенные имена Arduino API
    assert cls.names[0x0400] == "pinMode"
    assert cls.names[0x0420] == "digitalWrite"
    assert cls.names[0x0500] == "Serial.begin"
    assert cls.names[0x0520] == "Serial.write"
    assert cls.names[0x0600] == "millis"
    assert cls.names[0x0200] == "init"


def test_apply_api_names_renames_calls():
    code = "fn_0x0400(13, 1);\nfn_0x0520(65);\nfn_0x0300();\n"
    out = apply_api_names(code, {0x0400: "pinMode", 0x0520: "Serial.write"})
    assert out == "pinMode(13, 1);\nSerial.write(65);\nfn_0x0300();\n"


def test_apply_api_names_normalizes_known_signatures():
    # Реальный «222»: void delay(...) с лишним аргументом и присваиванием.
    out = apply_api_names(
        "r24 = (uint8_t)fn_0x1111(r24, r22);\n", {0x1111: "delay"})
    assert out == "delay((unsigned long)r24 | ((unsigned long)r22 << 16));\n"
    # milllis/micros не принимают аргументов: регистровый хвост отбрасывается.
    out = apply_api_names(
        "r24 = (uint8_t)fn_0x0600(r24);\n", {0x0600: "millis"})
    assert out == "r24 = (uint8_t)millis();\n"
    # pinMode(pin:int, mode:int): ABI-байты компонуются в два аргумента.
    out = apply_api_names(
        "fn_0x0400(r24, r25, r22);\n", {0x0400: "pinMode"})
    assert out == "pinMode(r24 | (r25 << 8), r22);\n"


def test_heuristic_call_args_do_not_depend_on_callee_order():
    # Вызывающая (0x0100) младше callee (0x0200): параметры callee должны
    # быть известны до её собственной транслитерации, иначе вызов уйдёт
    # с нулём аргументов при непустом прототипе («too few arguments»).
    records = {
        0x0100: _rec("ldi", ["r24", "0x01"]),
        0x0102: _rec("ldi", ["r25", "0x02"]),
        0x0104: _rec("ld", ["r16", "Z"]),  # pointer-op: тело — транслитерация
        0x0106: _rec("call", ["sub_0200"], target="0x0200"),
        0x010A: _rec("ret"),
        0x0200: _rec("add", ["r24", "r25"]),
        0x0202: _rec("ld", ["r16", "Z"]),
        0x0204: _rec("ret"),
    }
    prog = SimpleNamespace(
        mcu_type="atmega2560", f_cpu=16_000_000, reset_address=0x0100,
        functions={
            0x0100: _fn(0x0100, [0x0100, 0x0102, 0x0104, 0x0106, 0x010A],
                        callees={0x0200}),
            0x0200: _fn(0x0200, [0x0200, 0x0202, 0x0204]),
        },
        records=records, flash={}, vectors=[],
    )
    code = build_heuristic_cpp(prog, f_cpu=16_000_000, user_only=False).code
    assert "static uint8_t fn_0x0200(uint8_t arg_hi)" in code
    assert "fn_0x0200(r25)" in code
    assert "fn_0x0200()" not in code


def test_stub_definition_for_excluded_callable():
    out = _stub_definition(
        "static uint8_t fn_0x1FE6(uint8_t arg_hi);", 0x1FE6, "библиотека")
    assert out.startswith(
        "static uint8_t fn_0x1FE6(uint8_t arg_hi) { /* GUESS stub_body @0x1FE6:")
    assert out.endswith("return 0; }")
    out = _stub_definition("static void fn_0x0700(void);", 0x0700, "ядро")
    assert out.startswith("static void fn_0x0700(void) { /* GUESS stub_body @0x0700:")


def test_filter_lifted_code_removes_bodies_and_prototypes():
    code = (
        "static void fn_0x0400(void);\n"
        "static void fn_0x0300(void);\n"
        "\n"
        "// fn_0x0400 (sub_0400) @ 0x0400 — native_ok\n"
        "static void fn_0x0400(void)\n{\n  DDRB |= 0x20;\n}\n"
        "\n"
        "// fn_0x0300 (sub_0300) @ 0x0300 — native_ok\n"
        "static void fn_0x0300(void)\n{\n  fn_0x0400(13, 1);\n}\n"
    )
    out = filter_lifted_code(code, {0x0400})
    assert "fn_0x0400(void)\n{" not in out
    assert "DDRB" not in out
    assert "static void fn_0x0400(void);" not in out
    assert "fn_0x0300" in out


def test_bodies_fallback_when_records_lack_targets():
    # Рекорды без target/successors (цели вызовов только именами) — IR-детект
    # входа слеп, но тела эвристики содержат main с for(;;): setup — последний
    # вызов перед циклом, loop — первый в его голове.
    prog = _synthetic_program()
    for rec in prog.records.values():
        rec["target"] = None
        rec.pop("successors", None)
        # rjmp-операнды вида '0x010A' тоже убираем — пусть решает текст тел
        rec["operands"] = [op if not op.startswith("0x") else "0x0000"
                           for op in rec["operands"]]
    bodies = {
        0x0000: "static void fn_0x0000(void)\n{\n  fn_0x0100();\n}\n",
        0x0100: ("static void fn_0x0100(void)\n{\n  fn_0x0200();\n"
                 "  fn_0x0300();\n  for (;;) {\n    fn_0x0340();\n  }\n}\n"),
    }
    cls = classify_program(prog, bodies=bodies)
    assert cls.main_addr == 0x0100
    assert cls.setup_addr == 0x0300
    assert cls.loop_addr == 0x0340
    assert cls.user  # фильтр применим, а не молчаливый откат к полному выводу
    assert any("по текстам тел" in d for d in cls.diagnostics)


def test_classify_never_raises_on_broken_program():
    prog = SimpleNamespace(
        mcu_type=None, reset_address=0x0100, f_cpu=0,
        functions={0x0100: _fn(0x0100, [0x0100])},
        records=None, flash=None, vectors=None,
    )
    cls = classify_program(prog, bodies={})
    assert not cls.user
    assert cls.diagnostics  # причина видна, а не тихий откат на полный вывод


def test_main_pattern_without_rewind_record():
    # Форма main на ATmega2560 без USB: IR-билдер выбрасывает блок
    # `call loop; rjmp назад` — у вызова loop() нет return-site, а rjmp-
    # записи в рекордах нет вовсе. Паттерн должен распознать loop() как
    # последний вызов main, setup() — как предыдущий.
    prog = _synthetic_program()
    prog.records.pop(0x0112, None)          # rjmp назад на голову цикла
    prog.records.pop(0x010E, None)          # serialEventRun (нет на mega без USB)
    main_fn = prog.functions[0x0100]
    main_fn.addresses = [a for a in main_fn.addresses
                         if a not in (0x010E, 0x0112)]
    cls = classify_program(prog)
    assert cls.main_addr == 0x0100
    assert cls.setup_addr == 0x0300
    assert cls.loop_addr == 0x0340
    assert not cls.monolithic_main
    assert 0x0300 in cls.user and 0x0340 in cls.user
    assert 0x0100 not in cls.user  # main ядра не пользовательский код


def test_heuristic_excludes_reset_on_fixture():
    prog = build_ir_program(FIXTURE.read_text(encoding="utf-8"),
                            mcu_type="atmega328p", f_cpu=16_000_000)
    heur = build_heuristic_cpp(prog, f_cpu=16_000_000)
    assert heur.classification is not None
    # reset (CRT) исключён, пользовательские функции на месте
    assert set(heur.sections) == {0x0094, 0x00B6, 0x00C4}
    assert 0x006C in heur.excluded_sections
    assert "Код пользователя" in heur.code
    assert heur.as_dict()["user_code"]["monolithic_main"] is True


def test_icall_stops_cluster_expansion():
    # Функция с виртуальным вызовом (C++-класс) — якорь: расширение кластера
    # обрывается на ней, и следующие функции уже не «пользовательские».
    prog = _synthetic_program()
    prog.functions[0x0380] = _fn(0x0380, [0x0380, 0x0382], callees={0x0390})
    prog.functions[0x0390] = _fn(0x0390, [0x0390])
    prog.records[0x0380] = _rec("icall", ["r30"])
    prog.records[0x0382] = _rec("ret")
    prog.records[0x0390] = _rec("ret")
    prog.functions[0x0340].callees.add(0x0380)  # loop вызывает её — достижима
    cls = classify_program(prog)
    assert 0x0380 not in cls.user
    assert 0x0390 not in cls.user
    assert 0x0380 in cls.library
    assert 0x0360 in cls.user  # ISR перед якорем — ещё пользовательский кластер


def test_uart_ctor_recognized_by_register_pointers():
    # ctor HardwareSerial0 хранит ВСЕ шесть адресов регистров UART0
    # (UCSR0A/B/C, UBRR0L/H, UDR0) в полях объекта: методы класса потом
    # дёргают регистры через указатели, прямых обращений к SFR нет —
    # маркер только в ctor. Порог ≥5 из 6: три случайных ldi-константы
    # в большой функции ctor-ом не считаются (ложные срабатывания на «222»).
    prog = _synthetic_program()
    prog.functions[0x0580] = _fn(
        0x0580, [0x0580, 0x0582, 0x0584, 0x0586, 0x0588, 0x058A, 0x058C])
    for i, reg in enumerate((0xC0, 0xC1, 0xC2, 0xC4, 0xC5, 0xC6)):
        prog.records[0x0580 + 2 * i] = _rec("ldi", ["r24", f"0x{reg:02X}"])
    prog.records[0x058C] = _rec("ret")
    cls = classify_program(prog)
    assert "ctor HardwareSerial0" in cls.core.get(0x0580, "")


def test_library_callable_outside_cluster_stays_library():
    # Библиотечная функция, которую setup вызывает напрямую, не становится
    # пользовательской только из-за достижимости — нужен кластер объекта.
    prog = _synthetic_program()
    prog.functions[0x0780] = _fn(0x0780, [0x0780])
    prog.records[0x0780] = _rec("ret")
    prog.functions[0x0300].callees.add(0x0780)
    cls = classify_program(prog)
    assert 0x0780 not in cls.user
    assert 0x0780 in cls.excluded  # библиотека или кластер ядра — тело не в скетче


def test_heuristic_full_code_keeps_everything():
    prog = build_ir_program(FIXTURE.read_text(encoding="utf-8"),
                            mcu_type="atmega328p", f_cpu=16_000_000)
    heur = build_heuristic_cpp(prog, f_cpu=16_000_000, user_only=False)
    assert set(heur.sections) == {0x006C, 0x0094, 0x00B6, 0x00C4}
    assert "fn_0x006C" in heur.code


def test_function_body_stops_at_foreign_entry():
    # Тело функции не пересекает чужие точки входа: jmp в общий хвост —
    # ребро вызова, а не внутренняя метка (раньше тела дублировались).
    from types import SimpleNamespace as _NS
    from core.analysis.ir_program import _function_body

    def rec(addr, mn, target=None, size=2):
        return {"address": f"{addr:04X}", "mnemonic": mn,
                "target": (f"{target:04X}" if target is not None else None),
                "size_bytes": size}

    records = {
        0x0100: rec(0x0100, "nop"),
        0x0102: rec(0x0102, "jmp", 0x0200, size=4),
        0x0200: rec(0x0200, "lsl"),
        0x0202: rec(0x0202, "eijmp"),
        0x0300: rec(0x0300, "ret"),
    }
    tables = _NS(sites={})
    body, _ = _function_body(records, {}, 0x0100, tables, {0x0100, 0x0200})
    assert body == [0x0100, 0x0102]
    # fallthrough в чужую точку входа тоже останавливается
    records[0x0102] = rec(0x0102, "nop")
    body, _ = _function_body(records, {}, 0x0100, tables, {0x0100, 0x0104})
    assert 0x0104 not in body


def test_setup_loop_plausibility_blocks_tail_and_pincore():
    # Регрессия 222: setup нельзя назначать в shared tail с eijmp (нет ret),
    # loop — в pinMode (таблица портов DDR). Интервал между такими
    # «корнями» отравлен: 84 функции попали в user.
    prog = _synthetic_program()
    # shared tail: Z*=2; elpm; eijmp — без ret
    prog.functions[0x0900] = _fn(0x0900, [0x0900, 0x0902, 0x0904])
    prog.records[0x0900] = _rec("lsl", ["r30", "r30"])
    prog.records[0x0902] = _rec("elpm", ["r0", "Z+"])
    prog.records[0x0904] = _rec("eijmp")
    # main теперь «вызывает» tail как setup и pinMode как loop
    prog.records[0x0106] = _rec("call", ["tail"], target="0x0900")
    prog.records[0x010A] = _rec("call", ["pinMode"], target="0x0400")
    prog.functions[0x0100].callees = {0x0200, 0x0240, 0x0900, 0x0400}
    cls = classify_program(prog)
    assert cls.setup_addr != 0x0900
    assert cls.loop_addr != 0x0400
    assert cls.setup_addr != 0x0400 and cls.loop_addr != 0x0900
    assert 0x0400 in cls.core  # pinMode — ядро (DDR-таблица)
    assert 0x0900 not in cls.user
    assert 0x0500 not in cls.user  # Serial.begin не утащен интервалом


def _add_micros_fn(prog, addr=0x0A00):
    prog.functions[addr] = _fn(addr, [addr, addr + 2, addr + 4, addr + 6, addr + 8])
    prog.records[addr] = _rec("cli")
    prog.records[addr + 2] = _rec("lds", ["r24", "0x0200"])
    prog.records[addr + 4] = _rec("in", ["r25", "0x26"])
    prog.records[addr + 6] = _rec("lsl", ["r24", "r24"])
    prog.records[addr + 8] = _rec("ret")


def test_pulsein_recognized_not_digitalread():
    # Ground truth «222»: pulseIn читает PIN-таблицу как digitalRead, но
    # вызывает micros() в таймаут-цикле. Без второго прохода он назывался
    # digitalRead; настоящий digitalRead (без micros) не должен переименоваться.
    prog = _synthetic_program()
    _add_micros_fn(prog)
    _flash_table(prog.flash, 0x1200, [0] + _port_data_addrs("PIN")[:7])
    # pulseIn: PIN-таблица + вызов micros
    prog.functions[0x0B00] = _fn(
        0x0B00, [0x0B00, 0x0B02, 0x0B04, 0x0B06, 0x0B08, 0x0B0A],
        callees={0x0A00})
    prog.records[0x0B00] = _rec("cli")
    prog.records[0x0B02] = _rec("ldi", ["r30", "0x00"])
    prog.records[0x0B04] = _rec("ldi", ["r31", "0x12"])
    prog.records[0x0B06] = _rec("lpm", ["r24", "Z"])
    prog.records[0x0B08] = _rec("call", ["micros"], target="0x0A00")
    prog.records[0x0B0A] = _rec("ret")
    # контроль: digitalRead — та же PIN-таблица, но без вызовов
    prog.functions[0x0B20] = _fn(
        0x0B20, [0x0B20, 0x0B22, 0x0B24, 0x0B26, 0x0B28])
    prog.records[0x0B20] = _rec("cli")
    prog.records[0x0B22] = _rec("ldi", ["r30", "0x00"])
    prog.records[0x0B24] = _rec("ldi", ["r31", "0x12"])
    prog.records[0x0B26] = _rec("lpm", ["r24", "Z"])
    prog.records[0x0B28] = _rec("ret")
    cls = classify_program(prog)
    assert cls.names.get(0x0A00) == "micros"
    assert cls.names.get(0x0B00) == "pulseIn"
    assert cls.names.get(0x0B20) == "digitalRead"
    assert 0x0B00 in cls.core and 0x0B00 not in cls.user


def test_delay_recognized_core():
    # Ground truth «222»: fn_0x0508 оказалась delay() ядра — цикл ожидания
    # по micros() с декрементом аргумента. Без распознавателя оставалась
    # безымянной функцией и рисковала попасть в пользовательский код.
    prog = _synthetic_program()
    _add_micros_fn(prog)
    prog.functions[0x0C00] = _fn(
        0x0C00, [0x0C00, 0x0C02, 0x0C04, 0x0C06, 0x0C08], callees={0x0A00})
    prog.records[0x0C00] = _rec("call", ["micros"], target="0x0A00")
    prog.records[0x0C02] = _rec("cpi", ["r24", "0xE8"])
    prog.records[0x0C04] = _rec("subi", ["r24", "0x01"])
    prog.records[0x0C06] = _rec("brne", ["0x0C00"], target="0x0C00")
    prog.records[0x0C08] = _rec("ret")
    prog.functions[0x0340].callees.add(0x0C00)
    prog.records[0x0344] = _rec("call", ["delay"], target="0x0C00")
    cls = classify_program(prog)
    assert cls.names.get(0x0C00) == "delay"
    assert 0x0C00 in cls.core and 0x0C00 not in cls.user
    # loop() пользуется millis() в цикле, но корнем не переименовывается
    assert cls.loop_addr == 0x0340 and 0x0340 in cls.user


def test_mega_pin_fragment_cannot_be_setup_loop():
    # Регрессия перегенерации «222» (919 строк, но setup/loop — нет):
    # на Mega таблицы портов адресуются арифметикой (pin − 0xB0/0xF6),
    # ldi-пары базы нет — port_table не разрешался, и фрагменты
    # pinMode/digitalWrite снова назначались setup()/loop().
    # Отсекают: wiring_atomic (lpm/elpm под cli) и отсутствие ret.
    prog = _synthetic_program()
    prog.functions[0x0D00] = _fn(0x0D00, [0x0D00, 0x0D02, 0x0D04, 0x0D06])
    prog.records[0x0D00] = _rec("cli")
    prog.records[0x0D02] = _rec("lpm", ["r24", "Z"])
    prog.records[0x0D04] = _rec("subi", ["r30", "0xB0"])
    prog.records[0x0D06] = _rec("ret")  # ret есть — отсекает wiring_atomic
    prog.functions[0x0D20] = _fn(0x0D20, [0x0D20, 0x0D22, 0x0D24])
    prog.records[0x0D20] = _rec("cli")
    prog.records[0x0D22] = _rec("elpm", ["r24", "Z"])
    prog.records[0x0D24] = _rec("subi", ["r30", "0xF6"])  # без ret
    prog.records[0x0106] = _rec("call", ["pinModeMega"], target="0x0D00")
    prog.records[0x010A] = _rec("call", ["dwMega"], target="0x0D20")
    prog.functions[0x0100].callees = {0x0200, 0x0240, 0x0D00, 0x0D20}
    cls = classify_program(prog)
    assert cls.setup_addr != 0x0D00 and cls.loop_addr != 0x0D20
    assert cls.setup_addr != 0x0D20 and cls.loop_addr != 0x0D00
    assert 0x0D00 not in cls.user and 0x0D20 not in cls.user
    assert 0x0D00 in cls.core and 0x0D20 in cls.core


def test_micros_named_without_lsl_shift():
    # «222»: micros() со сдвигом <<8 через add (не lsl) называлась millis —
    # из-за этого не срабатывали распознаватели delay()/pulseIn().
    prog = _synthetic_program()
    prog.functions[0x0A00] = _fn(
        0x0A00, [0x0A00, 0x0A02, 0x0A04, 0x0A06, 0x0A08])
    prog.records[0x0A00] = _rec("cli")
    prog.records[0x0A02] = _rec("lds", ["r24", "0x0200"])
    prog.records[0x0A04] = _rec("in", ["r25", "0x26"])
    prog.records[0x0A06] = _rec("add", ["r24", "r24"])
    prog.records[0x0A08] = _rec("ret")
    cls = classify_program(prog)
    assert cls.names.get(0x0A00) == "micros"
    assert cls.names.get(0x0600) == "millis"


def test_loop_called_from_elsewhere_not_root():
    # «222» 3-е изд.: loop() назначался в AccelStepper::run (вызывается из
    # пользовательского loop'а и внутри библиотеки), setup() — во
    # float-хелпер либgcc. setup()/loop() вызывает только main() ядра.
    prog = _synthetic_program()
    prog.functions[0x0340].callers = {0x0100, 0x0320}
    cls = classify_program(prog)
    assert cls.loop_addr != 0x0340
    assert cls.main_addr == 0x0100


def test_setup_called_from_elsewhere_not_root():
    prog = _synthetic_program()
    prog.functions[0x0300].callers = {0x0100, 0x0320}
    cls = classify_program(prog)
    assert cls.setup_addr != 0x0300


def test_wiring_atomic_not_named_millis():
    # digitalWrite на Mega (lpm+cli) с ≥2 lds назывался «millis» по
    # lds-счётчику — в телах пользователей появлялись вызовы millis(…).
    from core.analysis.user_code import _FnSignals, _api_name
    sig = _FnSignals(wiring_atomic=True, lds_count=3,
                     mnemonics={"cli", "lds", "sei", "lpm"})
    assert _api_name(0x1000, sig, False, "") is None


def test_pulsein_requires_only_micros_callees():
    # «222» 3-е изд.: pulseIn навесили на setup/loop-фрагменты (wiring_atomic
    # + вызов millis среди прочих callees). Настоящий pulseIn зовёт только
    # micros() — лишняя неименованная крупная callees должна ветировать.
    prog = _synthetic_program()
    _add_micros_fn(prog)
    _flash_table(prog.flash, 0x1200, [0] + _port_data_addrs("PIN")[:7])
    prog.functions[0x0B40] = _fn(
        0x0B40, [0x0B40 + 2 * i for i in range(6)])
    for i in range(6):
        prog.records[0x0B40 + 2 * i] = _rec("nop")
    prog.functions[0x0B00] = _fn(
        0x0B00, [0x0B00, 0x0B02, 0x0B04, 0x0B06, 0x0B08, 0x0B0A],
        callees={0x0A00, 0x0B40})
    prog.records[0x0B00] = _rec("cli")
    prog.records[0x0B02] = _rec("ldi", ["r30", "0x00"])
    prog.records[0x0B04] = _rec("ldi", ["r31", "0x12"])
    prog.records[0x0B06] = _rec("lpm", ["r24", "Z"])
    prog.records[0x0B08] = _rec("call", ["micros"], target="0x0A00")
    prog.records[0x0B0A] = _rec("ret")
    cls = classify_program(prog)
    assert cls.names.get(0x0B00) != "pulseIn"


def test_body_inf_loop_call_then_goto():
    # Тело Arduino-main в транслитерации: L: вызов loop(); goto L;
    # мгновенный `L: goto L` такую форму не ловил — текстовый фолбэк
    # уходил искать «main» в чужие тела («222» 3-е изд.).
    from core.analysis.user_code import _body_inf_loop_index
    lines = ["  (void)fn_0x0200();", "L_0x010A:", "  (void)fn_0x0340();",
             "  goto L_0x010A;"]
    assert _body_inf_loop_index(lines) == 1


def _add_fragment_main(prog):
    """Фрагмент-main у «общего хвоста»: паттерну main соответствует, но
    setup/loop — крошечные осколки с одним вызовом («222», 4-е изд.:
    setup @0x234C, loop @0x235C при настоящем main по соседству)."""
    prog.records[0x0008] = _rec("call", ["sub_0900"], target="0x0900")
    prog.functions[0x0000].addresses.append(0x0008)
    prog.records[0x0900] = _rec("call", ["sub_0940"], target="0x0940")
    prog.records[0x0904] = _rec("call", ["sub_0960"], target="0x0960")
    prog.records[0x0908] = _rec("rjmp", ["0x0904"], target="0x0904")
    prog.functions[0x0900] = _fn(0x0900, [0x0900, 0x0904, 0x0908],
                                 callees={0x0940, 0x0960})
    prog.records[0x0940] = _rec("call", ["pinMode"], target="0x0400")
    prog.records[0x0944] = _rec("nop")
    prog.records[0x0946] = _rec("nop")
    prog.records[0x0948] = _rec("ret")
    prog.functions[0x0940] = _fn(0x0940, [0x0940, 0x0944, 0x0946, 0x0948],
                                 callees={0x0400})
    prog.records[0x0960] = _rec("call", ["digitalWrite"], target="0x0420")
    prog.records[0x0964] = _rec("nop")
    prog.records[0x0966] = _rec("ret")
    prog.functions[0x0960] = _fn(0x0960, [0x0960, 0x0964, 0x0966],
                                 callees={0x0420})
    # Настоящие setup/loop крупнее осколков (как в реальной прошивке).
    for addr in (0x0306, 0x0308):
        prog.records[addr] = _rec("nop")
    prog.functions[0x0300].addresses += [0x0306, 0x0308]
    for addr in (0x0348, 0x034A):
        prog.records[addr] = _rec("nop")
    prog.functions[0x0340].addresses += [0x0348, 0x034A]
    return prog


def test_fragment_main_loses_to_real_main_by_body_size():
    cls = classify_program(_add_fragment_main(_synthetic_program()))
    assert cls.main_addr == 0x0100
    assert cls.setup_addr == 0x0300
    assert cls.loop_addr == 0x0340
    assert not cls.monolithic_main


def test_glued_setup_with_wiring_atomic_and_calls_is_root():
    # Склеенное тело setup() содержит cli+lpm (float-константы в PROGMEM)
    # и вызовы ядра: слабый wiring_atomic не должен делать его «wiring».
    prog = _synthetic_program()
    prog.records[0x0306] = _rec("cli")
    prog.records[0x0308] = _rec("lpm", ["r24", "Z"])
    prog.functions[0x0300].addresses += [0x0306, 0x0308]
    cls = classify_program(prog)
    assert cls.setup_addr == 0x0300
    assert cls.loop_addr == 0x0340
    assert 0x0300 in cls.user
    assert 0x0300 not in cls.core


def test_bodies_detect_prefers_larger_roots():
    prog = _add_fragment_main(_synthetic_program())
    for rec in prog.records.values():
        rec["target"] = None
        rec.pop("successors", None)
        rec["operands"] = [op if not op.startswith("0x") else "0x0000"
                           for op in rec["operands"]]
    filler = "\n".join("    // шаг логики" for _ in range(6))
    bodies = {
        0x0000: "static void fn_0x0000(void)\n{\n  fn_0x0900();\n  fn_0x0100();\n}\n",
        0x0900: ("static void fn_0x0900(void)\n{\n  fn_0x0940();\n"
                 "  for (;;) {\n    fn_0x0960();\n  }\n}\n"),
        0x0940: "static void fn_0x0940(void)\n{\n  fn_0x0400(13, 1);\n}\n",
        0x0960: "static void fn_0x0960(void)\n{\n  fn_0x0420(13, 1);\n}\n",
        0x0100: ("static void fn_0x0100(void)\n{\n  fn_0x0200();\n  fn_0x0300();\n"
                 "  for (;;) {\n    fn_0x0340();\n  }\n}\n"),
        0x0300: "static void fn_0x0300(void)\n{\n" + filler + "\n  fn_0x0400(13, 1);\n}\n",
        0x0340: "static void fn_0x0340(void)\n{\n" + filler + "\n  fn_0x0420(13, 1);\n}\n",
    }
    cls = classify_program(prog, bodies=bodies)
    assert cls.main_addr == 0x0100
    assert cls.setup_addr == 0x0300
    assert cls.loop_addr == 0x0340


def test_translit_elpm_becomes_pgm_read_byte():
    # elpm в транслитерации — настоящий pgm_read_byte по Z (RAMPZ:r31:r30),
    # а не комментарий с ассемблерной записью инструкции.
    from core.analysis.arduino_semantic import _transliterate_function

    prog = _synthetic_program()
    prog.records[0x0320] = _rec("elpm", ["r0", "Z+"])
    prog.records[0x0322] = _rec("ret")
    prog.functions[0x0320].callees = set()
    ctx = {"fn_names": {e: f"fn_0x{e:04X}" for e in prog.functions},
           "param_regs": {}, "widths": {}, "defines": set(),
           "uses_stack": False, "idioms": [], "f_cpu": 16_000_000}
    block = _transliterate_function(prog, 0x0320, "fn_0x0320", ctx)
    text = "\n".join(block)
    assert "pgm_read_byte" in text
    assert "RAMPZ << 16" in text
    assert "elpm r0" not in text
