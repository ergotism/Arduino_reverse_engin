"""Native C++ lifter (план §8, PR-3): ir_native_cpp v1.

Проверяются: классификация native_ok/native_partial/fallback_ir (гейты §8.3:
ISR, reset, рекурсия, косвенные вызовы, указатели, timed-регистры, непокрытые
инструкции), доказуемые условия ветвлений по образцу cp/cpi/tst, вызовы,
push/pop-стек, статичная SRAM, именованные SFR, компилируемость (host g++),
интеграция с emitter/evidence. Стабы программ — как в волнах API.
"""
import shutil
import subprocess
from pathlib import Path
from types import SimpleNamespace

import pytest

from core.analysis.arduino_emitter import emit_sketch
from core.analysis.arduino_evidence import EvidenceBundle, build_evidence
from core.analysis.avr_hardware_defs import get_hardware_defs
from core.analysis.ir_native_cpp import (
    STATUS_FALLBACK, STATUS_OK, STATUS_PARTIAL, lift_program,
)
from core.analysis.ir_program import build_ir_program


def _stub(specs, mcu="atmega328p", f_cpu=16_000_000, reset_address=0):
    records: dict[int, dict] = {}
    functions: dict[int, SimpleNamespace] = {}
    for entry, seq in specs:
        addresses = []
        for i, (mnemonic, operands) in enumerate(seq):
            addr = entry + 2 * i
            addresses.append(addr)
            records[addr] = {"address": f"0x{addr:04X}", "mnemonic": mnemonic,
                             "operands": operands, "size_bytes": 2, "successors": []}
        functions[entry] = SimpleNamespace(
            entry=entry, name=f"sub_{entry:04X}", addresses=addresses,
            is_reset=False, is_isr=False, callees=set(), callers=set(),
            indirect={}, tail_calls={})
    return SimpleNamespace(mcu_type=mcu, f_cpu=f_cpu, reset_address=reset_address,
                           functions=functions, vectors=[], records=records,
                           flash={}, problems=[], indirect_targets={})


def _sfr_addr(name, space):
    defs = get_hardware_defs("atmega328p")
    table = defs.io_regs if space == "io" else defs.mem_regs
    addr = next(int(a) for a, info in table.items() if info.name == name)
    return f"0x{addr:04X}"


def _statuses(result):
    return {s["entry"]: s for s in result.statuses}


SIMPLE_SEQ = [  # 0x0100..0x010E, цель brlo — ret по 0x010E
    ("ldi", ["r24", "0x05"]), ("mov", ["r22", "r24"]), ("add", ["r22", "r24"]),
    ("subi", ["r22", "0x03"]), ("cpi", ["r22", "0x07"]), ("brlo", ["0x010E"]),
    ("ldi", ["r22", "0xFF"]), ("ret", []),
]


def test_simple_function_lifts_ok_with_proven_branch():
    # brlo на ret через одно тело — структурируется в if-skip (замкнутый регион)
    prog = _stub([(0x0100, SIMPLE_SEQ)])
    result = lift_program(prog)
    assert _statuses(result)["0x0100"]["status"] == STATUS_OK
    assert "v_0x0100_r24 = 0x05;" in result.code
    assert "v_0x0104_r22 = (uint8_t)(v_0x0102_r22 + v_0x0100_r24);" in result.code
    assert "if (!(v_0x0106_r22 < 0x07)) {" in result.code
    assert "v_0x010C_r22 = 0xFF;" in result.code
    assert "goto L_0x010E" not in result.code
    # r24 записан (ldi) на всех путях к ret → доказанный возврат uint8_t
    assert "static uint8_t fn_0x0100(void)" in result.code
    assert "return v_0x0100_r24;" in result.code


DO_WHILE_SEQ = [  # тело с 0x0102, обратный brlo на 0x0102
    ("ldi", ["r24", "0x00"]), ("inc", ["r24"]), ("cpi", ["r24", "0x0A"]),
    ("brlo", ["0x0102"]), ("ret", []),
]

WHILE_SEQ = [  # заголовок 0x0102: cpi/brge-exit, тело inc, rjmp назад
    ("ldi", ["r24", "0x00"]), ("cpi", ["r24", "0x0A"]), ("brge", ["0x010A"]),
    ("inc", ["r24"]), ("rjmp", ["0x0102"]), ("ret", []),
]

IF_ELSE_SEQ = [  # cpi/breq -> else(0x0108); then: mov; rjmp join(0x010A); else: clr; join: ret
    ("cpi", ["r24", "0x00"]), ("breq", ["0x0108"]), ("mov", ["r22", "r24"]),
    ("rjmp", ["0x010A"]), ("clr", ["r22"]), ("ret", []),
]


def test_do_while_structured():
    prog = _stub([(0x0100, DO_WHILE_SEQ)])
    result = lift_program(prog)
    assert _statuses(result)["0x0100"]["status"] == STATUS_OK
    assert "do {" in result.code
    assert "} while (v_0x0102_r24 < 0x0A);" in result.code
    assert "goto L_0x0102" not in result.code
    # заголовок — join: копия с преамбулы, тело читает join, копия на обратном ребре
    assert "j_0x0102_r24 = v_0x0100_r24;" in result.code
    assert "v_0x0102_r24 = (uint8_t)(j_0x0102_r24 + 1);" in result.code
    assert "j_0x0102_r24 = v_0x0102_r24;" in result.code


def test_while_structured():
    prog = _stub([(0x0100, WHILE_SEQ)])
    result = lift_program(prog)
    assert _statuses(result)["0x0100"]["status"] == STATUS_OK
    # brge после cpi — знаковый >= (N==V), не беззнаковый; заголовок — join
    assert "while (!((int8_t)j_0x0102_r24 >= (int8_t)0x0A)) {" in result.code
    assert "goto L_0x0102" not in result.code
    assert "goto L_0x010A" not in result.code  # выход поглощён условием while
    assert "j_0x0102_r24 = v_0x0100_r24;" in result.code   # вход в цикл
    assert "j_0x0102_r24 = v_0x0106_r24;" in result.code   # обратное ребро в конце тела
    assert "return j_0x0102_r24;" in result.code           # выход читает join


def test_if_else_structured():
    prog = _stub([(0x0100, IF_ELSE_SEQ)])
    result = lift_program(prog)
    assert _statuses(result)["0x0100"]["status"] == STATUS_OK
    assert "if (in_r24 == 0x00) {" in result.code
    assert "} else {" in result.code
    assert "v_0x0108_r22 = 0x00;" in result.code  # clr в taken-рукаве (C++ then)


def test_infinite_loop_structured():
    prog = _stub([(0x0100, [
        ("inc", ["r24"]), ("rjmp", ["0x0100"]),
    ])])
    result = lift_program(prog)
    assert "for (;;) {" in result.code
    assert _statuses(result)["0x0100"]["status"] == STATUS_OK
    # петля на вход: join в блоке 0, входная копия и копия на обратном ребре
    assert "j_0x0100_r24 = in_r24;" in result.code
    assert "v_0x0100_r24 = (uint8_t)(j_0x0100_r24 + 1);" in result.code
    assert "j_0x0100_r24 = v_0x0100_r24;" in result.code


def test_unclosed_region_falls_back_to_goto():
    # Ветвление из тела цикла наружу (на ret) — регион не замкнут: остаётся goto
    prog = _stub([(0x0100, [
        ("inc", ["r24"]),                                   # 0x100
        ("cpi", ["r24", "0x0A"]),                           # 0x102
        ("breq", ["0x10A"]),                                # 0x104 выход в тело
        ("brlo", ["0x0100"]),                               # 0x106 обратный
        ("ret", []),                                        # 0x108
        ("clr", ["r24"]),                                   # 0x10A
        ("ret", []),                                        # 0x10C
    ])])
    result = lift_program(prog)
    assert "do {" not in result.code
    assert "goto L_0x010A;" in result.code


def test_lift_is_deterministic():
    prog = _stub([(0x0100, SIMPLE_SEQ)])
    assert lift_program(prog).code == lift_program(prog).code


def test_direct_and_tail_calls_lift():
    prog = _stub([
        (0x0100, [("rcall", ["0x0200"]), ("ret", [])]),
        (0x0200, [("ldi", ["r24", "0x01"]), ("jmp", ["0x0300"])]),
        (0x0300, [("ret", [])]),
    ])
    result = lift_program(prog)
    code = result.code
    assert "fn_0x0200();" in code
    assert "fn_0x0300();" in code
    assert all(s["status"] == STATUS_OK for s in result.statuses)


def test_fallback_gates():
    wdtcsr = _sfr_addr("WDTCSR", "mem")
    prog = _stub([
        (0x0000, [("ret", [])]),                                   # reset-вектор
        (0x0100, [("icall", []), ("ret", [])]),                    # косвенный вызов
        (0x0200, [("rcall", ["0x0200"]), ("ret", [])]),            # рекурсия
        (0x0300, [("ld", ["r24", "Z+"]), ("ret", [])]),            # указатель
        (0x0400, [("sts", [wdtcsr, "r24"]), ("ret", [])]),         # timed-регистр
        (0x0500, [("reti", [])]),                                  # ISR (флаг ниже)
        (0x0600, [("frobnicate", ["r24"]), ("ret", [])]),          # непокрытая
    ])
    prog.functions[0x0500].is_isr = True
    result = lift_program(prog)
    by_entry = _statuses(result)
    assert by_entry["0x0000"]["status"] == STATUS_FALLBACK
    assert "reset" in by_entry["0x0000"]["reason"]
    assert "косвенный" in by_entry["0x0100"]["reason"]
    assert "рекурсия" in by_entry["0x0200"]["reason"]
    assert "указателю" in by_entry["0x0300"]["reason"]
    assert "timed" in by_entry["0x0400"]["reason"]
    assert "ISR" in by_entry["0x0500"]["reason"]
    assert "непокрытая" in by_entry["0x0600"]["reason"]
    # fallback-тела не эмитятся функциями — только комментарии
    assert "static void fn_0x0100(void);" not in result.code
    assert "fallback_ir — косвенный" in result.code


def test_partial_for_unlifted_insns_and_unproven_branch():
    # lpm теперь лифтится (pgm_read_byte по Z, return-width 1); partial —
    # только из-за недоказанного условия brlo без образца cp/cpi/tst.
    prog = _stub([(0x0100, [
        ("ldi", ["r30", "0x00"]), ("ldi", ["r31", "0x00"]),
        ("lpm", ["r24", "Z"]), ("brlo", ["0x0108"]), ("ret", []),
    ])])
    result = lift_program(prog)
    assert _statuses(result)["0x0100"]["status"] == STATUS_PARTIAL
    assert _statuses(result)["0x0100"]["return_width"] == 1
    assert "pgm_read_byte" in result.code
    assert "TODO(native): lpm" not in result.code
    assert "TODO(native): brlo" in result.code
    assert "static uint8_t fn_0x0100(void)" in result.code  # тело есть, compilable-форма


TIMER_FIXTURE = Path(__file__).parent / "fixtures" / "ir_timer_table.asm"


def test_real_fixture_internal_labels_resolve_to_loops():
    # Регрессия: операнды листинга — символические loc_XXXX; без record[target]
    # CFG лифтера терял внутрифункциональные ветви, и циклы main() вашей
    # прошивки превращались в линейный fallthrough с TODO «цель вне функции».
    prog = build_ir_program(TIMER_FIXTURE.read_text(encoding="utf-8"),
                            mcu_type="atmega328p", f_cpu=16_000_000)
    result = lift_program(prog)
    statuses = _statuses(result)
    assert statuses["0x00B6"]["status"] == STATUS_OK  # pick(): lpm + return
    assert statuses["0x00C4"]["status"] == STATUS_OK  # main: циклы + PORTB
    assert "TODO(native)" not in result.code
    assert "for (;;)" in result.code
    assert "} while (" in result.code and "< 0x0A" in result.code
    assert "PORTB = " in result.code


def test_branch_pattern_invalidated_by_operand_rewrite():
    # cpi r22,7; mov r22,r24; brlo — образец сброшен перезаписью r22
    prog = _stub([(0x0100, [
        ("cpi", ["r22", "0x07"]), ("mov", ["r22", "r24"]),
        ("brlo", ["0x0108"]), ("ret", []),
    ])])
    result = lift_program(prog)
    assert "if (r22 < 0x07)" not in result.code
    assert _statuses(result)["0x0100"]["status"] == STATUS_PARTIAL


def test_push_pop_stack_and_static_sram_globals():
    prog = _stub([(0x0100, [
        ("ldi", ["r24", "0x41"]), ("push", ["r24"]), ("lds", ["r24", "0x0100"]),
        ("sts", ["0x0101", "r24"]), ("pop", ["r22"]), ("ret", []),
    ])])
    result = lift_program(prog)
    assert _statuses(result)["0x0100"]["status"] == STATUS_OK
    assert "__native_push(v_0x0100_r24);" in result.code
    assert "v_0x0108_r22 = __native_pop();" in result.code
    assert "static uint8_t __sram_0x0100;" in result.code
    assert "__sram_0x0101 = v_0x0104_r24;" in result.code


def test_named_sfr_io_assignment():
    portb = _sfr_addr("PORTB", "io")
    prog = _stub([(0x0100, [
        ("out", [portb, "r24"]), ("in", ["r24", portb]), ("ret", []),
    ])])
    result = lift_program(prog)
    assert "PORTB = in_r24;" in result.code
    assert "v_0x0102_r24 = PORTB;" in result.code
    assert _statuses(result)["0x0100"]["status"] == STATUS_OK


@pytest.mark.skipif(shutil.which("g++") is None, reason="нет host g++")
def test_lifted_code_compiles_on_host(tmp_path):
    prog = _stub([(0x0100, SIMPLE_SEQ)])
    code = lift_program(prog).code + "\nint main(void) { return 0; }\n"
    src = tmp_path / "lifted.cpp"
    src.write_text(code, encoding="utf-8")
    proc = subprocess.run(["g++", "-std=c++17", "-fsyntax-only", str(src)],
                          capture_output=True, text=True, timeout=120)
    assert proc.returncode == 0, proc.stderr


def test_emitter_integration_and_evidence_roundtrip():
    prog = _stub([(0x0100, SIMPLE_SEQ)])
    evidence = build_evidence(prog, "", mcu_type="atmega328p", f_cpu=16_000_000)
    result = emit_sketch(evidence, project_name="demo", program=prog)
    assert "static uint8_t fn_0x0100(void)" in result.native_code
    assert evidence.native_status
    assert evidence.native_status[0]["status"] == STATUS_OK
    assert evidence.native_status[0]["return_width"] == 1
    restored = EvidenceBundle.from_dict(evidence.to_dict())
    assert restored.native_status == evidence.native_status


def test_emitter_loop_listing_annotated_with_native_statuses():
    # loop(): список функций аннотируется native-статусами; __bad_interrupt исключён
    prog = _stub([(0x0100, SIMPLE_SEQ)])
    evidence = build_evidence(prog, "", mcu_type="atmega328p", f_cpu=16_000_000)
    evidence.user_functions = [
        {"address": "0x0100", "name": "sub_0100", "cluster": "user"},
        {"address": "0x0340", "name": "__bad_interrupt", "cluster": "user"},
    ]
    result = emit_sketch(evidence, project_name="demo", program=prog,
                         wrap_without_core=True)
    assert result.ino_code is not None
    assert "//   0x0100 sub_0100 — native_ok (native.cpp)" in result.ino_code
    assert "__bad_interrupt" not in result.ino_code


def test_emitter_without_program_unchanged():
    prog = _stub([(0x0100, SIMPLE_SEQ)])
    evidence = build_evidence(prog, "", mcu_type="atmega328p", f_cpu=16_000_000)
    result = emit_sketch(evidence, project_name="demo")
    assert "static void fn_0x0100(void)" not in result.native_code
    assert evidence.native_status == []


def test_return_widths_two_and_four_bytes():
    prog = _stub([
        (0x0100, [("ldi", ["r24", "0x00"]), ("ldi", ["r25", "0x01"]), ("ret", [])]),
        (0x0200, [("ldi", ["r24", "0x40"]), ("ldi", ["r25", "0x42"]),
                  ("ldi", ["r22", "0x0F"]), ("ldi", ["r23", "0x00"]), ("ret", [])]),
    ])
    result = lift_program(prog)
    by_entry = _statuses(result)
    assert by_entry["0x0100"]["return_width"] == 2
    assert "static uint16_t fn_0x0100(void)" in result.code
    assert "return (uint16_t)((v_0x0102_r25 << 8) | v_0x0100_r24);" in result.code
    assert by_entry["0x0200"]["return_width"] == 4
    assert "static uint32_t fn_0x0200(void)" in result.code
    assert "((uint32_t)v_0x0206_r23 << 24)" in result.code


def test_mixed_rets_mean_void_return():
    # ret достижим и без записи r24 (ветка breq) — возврат не доказан
    prog = _stub([(0x0300, [
        ("cpi", ["r24", "0x00"]), ("breq", ["0x0306"]),
        ("ldi", ["r24", "0x01"]), ("ret", []),
    ])])
    result = lift_program(prog)
    assert _statuses(result)["0x0300"]["return_width"] == 0
    assert "static void fn_0x0300(void)" in result.code
    assert "return r24;" not in result.code


def test_entry_arg_read_is_defined():
    prog = _stub([(0x0100, [("inc", ["r24"]), ("ret", [])])])
    result = lift_program(prog)
    assert _statuses(result)["0x0100"]["status"] == STATUS_OK
    assert _statuses(result)["0x0100"]["return_width"] == 1


def test_caller_saved_clobber_after_call_is_todo():
    prog = _stub([
        (0x0100, [("ldi", ["r24", "0x05"]), ("rcall", ["0x0200"]),
                  ("add", ["r22", "r24"]), ("ret", [])]),
        (0x0200, [("ret", [])]),
    ])
    result = lift_program(prog)
    assert _statuses(result)["0x0100"]["status"] == STATUS_PARTIAL
    assert "TODO(native): add r22, r24" in result.code
    assert _statuses(result)["0x0200"]["status"] == STATUS_OK


def test_never_written_register_read_is_todo():
    prog = _stub([(0x0100, [("add", ["r22", "r26"]), ("ret", [])])])
    result = lift_program(prog)
    assert _statuses(result)["0x0100"]["status"] == STATUS_PARTIAL
    assert "TODO(native): add r22, r26" in result.code


def test_call_receives_two_byte_return():
    prog = _stub([
        (0x0100, [("rcall", ["0x0200"]), ("ret", [])]),
        (0x0200, [("ldi", ["r24", "0x00"]), ("ldi", ["r25", "0x01"]), ("ret", [])]),
    ])
    result = lift_program(prog)
    assert "{ uint16_t _t = fn_0x0200();" in result.code
    assert "v_0x0100_r25 = (uint8_t)(_t >> 8); v_0x0100_r24 = (uint8_t)_t;" in result.code


def test_tail_call_truncates_wider_return():
    # ret достижим только через breq — r24 записан на всех путях; хвост — jmp
    prog = _stub([
        (0x0100, [("ldi", ["r24", "0x07"]), ("cpi", ["r24", "0x07"]),
                  ("breq", ["0x010A"]), ("jmp", ["0x0200"]),
                  ("nop", []), ("ret", [])]),
        (0x0200, [("ldi", ["r24", "0x00"]), ("ldi", ["r25", "0x01"]), ("ret", [])]),
    ])
    result = lift_program(prog)
    assert _statuses(result)["0x0100"]["return_width"] == 1
    assert "return (uint8_t)fn_0x0200();" in result.code


MEGA_FIXTURE = Path(__file__).parent / "fixtures" / "ir_mega_switch.asm"


def test_covered_ijmp_switch_body_lifts_dispatch_todo():
    # 0x100 ldi; 0x102 ijmp -> ветви 0x104 (clr) и 0x108 (ser), join 0x10A ret
    prog = _stub([(0x0100, [
        ("ldi", ["r24", "0x00"]), ("ijmp", []), ("clr", ["r22"]),
        ("rjmp", ["0x010A"]), ("ser", ["r22"]), ("ret", []),
    ])])
    prog.tables = SimpleNamespace(
        sites={0x0100: (0x0102, [0x0104, 0x0108])}, calls={}, entries={},
        unresolved={}, words={}, covered_jumps=lambda: {0x0102})
    result = lift_program(prog)
    assert _statuses(result)["0x0100"]["status"] == STATUS_PARTIAL
    assert "TODO(native): ijmp" in result.code
    assert "switch по таблице переходов: 2 ветвей (L_0x0104, L_0x0108)" in result.code
    assert "L_0x0104:" in result.code and "L_0x0108:" in result.code


def test_uncovered_ijmp_stays_fallback():
    prog = _stub([(0x0100, [("ijmp", []), ("ret", [])])])
    result = lift_program(prog)
    assert _statuses(result)["0x0100"]["status"] == STATUS_FALLBACK
    assert "косвенный" in _statuses(result)["0x0100"]["reason"]


def test_mega_switch_fixture_helper_not_fallback():
    prog = build_ir_program(MEGA_FIXTURE.read_text(encoding="utf-8"),
                            mcu_type="atmega2560", f_cpu=16_000_000)
    result = lift_program(prog)
    by_entry = _statuses(result)
    helper = by_entry["0x01CC"]  # __tablejump2__-хелпер с eijmp по 0x01DA
    assert helper["status"] != STATUS_FALLBACK
    assert "TODO(native): eijmp" in result.code
    assert "switch по таблице переходов" in result.code


def test_empty_program_lifts_to_header_only():
    result = lift_program(_stub([]))
    assert result.statuses == []
    assert "функций нет" in result.code


# --- именованные живые интервалы ---

# Цикл с break: регион незамкнут -> goto-режим и версии вместо rN.
GOTO_LOOP_SEQ = [
    ("ldi", ["r24", "0x00"]),    # 0x100
    ("inc", ["r24"]),            # 0x102 — заголовок цикла (join)
    ("cpi", ["r24", "0x0A"]),    # 0x104
    ("breq", ["0x10C"]),         # 0x106 — break наружу (регион не замкнут)
    ("brlo", ["0x0102"]),        # 0x108 — обратное ребро
    ("ret", []),                 # 0x10A
    ("clr", ["r24"]),            # 0x10C
    ("ret", []),                 # 0x10E
]


def test_goto_mode_named_live_ranges_and_join():
    prog = _stub([(0x0100, GOTO_LOOP_SEQ)])
    result = lift_program(prog)
    code = result.code
    assert _statuses(result)["0x0100"]["status"] == STATUS_OK
    assert _statuses(result)["0x0100"]["return_width"] == 1
    # rN-модели нет: версии от инструкций-определений и join на заголовке
    assert "uint8_t r24 = 0;" not in code
    assert "uint8_t v_0x0100_r24 = 0;" in code
    assert "uint8_t v_0x0102_r24 = 0;" in code
    assert "uint8_t j_0x0102_r24 = 0;" in code
    assert "v_0x0100_r24 = 0x00;" in code
    assert "v_0x0102_r24 = (uint8_t)(j_0x0102_r24 + 1);" in code
    # fallthrough-копия с преамбулы и копия на обратном ребре
    assert "j_0x0102_r24 = v_0x0100_r24;" in code
    assert "j_0x0102_r24 = v_0x0102_r24;" in code
    assert "if (v_0x0102_r24 < 0x0A) {" in code
    # возврат читает действующую версию на каждом ret
    assert "return v_0x0102_r24;" in code
    assert "return v_0x010C_r24;" in code
    # переименование детерминировано
    assert lift_program(prog).code == result.code


def test_goto_mode_entry_arg_join_and_copy():
    # петля на вход: join в блоке 0, ABI-аргумент приходит через in_r24
    prog = _stub([(0x0100, [
        ("inc", ["r24"]), ("cpi", ["r24", "0x0A"]), ("breq", ["0x010A"]),
        ("brlo", ["0x0100"]), ("ret", []), ("ret", []),
    ])])
    result = lift_program(prog)
    code = result.code
    assert "uint8_t in_r24 = 0;" in code
    assert "j_0x0100_r24 = in_r24;" in code  # копия входа — первой в теле
    assert "v_0x0100_r24 = (uint8_t)(j_0x0100_r24 + 1);" in code
    assert "j_0x0100_r24 = v_0x0100_r24;" in code  # обратное ребро
    assert _statuses(result)["0x0100"]["return_width"] == 1


def test_goto_mode_diamond_join_copies():
    # Два выхода в общий блок с разными версиями r24 -> join на стыке,
    # копии на обоих взятых рёбрах (условном и безусловном).
    prog = _stub([(0x0100, [
        ("ldi", ["r24", "0x00"]),    # 0x100
        ("inc", ["r24"]),            # 0x102
        ("cpi", ["r24", "0x0A"]),    # 0x104
        ("breq", ["0x010E"]),        # 0x106 -> join-блок (версия inc)
        ("brlo", ["0x0102"]),        # 0x108
        ("ldi", ["r24", "0x07"]),    # 0x10A (версия ldi)
        ("rjmp", ["0x010E"]),        # 0x10C -> join-блок
        ("mov", ["r22", "r24"]),     # 0x10E join-блок
        ("ret", []),                 # 0x110
    ])])
    result = lift_program(prog)
    code = result.code
    assert "uint8_t j_0x010E_r24 = 0;" in code
    assert "j_0x010E_r24 = v_0x0102_r24;" in code   # ребро breq
    assert "j_0x010E_r24 = v_0x010A_r24;" in code   # ребро rjmp
    assert "v_0x010E_r22 = j_0x010E_r24;" in code   # чтение join-переменной
    assert "return j_0x010E_r24;" in code
    assert _statuses(result)["0x0100"]["return_width"] == 1


def test_goto_mode_call_capture_defines_version():
    prog = _stub([
        (0x0100, [
            ("ldi", ["r24", "0x00"]),    # 0x100
            ("rcall", ["0x0200"]),       # 0x102 — capture пишет версию r24
            ("ldi", ["r24", "0x00"]),    # 0x104
            ("cpi", ["r24", "0x0A"]),    # 0x106
            ("breq", ["0x010E"]),        # 0x108 — break (goto-режим)
            ("brlo", ["0x0102"]),        # 0x10A
            ("ret", []),                 # 0x10C
            ("ret", []),                 # 0x10E
        ]),
        (0x0200, [("ldi", ["r24", "0x01"]), ("ret", [])]),
    ])
    result = lift_program(prog)
    assert "v_0x0102_r24 = fn_0x0200();" in result.code
    # r24 перезаписывается до чтений — join на заголовке не нужна (liveness)
    assert "uint8_t j_0x0102_r24" not in result.code
    assert "if (v_0x0104_r24 == 0x0A) goto L_0x010E;" in result.code
    assert _statuses(result)["0x0100"]["return_width"] == 1


def test_structured_functions_use_named_versions():
    # Структурированные тела — на именованных версиях, как и goto-режим:
    # rN-объявлений больше нет нигде.
    prog = _stub([(0x0100, SIMPLE_SEQ)])
    result = lift_program(prog)
    assert "uint8_t r24 = 0;" not in result.code
    assert "uint8_t v_0x0100_r24 = 0;" in result.code


def test_structured_if_skip_join_uses_else_copies():
    # if-skip: версии r24 на taken- и fallthrough-путях разные -> join на
    # стыке; taken-копии — в else-рукаве, fallthrough-копии — в конце тела.
    prog = _stub([(0x0100, [
        ("ldi", ["r24", "0x01"]),    # 0x100
        ("cpi", ["r24", "0x01"]),    # 0x102
        ("breq", ["0x010A"]),        # 0x104 -> join
        ("ldi", ["r24", "0x02"]),    # 0x106
        ("nop", []),                 # 0x108
        ("inc", ["r24"]),            # 0x10A join-блок
        ("ret", []),                 # 0x10C
    ])])
    result = lift_program(prog)
    code = result.code
    assert _statuses(result)["0x0100"]["status"] == STATUS_OK
    assert "uint8_t j_0x010A_r24 = 0;" in code
    assert "j_0x010A_r24 = v_0x0106_r24;" in code   # конец тела (fallthrough)
    assert "j_0x010A_r24 = v_0x0100_r24;" in code   # taken-путь (else-рукав)
    assert "} else {" in code
    assert "v_0x010A_r24 = (uint8_t)(j_0x010A_r24 + 1);" in code
    assert "return v_0x010A_r24;" in code
    assert _statuses(result)["0x0100"]["return_width"] == 1


def test_structured_if_else_join_copies():
    # if-else: join r22 на стыке рукавов — копии в конце обоих рукавов.
    prog = _stub([(0x0100, [
        ("cpi", ["r24", "0x00"]),    # 0x100
        ("breq", ["0x0108"]),        # 0x102 -> taken-рукав (clr)
        ("ldi", ["r22", "0x01"]),    # 0x104 fallthrough-рукав
        ("rjmp", ["0x010A"]),        # 0x106 -> join
        ("clr", ["r22"]),            # 0x108 taken-рукав, fallthrough в join
        ("mov", ["r24", "r22"]),     # 0x10A join-блок
        ("ret", []),                 # 0x10C
    ])])
    result = lift_program(prog)
    code = result.code
    assert _statuses(result)["0x0100"]["status"] == STATUS_OK
    assert "uint8_t j_0x010A_r22 = 0;" in code
    assert "j_0x010A_r22 = v_0x0108_r22;" in code   # конец taken-рукава
    assert "j_0x010A_r22 = v_0x0104_r22;" in code   # конец fallthrough-рукава
    assert "v_0x010A_r24 = j_0x010A_r22;" in code
    assert "return v_0x010A_r24;" in code
    assert _statuses(result)["0x0100"]["return_width"] == 1


# --- переносные инструкции: флаг C версионируемой переменной ---

def test_carry_chain_add_adc_sbc():
    # 16-битное сложение: add ставит C, adc потребляет; sbc — borrow-цепочка
    prog = _stub([(0x0100, [
        ("ldi", ["r24", "0xFF"]), ("ldi", ["r22", "0x01"]), ("add", ["r24", "r22"]),
        ("ldi", ["r25", "0x00"]), ("adc", ["r25", "r1"]), ("ret", []),
    ])])
    result = lift_program(prog)
    code = result.code
    assert _statuses(result)["0x0100"]["status"] == STATUS_OK
    assert "v_0x0104_C = (uint8_t)(((uint16_t)v_0x0100_r24 + v_0x0102_r22) > 0xFF);" in code
    assert "v_0x0108_r25 = (uint8_t)(v_0x0106_r25 + in_r1 + v_0x0104_C);" in code
    assert _statuses(result)["0x0100"]["return_width"] == 2

    prog = _stub([(0x0100, [
        ("ldi", ["r24", "0x00"]), ("ldi", ["r22", "0x01"]), ("sub", ["r24", "r22"]),
        ("ldi", ["r25", "0x00"]), ("sbc", ["r25", "r1"]), ("ret", []),
    ])])
    result = lift_program(prog)
    code = result.code
    assert "v_0x0104_C = (uint8_t)(v_0x0100_r24 < v_0x0102_r22);" in code
    assert "v_0x0108_r25 = (uint8_t)(v_0x0106_r25 - in_r1 - v_0x0104_C);" in code


def test_carry_sbci_chain_from_subi():
    prog = _stub([(0x0100, [
        ("ldi", ["r24", "0x00"]), ("ldi", ["r25", "0x01"]), ("subi", ["r24", "0x01"]),
        ("sbci", ["r25", "0x00"]), ("ret", []),
    ])])
    result = lift_program(prog)
    code = result.code
    assert _statuses(result)["0x0100"]["status"] == STATUS_OK
    assert "v_0x0104_C = (uint8_t)(v_0x0100_r24 < 0x01);" in code
    assert "v_0x0106_r25 = (uint8_t)(v_0x0102_r25 - 0x00 - v_0x0104_C);" in code


def test_carry_undefined_at_entry_is_todo():
    # C на входе не определён (флаги вызывающим не задаются) — adc не лифтится
    prog = _stub([(0x0100, [
        ("ldi", ["r24", "0x01"]), ("adc", ["r24", "r1"]), ("ret", []),
    ])])
    result = lift_program(prog)
    assert _statuses(result)["0x0100"]["status"] == STATUS_PARTIAL
    assert "TODO(native): adc r24, r1" in result.code


def test_carry_clobbered_by_call_is_todo():
    prog = _stub([
        (0x0100, [
            ("ldi", ["r24", "0x01"]), ("add", ["r24", "r24"]),
            ("rcall", ["0x0200"]), ("adc", ["r24", "r1"]), ("ret", []),
        ]),
        (0x0200, [("ret", [])]),
    ])
    result = lift_program(prog)
    assert "TODO(native): adc r24, r1" in result.code
    assert _statuses(result)["0x0100"]["status"] == STATUS_PARTIAL


def test_carry_dead_definition_not_emitted():
    # add без потребителя C: строка C не эмитится (гейт read_vids)
    prog = _stub([(0x0100, [
        ("ldi", ["r24", "0x01"]), ("add", ["r24", "r24"]), ("ret", []),
    ])])
    result = lift_program(prog)
    assert "_C = " not in result.code
    assert "v_0x0102_r24 = (uint8_t)(v_0x0100_r24 + v_0x0100_r24);" in result.code


def test_carry_rol_through_loop_join():
    # sec задаёт C; в цикле C идёт через join заголовка (две копии)
    prog = _stub([(0x0100, [
        ("ldi", ["r24", "0x81"]), ("sec", []), ("rol", ["r24"]),
        ("cpi", ["r24", "0x0A"]), ("brlo", ["0x0104"]), ("ret", []),
    ])])
    result = lift_program(prog)
    code = result.code
    assert _statuses(result)["0x0100"]["status"] == STATUS_OK
    assert "v_0x0102_C = 1;" in code
    assert "j_0x0104_C = v_0x0102_C;" in code          # вход в цикл
    assert "v_0x0104_r24 = (uint8_t)((j_0x0104_r24 << 1) | j_0x0104_C);" in code
    assert "j_0x0104_C = v_0x0106_C;" in code          # обратное ребро (C от cpi)
    assert "v_0x0106_C = (uint8_t)(v_0x0104_r24 < 0x0A);" in code


def test_carry_mul_kills_c():
    # mul не моделирует C — следующий adc недоказан
    prog = _stub([(0x0100, [
        ("ldi", ["r24", "0x02"]), ("mul", ["r24", "r24"]), ("adc", ["r24", "r1"]),
        ("ret", []),
    ])])
    result = lift_program(prog)
    assert "TODO(native): adc r24, r1" in result.code
    assert _statuses(result)["0x0100"]["status"] == STATUS_PARTIAL


# --- switch: доказанная диспетчеризация по таблице переходов ---

def _with_tables(prog, ordered, sites=None, covered=None, entries=None):
    from types import SimpleNamespace

    flat = sorted({a for v in ordered.values() for a in v})
    prog.tables = SimpleNamespace(
        sites=sites if sites is not None else {a: (a, flat) for a in ordered},
        calls={}, entries=entries or {},
        unresolved={}, words={}, ordered=dict(ordered),
        covered_jumps=lambda: covered if covered is not None else set(ordered))
    return prog


def test_switch_dispatch_brsh_form():
    prog = _with_tables(_stub([(0x0100, [
        ("cpi", ["r24", "0x03"]), ("brsh", ["0x0118"]), ("movw", ["r30", "r24"]),
        ("lsl", ["r30"]), ("ijmp", []), ("clr", ["r22"]), ("rjmp", ["0x0116"]),
        ("ser", ["r22"]), ("rjmp", ["0x0116"]), ("ldi", ["r22", "0x05"]),
        ("rjmp", ["0x0116"]), ("ret", []), ("ldi", ["r24", "0xFF"]), ("ret", []),
    ])]), {0x0108: [0x010A, 0x010E, 0x0112]})
    result = lift_program(prog)
    code = result.code
    assert _statuses(result)["0x0100"]["status"] == STATUS_OK
    assert "switch (in_r24) {" in code
    assert "case 0: goto L_0x010A;" in code
    assert "case 1: goto L_0x010E;" in code
    assert "case 2: goto L_0x0112;" in code
    assert "default: goto L_0x0118;" in code
    assert "дискриминант не доказан" not in code
    assert "L_0x010A:" in code and "L_0x0112:" in code


def test_switch_dispatch_brlo_form():
    prog = _with_tables(_stub([(0x0100, [
        ("cpi", ["r24", "0x02"]), ("brlo", ["0x0108"]), ("ldi", ["r24", "0xFF"]),
        ("rjmp", ["0x0114"]), ("movw", ["r30", "r24"]), ("ijmp", []),
        ("clr", ["r22"]), ("rjmp", ["0x0114"]), ("ser", ["r22"]), ("rjmp", ["0x0114"]),
        ("ret", []),
    ])]), {0x010A: [0x010C, 0x0110]})
    result = lift_program(prog)
    code = result.code
    assert _statuses(result)["0x0100"]["status"] == STATUS_OK
    assert "switch (in_r24) {" in code
    assert "case 0: goto L_0x010C;" in code
    assert "default: goto L_0x0104;" in code


def test_switch_dispatch_unproven_when_index_clobbered():
    # индекс перезаписывается между границей и ijmp — дискриминант не доказан
    prog = _with_tables(_stub([(0x0100, [
        ("cpi", ["r24", "0x03"]), ("brsh", ["0x0116"]), ("ldi", ["r24", "0x01"]),
        ("movw", ["r30", "r24"]), ("lsl", ["r30"]), ("ijmp", []),
        ("clr", ["r22"]), ("rjmp", ["0x0114"]), ("ser", ["r22"]),
        ("rjmp", ["0x0114"]), ("ldi", ["r22", "0x05"]), ("rjmp", ["0x0114"]),
        ("ret", []), ("ldi", ["r24", "0xFF"]), ("ret", []),
    ])]), {0x010A: [0x010C, 0x0110, 0x0114]})
    result = lift_program(prog)
    assert "switch (in_r24)" not in result.code
    assert "дискриминант не доказан" in result.code
    assert _statuses(result)["0x0100"]["status"] == STATUS_PARTIAL


_HELPER_CALLER_SEQ = [
    ("cpi", ["r24", "0x03"]), ("brsh", ["0x0114"]), ("movw", ["r30", "r24"]),
    ("jmp", ["0x0200"]), ("clr", ["r22"]), ("rjmp", ["0x0116"]),
    ("ser", ["r22"]), ("rjmp", ["0x0116"]), ("ldi", ["r22", "0x05"]),
    ("rjmp", ["0x0116"]), ("ldi", ["r24", "0xFF"]), ("ret", []),
]
_HELPER_CASES = [0x0108, 0x010C, 0x0110]


def test_switch_dispatch_via_direct_helper():
    # jmp в __tablejump2__ (lsl/rol/ijmp): диспетчеризация доказывается у jmp-сайта
    prog = _with_tables(_stub([
        (0x0100, _HELPER_CALLER_SEQ),
        (0x0200, [("lsl", ["r30"]), ("rol", ["r31"]), ("ijmp", [])]),
    ]), {0x0106: _HELPER_CASES}, sites={0x0106: (0x0204, _HELPER_CASES)},
        covered={0x0204}, entries={0x0200: 0x0204})
    result = lift_program(prog)
    code = result.code
    assert _statuses(result)["0x0100"]["status"] == STATUS_OK
    assert "switch (in_r24) {" in code
    assert "case 0: goto L_0x0108;" in code
    assert "case 2: goto L_0x0110;" in code
    assert "default: goto L_0x0114;" in code
    assert "fn_0x0200();" not in code.split("fn_0x0100(void)\n{")[1].split("fn_0x0200")[0]


def test_switch_dispatch_via_elpm_helper():
    # elpm-форма хелпера (libgcc __tablejump2__): удвоение Z, out EIND, загрузка слова
    prog = _with_tables(_stub([
        (0x0100, _HELPER_CALLER_SEQ),
        (0x0200, [("add", ["r30", "r30"]), ("adc", ["r31", "r31"]),
                  ("adc", ["r24", "r24"]), ("out", ["0x3B", "r24"]),
                  ("elpm", ["r0", "Z+"]), ("elpm", ["r31", "Z"]),
                  ("mov", ["r30", "r0"]), ("eijmp", [])]),
    ]), {0x0106: _HELPER_CASES}, sites={0x0106: (0x020E, _HELPER_CASES)},
        covered={0x020E}, entries={0x0200: 0x020E})
    result = lift_program(prog)
    code = result.code
    assert _statuses(result)["0x0100"]["status"] == STATUS_OK
    assert "switch (in_r24) {" in code
    assert "default: goto L_0x0114;" in code


def test_switch_dispatch_unproven_when_helper_shape_broken():
    # хелпер с ldi в Z посреди тела — форма не __tablejump2__, доказательства нет
    prog = _with_tables(_stub([
        (0x0100, _HELPER_CALLER_SEQ),
        (0x0200, [("lsl", ["r30"]), ("ldi", ["r30", "0x00"]), ("ijmp", [])]),
    ]), {0x0106: _HELPER_CASES}, sites={0x0106: (0x0204, _HELPER_CASES)},
        covered={0x0204}, entries={0x0200: 0x0204})
    result = lift_program(prog)
    assert "switch (" not in result.code


def test_switch_dispatch_unproven_when_z_clobbered():
    # ldi r30 между границей и ijmp — Z не доказуемо выводится из индекса
    prog = _with_tables(_stub([(0x0100, [
        ("cpi", ["r24", "0x03"]), ("brsh", ["0x011A"]), ("movw", ["r30", "r24"]),
        ("ldi", ["r30", "0x00"]), ("lsl", ["r30"]), ("ijmp", []),
        ("clr", ["r22"]), ("rjmp", ["0x0118"]), ("ser", ["r22"]),
        ("rjmp", ["0x0118"]), ("ldi", ["r22", "0x05"]), ("rjmp", ["0x0118"]),
        ("ret", []), ("ldi", ["r24", "0xFF"]), ("ret", []),
    ])]), {0x010A: [0x010C, 0x0110, 0x0114]})
    result = lift_program(prog)
    assert "switch (" not in result.code
    assert "дискриминант не доказан" in result.code


def test_switch_dispatch_unproven_when_no_bound():
    # нет проверки границы — диспетчеризация не доказывается
    prog = _with_tables(_stub([(0x0100, [
        ("movw", ["r30", "r24"]), ("lsl", ["r30"]), ("ijmp", []),
        ("clr", ["r22"]), ("ret", []),
    ])]), {0x0104: [0x0106]})
    result = lift_program(prog)
    assert "switch (" not in result.code
    assert "дискриминант не доказан" in result.code


@pytest.mark.skipif(shutil.which("g++") is None, reason="нет host g++")
def test_renamed_goto_code_compiles_on_host(tmp_path):
    prog = _stub([
        (0x0100, GOTO_LOOP_SEQ),
        (0x0200, [
            ("ldi", ["r24", "0x00"]), ("inc", ["r24"]), ("cpi", ["r24", "0x0A"]),
            ("breq", ["0x020E"]), ("brlo", ["0x0202"]), ("ldi", ["r24", "0x07"]),
            ("rjmp", ["0x020E"]), ("mov", ["r22", "r24"]), ("ret", []),
        ]),
        (0x0300, [  # carry-цепочка
            ("ldi", ["r24", "0xFF"]), ("ldi", ["r22", "0x01"]), ("add", ["r24", "r22"]),
            ("ldi", ["r25", "0x00"]), ("adc", ["r25", "r1"]), ("ret", []),
        ]),
        (0x0400, [  # inline-switch с доказанной диспетчеризацией
            ("cpi", ["r24", "0x03"]), ("brsh", ["0x0418"]), ("movw", ["r30", "r24"]),
            ("lsl", ["r30"]), ("ijmp", []), ("clr", ["r22"]), ("rjmp", ["0x0416"]),
            ("ser", ["r22"]), ("rjmp", ["0x0416"]), ("ldi", ["r22", "0x05"]),
            ("rjmp", ["0x0416"]), ("ret", []), ("ldi", ["r24", "0xFF"]), ("ret", []),
        ]),
    ])
    prog.tables = __import__("types").SimpleNamespace(
        sites={0x0408: (0x0408, [0x040A, 0x040E, 0x0412])}, calls={}, entries={},
        unresolved={}, words={}, ordered={0x0408: [0x040A, 0x040E, 0x0412]},
        covered_jumps=lambda: {0x0408})
    code = lift_program(prog).code + "\nint main(void) { return 0; }\n"
    src = tmp_path / "renamed.cpp"
    src.write_text(code, encoding="utf-8")
    proc = subprocess.run(["g++", "-std=c++17", "-fsyntax-only", str(src)],
                          capture_output=True, text=True, timeout=120)
    assert proc.returncode == 0, proc.stderr


def test_branch_on_arithmetic_result_flags_proven():
    # Цикл с sub/sbc и add/adc цепочками: brne после adc доказуемо по
    # результату (Z от результата), native_ok без TODO — раньше такая
    # функция уходила в транслитерацию с полным флаговым супом.
    prog = _stub([
        (0x0100, [
            ("subi", ["r25", "0x01"]),
            ("sbci", ["r21", "0x00"]),
            ("add", ["r22", "r22"]),
            ("adc", ["r23", "r23"]),
            ("adc", ["r24", "r24"]),
            ("brne", ["0x0100"]),
            ("ret", []),
        ]),
    ])
    res = lift_program(prog, semantic=True)
    st = {int(str(s["entry"]), 0): s for s in res.statuses} [0x0100]
    assert st["status"] == STATUS_OK, st
    assert "TODO(native)" not in res.code
    assert "while" in res.code
