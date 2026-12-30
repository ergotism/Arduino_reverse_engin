from pathlib import Path

from core.analysis.asm_reachability import analyze_asm_reachability


FIXTURE = Path(__file__).parent / "fixtures" / "stage6a_reset_slice.asm"


def test_stage6a_reset_and_timer_isr_are_separate_roots():
    report = analyze_asm_reachability(FIXTURE.read_text(encoding="utf-8"), [0x00B8, 0x0226])

    assert report.entry_addresses == {0x00B8, 0x0226}
    # Reset path reaches setup, its fall-through helper, and the PB5/wait loop.
    for address in (0x00B8, 0x00D4, 0x02BA, 0x0360, 0x037A, 0x038E):
        assert address in report.reachable_addresses
    # Timer0 ISR is an asynchronous vector root, not an ordinary reset-path call.
    assert 0x0226 in report.reachable_addresses
    assert 0x02AC in report.reachable_addresses
    assert {0x00B8, 0x00E0, 0x0170, 0x01BA, 0x0226, 0x02BA, 0x0360} == report.reachable_function_entries
    assert report.function_names[0x00B8] == "reset_handler"
    assert report.function_names[0x0226] == "ISR_TIMER0_OVF"
    # Translation inventory: known opcodes, named SFRs, direct SRAM bytes, and
    # pointer-based accesses kept separate rather than guessed as a fixed address.
    assert report.mnemonic_counts["sbiw"] == 1
    assert report.peripheral_access_counts["TCCR0A:write"] > 0
    assert report.peripheral_access_counts["TIFR0:read"] == 1
    assert set(range(0x0100, 0x0109)).issubset(report.sram_access_counts)
    assert report.indirect_memory_accesses > 0
    assert not report.truncated


def test_stage6a_constant_y_prunes_loop_exit_and_reset_fallback():
    report = analyze_asm_reachability(FIXTURE.read_text(encoding="utf-8"), [0x00B8])

    # Y is set to zero before the loop and the callees preserve it. The local
    # data-flow pass sees SBIW Y,0 followed by BREQ, so the exit edge is pruned.
    assert 0x038E in report.reachable_addresses
    assert 0x0390 in report.reachable_addresses
    assert 0x0392 not in report.reachable_addresses
    assert 0x0398 not in report.reachable_addresses
    # sub_02ba has no reachable RET, so reset_handler's post-call continuation
    # at 0x00D8 is also excluded.
    assert 0x00D8 not in report.reachable_addresses
    assert report.resolved_branches[0x0390].startswith("BREQ taken")
    assert report.nonreturning_calls[0x00D4] == 0x02BA
    assert 0x0226 not in report.reachable_function_entries
    assert not report.truncated


def test_constant_cpi_prunes_false_brne_edge():
    asm = '''
.section .text,"ax",@progbits
.global sub_0000
sub_0000:
    ldi r18, 0x01  ; 0x0000: 21 e0
    cpi r18, 0x01  ; 0x0002: 21 30
    brne other     ; 0x0004: 09 f4
    ret            ; 0x0006: 08 95
other:
    rjmp other     ; 0x0008: ff cf
'''
    report = analyze_asm_reachability(asm, [0x0000])
    assert 0x0006 in report.reachable_addresses
    assert 0x0008 not in report.reachable_addresses


def test_constant_cp_proves_borrow_for_brcs():
    asm = '''
.section .text,"ax",@progbits
.global sub_0000
sub_0000:
    ldi r18, 0x01  ; 0x0000: 21 e0
    ldi r19, 0x02  ; 0x0002: 32 e0
    cp r18, r19    ; 0x0004: 23 17
    brcs less      ; 0x0006: 08 f0
    ret            ; 0x0008: 08 95
less:
    ret            ; 0x000A: 08 95
'''
    report = analyze_asm_reachability(asm, [0x0000])
    assert 0x000A in report.reachable_addresses
    assert 0x0008 not in report.reachable_addresses


def test_signed_branch_uses_subtract_overflow_and_sign_flags():
    asm = '''
.section .text,"ax",@progbits
.global sub_0000
sub_0000:
    ldi r18, 0x80  ; 0x0000: 20 e8
    cpi r18, 0x01  ; 0x0002: 21 30
    brlt less      ; 0x0004: 0c f0
    ret            ; 0x0006: 08 95
less:
    ret            ; 0x0008: 08 95
'''
    report = analyze_asm_reachability(asm, [0x0000])
    assert 0x0008 in report.reachable_addresses
    assert 0x0006 not in report.reachable_addresses


def test_logic_flags_resolve_zero_and_negative_branches():
    asm = '''
.section .text,"ax",@progbits
.global sub_0000
sub_0000:
    ldi r18, 0x80  ; 0x0000: 20 e8
    andi r18, 0x00 ; 0x0002: 20 70
    brne nonzero   ; 0x0004: 09 f4
    ret            ; 0x0006: 08 95
nonzero:
    rjmp nonzero   ; 0x0008: ff cf
'''
    report = analyze_asm_reachability(asm, [0x0000])
    assert 0x0006 in report.reachable_addresses
    assert 0x0008 not in report.reachable_addresses


def test_reachability_does_not_fall_through_across_flash_gaps():
    asm = '''
.section .text,"ax",@progbits
.global sub_0000
sub_0000:
    nop  ; 0x0000: 00 00
    ret  ; 0x0002: 08 95
sub_0100:
    nop  ; 0x0100: 00 00
    rjmp sub_0100  ; 0x0102: ff cf
'''
    report = analyze_asm_reachability(asm, [0x0000])
    assert report.reachable_addresses == {0x0000, 0x0002}
    assert 0x0100 not in report.reachable_addresses


def test_indirect_jump_is_reported_instead_of_assumed_resolved():
    asm = '''
.section .text,"ax",@progbits
.global sub_0000
sub_0000:
    ijmp  ; 0x0000: 09 94
'''
    report = analyze_asm_reachability(asm, [0x0000])
    assert report.unresolved_transfers == {0x0000: "ijmp"}


def test_reachability_respects_a_bounded_analysis_budget():
    report = analyze_asm_reachability(
        FIXTURE.read_text(encoding="utf-8"), [0x00B8], max_instructions=10
    )
    assert len(report.reachable_addresses) == 10
    assert report.truncated


WORD_OPERAND_ASM = """
__vectors_start:
    jmp 0x20  ; 0x0000: 0c 94 20 00
    jmp 0x2de  ; 0x0004: 0c 94 de 02
    jmp 0x340  ; 0x0008: 0c 94 40 03
    reti  ; 0x000c: 95 18
main:
    ldi r16, 1  ; 0x0040: ef 01
    call 0x100  ; 0x0042: 0e 94 32 01
    rjmp .+2  ; 0x0046: 01 c0
    nop  ; 0x0048: 00 00
    ret  ; 0x004a: 08 95
sub_0200:
    inc r16  ; 0x0200: 05 01
    ret  ; 0x0202: 08 95
handler_a:
    reti  ; 0x05bc: 95 18
handler_b:
    reti  ; 0x0680: 95 18
"""


def test_word_address_operands_resolve_to_byte_listing():
    """Дампы внешних дизассемблеров дают jmp/call в словах AVR (k), тогда как
    листинг индексируется байтами (2k): цели 0x2de/0x340/0x100 обязаны
    разрешаться в инструкции по байтовым адресам 0x5bc/0x680/0x200."""
    report = analyze_asm_reachability(WORD_OPERAND_ASM, [0x20, 0x2DE, 0x340], mcu_type="atmega2560")
    assert report.entry_addresses == {0x40, 0x5BC, 0x680}
    assert {0x40, 0x42, 0x200} <= report.reachable_addresses
    assert (0x42, 0x200, "call") in report.control_flow_edges


def test_ir_program_from_word_address_dump_builds_functions():
    """Регрессия на пользовательский дамп atmega2560: IR-программа строилась
    с 0 функций («точка входа 0x02DE не является инструкцией ASM»)."""
    from core.analysis.ir_program import build_ir_program

    prog = build_ir_program(WORD_OPERAND_ASM, mcu_type="atmega2560", f_cpu=16_000_000)
    assert prog.reset_address == 0x40
    assert not any("не является инструкцией" in problem for problem in prog.problems)
    handlers = {v.handler for v in prog.vectors if v.handler is not None}
    assert {0x5BC, 0x680} <= handlers
    reset_fn = prog.functions[0x40]
    assert reset_fn.is_reset
    assert 0x200 in reset_fn.callees
    assert 0x200 in prog.functions
