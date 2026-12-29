# tests/test_translit_cleanup.py
"""cleanup_translit_lines: снятие флаговой бухгалтерии транслитерации.

Ключевые случаи: (а) коммит темпа в регистр ретаргетит _Z в условие
ветвления (без литерального _Z); (б) borrow-цепочка sub/sbc сохраняет
нужный snapshot-_C, но не _Z/_N/_S; (в) push/pop __sem_stack и фейковые
`rN = 0` указательных операций не попадают в вывод.
"""
from core.analysis.arduino_semantic import (
    cleanup_decompiled_lines, cleanup_translit_lines)


def _joined(lines):
    return "\n".join(lines)


def test_branch_flag_retargeted_to_register():
    lines = [
        "    _t = (uint8_t)(r24 - 0x01);",
        "    _C = (r24 < (uint8_t)(0x01));",
        "    _V = (((r24 ^ 0x01) & (r24 ^ _t)) >> 7) & 1;",
        "    _H = ((r24 & 0x0F) < ((0x01) & 0x0F));",
        "    _Z = (_t == 0);",
        "    _N = (_t >> 7);",
        "    _S = (_N ^ _V);",
        "    r24 = _t;",
        "  L_0x0100:",
        "    if (!_Z) goto L_0x0200;",
    ]
    out = cleanup_translit_lines(lines)
    text = _joined(out)
    assert "_Z =" not in text and "_N =" not in text and "_S =" not in text
    assert "_V =" not in text and "_H =" not in text and "_C =" not in text
    assert "r24 = ((uint8_t)(r24 - 0x01));" in text
    branch = [ln for ln in out if "goto L_0x0200" in ln]
    assert branch and "(r24) == 0" in branch[0]
    assert "_Z" not in branch[0]


def test_borrow_chain_keeps_needed_carry_only():
    lines = [
        "    _t = (uint8_t)(r24 - 0x6A);",
        "    _C = (r24 < (uint8_t)(0x6A));",
        "    _V = 0;",
        "    _H = ((r24 & 0x0F) < ((0x6A) & 0x0F));",
        "    _Z = (_t == 0);",
        "    _N = (_t >> 7);",
        "    _S = (_N ^ _V);",
        "    r24 = _t;",
        "    _t = (uint8_t)(r25 - (0xFD + _C));",
        "    _C = (r25 < (uint8_t)(0xFD + _C));",
        "    _V = 0;",
        "    _H = ((r25 & 0x0F) < (((0xFD + _C)) & 0x0F));",
        "    _Z = (_t == 0);",
        "    _N = (_t >> 7);",
        "    _S = (_N ^ _V);",
        "    r25 = _t;",
        "  L_0x0300:",
        "    if (!_Z) goto L_0x0400;",
    ]
    out = cleanup_translit_lines(lines)
    text = _joined(out)
    # snapshot-carry первого вычитания нужен второму байту как литерал:
    # текстовой подстановкой после записи в r24 его не развернуть —
    # присваивания _C/_t второго байта честно остаются (семантика не ломается)
    assert text.count("_C = (r24 < (uint8_t)(0x6A));") == 1
    assert "_t = (uint8_t)(r25 - (0xFD + _C));" in text
    assert "r25 = _t;" in text
    # а вот флаги, не участвующие в borrow-состоянии, убраны
    assert "_N =" not in text and "_S =" not in text and "_V =" not in text
    assert "_H =" not in text
    branch = [ln for ln in out if "goto L_0x0400" in ln]
    # после ретаргетинга на коммите второго байта условие — по значению
    # регистра, литерального _Z в ветвлении не остаётся
    assert branch and "(r25 == 0)" in branch[0] and "_Z" not in branch[0]


def test_sem_stack_and_pointer_placeholders_removed():
    lines = [
        "    __sem_stack[__sem_sp++] = r25;",
        "    r26 = 0; /* UNVERIFIED sem_transliteration: ld r26 X — доступ по указателю не перенесён */",
        "    r25 = __sem_stack[--__sem_sp];",
        "    r27 = 0; /* UNVERIFIED sem_transliteration: lpm — чтение flash не перенесено */",
    ]
    out = cleanup_translit_lines(lines)
    text = _joined(out)
    assert "__sem_stack" not in text
    assert "r26 = 0;" not in text and "r27 = 0;" not in text
    # честные пометки о непокрытых доступах сохраняются
    assert "UNVERIFIED sem_transliteration: ld r26 X" in text
    assert "UNVERIFIED sem_transliteration: lpm" in text


def test_decompiled_folds_load_modify_store():
    # классический load/op/merge-store младшего байта -> инкремент глобалки;
    # fallthrough-метки транслитерации между строками фолдингу не мешают
    lines = [
        "  uint8_t r24 = 0;",
        "    r24 = ((uint8_t)ticks);",
        "  L_0x00A4:",
        "    r24 = ((uint8_t)(r24 - 0xFF));",
        "  L_0x00A6:",
        "    ticks = (uint16_t)((ticks & 0xFF00u) | (uint8_t)(r24));",
        "    return r24;",
    ]
    _sig, out = cleanup_decompiled_lines(lines, sig="")
    text = _joined(out)
    assert "++ticks;" in text
    assert "0xFF00" not in text
    assert "L_0x00A4" not in text


def test_decompiled_self_increment_and_dead_seed():
    lines = [
        "  uint8_t r24 = 0;",
        "  r24 = in_r24;",
        "    r24 = ((uint8_t)counter);",
        "    r24 = ((uint8_t)(r24 + 1));",
        "  uint8_t v_0x0100_r24 = 0;",
        "    v_0x0100_r24 = (uint8_t)(r24 << 1);",
        "    PORTB = v_0x0100_r24;",
    ]
    sig, out = cleanup_decompiled_lines(
        lines, sig="static uint8_t fn_0x0100(uint8_t in_r24)")
    text = _joined(out)
    assert "++r24;" in text
    assert "in_r24" not in text and "v_0x0100" not in text
    assert "PORTB = ((uint8_t)(r24 << 1));" in text


def test_user_22dc_chain_flag_soup_removed():
    # Регрессия на реальную функцию из прошивки пользователя: sub/sbc +
    # add/adc цепочки. После чистки остаётся только carry-состояние
    # (_t/_C), условие цикла — по значению регистра, флаги _Z/_N/_V/_S/_H
    # и их объявления убраны.
    raw = [
        "  uint8_t r21 = 0;", "  uint8_t r22 = 0;", "  uint8_t r23 = 0;",
        "  uint8_t r24 = 0;", "  uint8_t r25 = 0;",
        "  uint8_t _t = 0;",
        "  uint8_t _C = 0, _Z = 0, _N = 0, _V = 0, _S = 0, _H = 0, _T = 0, _I = 0;",
        "  L_loop:",
        "    _t = (uint8_t)(r25 - 0x01);",
        "    _C = (r25 < (uint8_t)(0x01));",
        "    _Z = (_t == 0);",
        "    _N = (_t >> 7);",
        "    _V = ((r25 ^ 0x01) & (r25 ^ _t) >> 7) & 1;",
        "    r25 = _t;",
        "    _t = (uint8_t)(r21 - 0x00 + _C);",
        "    _C = (r21 < (uint8_t)(0x00 + _C));",
        "    _Z = (_t == 0);",
        "    _N = (_t >> 7);",
        "    r21 = _t;",
        "    _t = (uint8_t)(r22 + r22);",
        "    _C = ((unsigned)r22 + (unsigned)(r22) > 0xFF);",
        "    _Z = (_t == 0);",
        "    _N = (_t >> 7);",
        "    r22 = _t;",
        "    _t = (uint8_t)(r24 + r24 + _C);",
        "    _C = ((unsigned)r24 + (unsigned)(r24 + _C) > 0xFF);",
        "    _Z = (_t == 0);",
        "    _N = (_t >> 7);",
        "    r24 = _t;",
        "    if (!_Z) goto L_loop;",
        "    return r24;",
    ]
    step1 = cleanup_translit_lines(raw, drop_temp_decls=False, drop_sem_stack=True)
    _sig, out = cleanup_decompiled_lines(step1, sig="static uint8_t fn_0x22DC(void)")
    text = _joined(out)
    for flag in ("_Z =", "_N =", "_V =", "_S =", "_H ="):
        assert flag not in text, flag
    assert "while ((r24 != 0))" in text
    assert "--r25;" in text
    assert "_Z = 0" not in text and "_N = 0" not in text


def test_join_label_blocks_substitution():
    # метка-цель перехода: env через неё не течёт — литеральный _Z остаётся,
    # и его присваивание не выбрасывается
    lines = [
        "    _t = (uint8_t)(r24 - 0x01);",
        "    _Z = (_t == 0);",
        "    r24 = _t;",
        "  L_0x0500:",
        "    if (!_Z) goto L_0x0600;",
        "    goto L_0x0500;",
    ]
    out = cleanup_translit_lines(lines)
    text = _joined(out)
    branch = [ln for ln in out if "goto L_0x0600" in ln]
    assert branch and "_Z" in branch[0]
    assert "_Z =" in text
