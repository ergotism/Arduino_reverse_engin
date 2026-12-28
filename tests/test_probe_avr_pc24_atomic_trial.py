"""Guarded wide-PC fast path preserves ordered bytes and refuses boundary aliases."""
import pytest

from tools.probe_avr_pc24_atomic_trial import (POP, POP_FAST, PUSH, PUSH_FAST,
                                                optimize_pc24_atomic)


def test_bounded_exact_wrapper_rewrite_keeps_original_fallback():
    source = PUSH + '\n' + POP
    changed = optimize_pc24_atomic(source)
    assert changed.count(PUSH_FAST) == changed.count(POP_FAST) == 1
    for path in (PUSH_FAST, POP_FAST):
        assert path.index('cli();') < path.index('const uint16_t p = vsp;')
        assert path.count('SREG = s;') == 2  # guarded return and fallback
    assert changed.replace(PUSH_FAST, '', 1).replace(POP_FAST, '', 1) == source
    for invalid in (source.replace('push8((uint8_t)v', 'push8((uint8_t)(v + 1)'),
                    source.replace('pop8(at);', 'pop8(at + 1);', 1),
                    changed, source + '\n' + POP):
        with pytest.raises(ValueError):
            optimize_pc24_atomic(invalid)


@pytest.mark.parametrize('base,size,p', [(0x200, 32, 0x202), (0x200, 32, 0x21f),
                                         (0x200, 32, 0x201), (0x200, 32, 0x220)])
def test_push_fast_path_guard_covers_exactly_three_existing_slots(base, size, p):
    i = (p - base) & 0xffff
    fast = i >= 2 and i < size
    expected = all(base <= ((p - offset) & 0xffff) < base + size for offset in range(3))
    assert fast == expected
    if fast:
        data = [0] * size
        value = 0xA1B2C3
        for offset in range(3):
            data[i - offset] = (value >> (8 * offset)) & 0xff
        assert data[i:i + 1] == [0xC3]
        assert [data[i], data[i - 1], data[i - 2]] == [0xC3, 0xB2, 0xA1]


@pytest.mark.parametrize('base,size,p', [(0x200, 32, 0x1ff), (0x200, 32, 0x200),
                                         (0x200, 32, 0x21c), (0x200, 32, 0x21d)])
def test_pop_fast_path_guard_covers_exactly_three_following_slots(base, size, p):
    i = (p - base) & 0xffff
    fast = size >= 4 and i < size - 3
    expected = all(base <= ((p + offset) & 0xffff) < base + size for offset in (1, 2, 3))
    # The guard may conservatively use the old fallback if SP sits below the
    # array even though the next three bytes happen to be inside it.
    assert not fast or expected
    if base <= p < base + size:
        assert fast == expected
