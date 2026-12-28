import pytest

from tools.probe_avr_pc24_inline_trial import WRAPPERS, inline_wide_pc_wrappers


def test_only_wide_pc_wrapper_attributes_change_once():
    source = '\n'.join(('FW_NOINLINE uint8_t push8(uint8_t v, uint32_t at) { return v; }',
                        WRAPPERS[0], '  push8(v, at);', '}',
                        WRAPPERS[1], '  return 0;', '}', ''))
    changed = inline_wide_pc_wrappers(source)
    assert changed.count('FW_INLINE void push24(') == 1
    assert changed.count('FW_INLINE uint32_t pop24(') == 1
    assert 'FW_NOINLINE uint8_t push8(' in changed
    assert changed.replace('FW_INLINE void push24(', 'FW_NOINLINE void push24(').replace(
        'FW_INLINE uint32_t pop24(', 'FW_NOINLINE uint32_t pop24(') == source
    for invalid in (changed, source.replace('push24', 'push16'), source + WRAPPERS[0]):
        with pytest.raises(ValueError):
            inline_wide_pc_wrappers(invalid)
