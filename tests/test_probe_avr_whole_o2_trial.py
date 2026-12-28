"""Isolated whole-program compiler experiment may not silently edit product."""
import pytest
from tools.probe_avr_whole_o2_trial import MARKER, optimize_whole_translation


def test_whole_o2_pragma_is_single_and_refuses_unknown_layout():
    source = '#include <avr/io.h>\nnamespace fw {\nFW_NOINLINE uint8_t mem_read(uint16_t a, uint32_t at) { return 0; }\n}\n'
    transformed = optimize_whole_translation(source)
    assert transformed.count(MARKER) == 1
    assert transformed.startswith('#include <avr/io.h>\n')
    assert transformed.endswith(source.split('namespace fw {\n', 1)[1])
    for invalid in (source.replace('namespace fw {', 'namespace changed {'),
                    source + 'namespace fw {\n', transformed):
        with pytest.raises(ValueError):
            optimize_whole_translation(invalid)
