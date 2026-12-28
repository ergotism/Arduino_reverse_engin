from copy import deepcopy

import pytest

from tools.probe_avr_stack8_atomic_fixture import make_source, validate_overlap_edges
from tools.probe_avr_stack8_atomic_trial import PUSH_FAST, POP_FAST


def test_independent_two_image_sources_share_same_irq_and_only_byte_helper_changes():
    before, after = make_source(False), make_source(True)
    assert after.replace(PUSH_FAST, '', 1).replace(POP_FAST, '', 1) == before
    assert 'ISR(TIMER0_OVF_vect)' in before and 'fw::push8(0x5a, 0);' in before
    assert 'fw::pop8(0)!=0x5a' in after
    assert 'fw::push24(word, 0);' in after and 'popped=fw::pop24(0)' in after
    assert 'fw::foreground_stack_phase=1;' in before
    assert 'else if (fw::foreground_stack_phase && (++count==1 || count==2))' in after
    assert 'PORTD ^= _BV(PD7)' in before


def test_overlap_gate_rejects_quiet_single_edge_and_unknown_trace():
    pin = {'initial_level': 0, 'edges': [[.032794625, 1], [.0491785, 0]],
           'unknown': False, 'same_tick_transitions': False}
    report = {'matched_observations': True, 'mismatch_count': 0,
              'original': {'signals': {'mega2560-63-PORTD7': deepcopy(pin)}},
              'reconstructed': {'signals': {'mega2560-63-PORTD7': deepcopy(pin)}}}
    validate_overlap_edges(report)
    mutations = (
        lambda p: p['original']['signals']['mega2560-63-PORTD7']['edges'].clear(),
        lambda p: p['reconstructed']['signals']['mega2560-63-PORTD7']['edges'].pop(),
        lambda p: p['original']['signals']['mega2560-63-PORTD7'].update(unknown=True),
        lambda p: p['reconstructed']['signals']['mega2560-63-PORTD7'].update(same_tick_transitions=True),
        lambda p: p.update(mismatch_count=1),
        lambda p: p['original']['signals']['mega2560-63-PORTD7']['edges'][0].__setitem__(0, .12),
    )
    for change in mutations:
        broken = deepcopy(report)
        change(broken)
        with pytest.raises(ValueError):
            validate_overlap_edges(broken)
