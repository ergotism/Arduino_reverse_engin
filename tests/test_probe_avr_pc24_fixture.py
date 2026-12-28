"""Independent 2560 fixture must compile both actual wrapper snippets separately."""
from tools.probe_avr_pc24_fixture import make_source
from tools.probe_avr_pc24_atomic_trial import POP_FAST, PUSH_FAST


def test_fixture_carries_real_old_and_guarded_sources_and_active_isr_output():
    old, new = make_source(False), make_source(True)
    assert PUSH_FAST not in old and POP_FAST not in old
    assert new.count(PUSH_FAST) == new.count(POP_FAST) == 1
    assert old != new
    for src in (old, new):
        assert 'ISR(TIMER0_OVF_vect)' in src
        assert 'PORTD ^= _BV(PD7)' in src
        assert 'fw::pop24(0) != word' in src
        assert 'TIMSK0 = _BV(TOIE0)' in src
