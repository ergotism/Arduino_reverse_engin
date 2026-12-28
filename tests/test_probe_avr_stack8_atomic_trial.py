from copy import deepcopy
import hashlib
import json

import pytest

from tools.probe_avr_stack8_atomic_trial import (POP, POP_FAST, PUSH, PUSH_FAST,
                                                 build_transform, optimize_stack8_atomic)


def test_exact_byte_stack_change_and_irq_order():
    src = 'prefix\n' + PUSH + '\n' + POP + '\nsuffix\n'
    changed = optimize_stack8_atomic(src)
    assert changed.replace(PUSH_FAST, '', 1).replace(POP_FAST, '', 1) == src
    assert changed.count('FW_NOINLINE void push8(') == 1
    assert changed.count('FW_NOINLINE uint8_t pop8(') == 1
    for path in (PUSH_FAST, POP_FAST):
        assert path.index('cli();') < path.index('guarded_p =')
        assert path.index('SREG = s;') > path.index('vsp =')
    assert changed.index('SREG = s;  // no virtual I/O') < changed.index('  const uint16_t p = vsp;')
    assert changed.index('SREG = s;  // legacy out-of-stack') < changed.index(
        '  const uint16_t p = (uint16_t)(vsp + 1);')
    for bad in (src + PUSH, src.replace('const uint16_t p = vsp;', 'const uint16_t p = vsp + 1;'),
                changed):
        with pytest.raises(ValueError):
            optimize_stack8_atomic(bad)


def test_prior_source_or_hex_drift_refuses_sequential_transform(tmp_path, monkeypatch):
    import tools.probe_avr_stack8_atomic_trial as trial
    parent = tmp_path / 'pc24-atomic-o2-trial'
    parent.mkdir()
    source = PUSH + '\n' + POP
    digest = hashlib.sha256(source.encode()).hexdigest()
    (parent / 'generated.cpp').write_text(source)
    (parent / 'fastpath.hex').write_bytes(b'prior-hex')
    hex_sha = hashlib.sha256(b'prior-hex').hexdigest()
    (parent / 'combined.json').write_text(json.dumps({'status': 'diagnostic_only',
        'prior_guarded_sha256': 'guarded', 'variant_sha256': hex_sha}))
    (parent / 'source_identity.json').write_text(json.dumps({
        'candidate_sha256': hex_sha, 'generated_sha256': digest}))
    monkeypatch.setattr(trial, 'build_prior_transform', lambda _: (lambda _: source, 'guarded'))
    transform, sha = trial.build_transform(tmp_path)
    assert sha == hex_sha
    assert transform('ignored') == optimize_stack8_atomic(source)
    (parent / 'generated.cpp').write_text('changed')
    with pytest.raises(ValueError, match='identity'):
        trial.build_transform(tmp_path)
