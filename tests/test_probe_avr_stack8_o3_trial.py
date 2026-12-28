from unittest.mock import patch
import hashlib
import json

import pytest

from tools.probe_avr_stack8_atomic_trial import PUSH, POP
from tools.probe_avr_stack8_o3_trial import O3, build_transform, optimize_byte_stack_o3


def test_only_exact_byte_helpers_receive_o3_and_not_twice():
    source = PUSH + '\n' + POP + '\n'
    changed = optimize_byte_stack_o3(source)
    assert changed.count('FW_NOINLINE ' + O3) == 2
    assert changed.replace('FW_NOINLINE ' + O3, 'FW_NOINLINE ') == source
    for bad in (source.replace('g_stack[p - kStackBase] = v;', 'g_stack[0] = v;'),
                source.replace('return v;', 'return 0;'), changed):
        with pytest.raises(ValueError):
            optimize_byte_stack_o3(bad)


def test_parent_identity_and_regenerated_source_required(tmp_path):
    parent = tmp_path / 'pc24-atomic-o2-trial'
    parent.mkdir()
    saved = PUSH + '\n' + POP + '\n'
    (parent / 'generated.cpp').write_text(saved)
    (parent / 'fastpath.hex').write_bytes(b':00000001FF\n')
    digest = hashlib.sha256((parent / 'fastpath.hex').read_bytes()).hexdigest()
    (parent / 'combined.json').write_text(json.dumps({
        'status': 'diagnostic_only', 'prior_guarded_sha256': 'guard',
        'variant_sha256': digest}))
    (parent / 'source_identity.json').write_text(json.dumps({
        'candidate_sha256': digest, 'generated_sha256': hashlib.sha256(saved.encode()).hexdigest()}))
    with patch('tools.probe_avr_stack8_o3_trial.build_o2_transform',
               return_value=(lambda _: saved, 'guard')):
        transform, sha = build_transform(tmp_path)
        assert sha == digest and transform('any') == optimize_byte_stack_o3(saved)
    with patch('tools.probe_avr_stack8_o3_trial.build_o2_transform',
               return_value=(lambda _: saved + 'changed', 'guard')):
        transform, _ = build_transform(tmp_path)
        with pytest.raises(ValueError, match='changed'):
            transform('any')
    (parent / 'fastpath.hex').write_bytes(b'changed')
    with patch('tools.probe_avr_stack8_o3_trial.build_o2_transform',
               return_value=(lambda _: saved, 'guard')):
        with pytest.raises(ValueError, match='not attested'):
            build_transform(tmp_path)
