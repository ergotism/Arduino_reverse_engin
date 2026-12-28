"""Whole-O2 trial must be exactly one compiler change after the attested guard."""
import hashlib
import json

import pytest

from tools.probe_avr_pc24_atomic_o2 import build_transform
from tools.probe_avr_pc24_atomic_trial import PUSH, POP, optimize_pc24_atomic
from tools.probe_avr_whole_o2_trial import MARKER


def test_sequential_trial_requires_saved_exact_guarded_source(tmp_path):
    base = ('#include <stdint.h>\nnamespace fw {\n'
            'FW_NOINLINE uint8_t mem_read(uint16_t a, uint32_t at) { return 0; }\n'
            + PUSH + '\n' + POP + '\n}\n')
    guarded = optimize_pc24_atomic(base)
    out = tmp_path / 'pc24-atomic-trial'
    out.mkdir()
    (out / 'generated.cpp').write_text(guarded)
    (out / 'combined.json').write_text(json.dumps({'status': 'diagnostic_only',
                                                   'variant_sha256': 'a' * 64}))
    (out / 'source_identity.json').write_text(json.dumps({
        'candidate_sha256': 'a' * 64,
        'generated_sha256': hashlib.sha256(guarded.encode()).hexdigest()}))
    transform, sha = build_transform(tmp_path)
    assert sha == 'a' * 64
    assert transform(base).replace(MARKER, '', 1) == guarded
    with pytest.raises(ValueError, match='source changed'):
        transform(base.replace('return 0;', 'return 1;'))
    (out / 'source_identity.json').write_text(json.dumps({'candidate_sha256': 'b' * 64,
                                                          'generated_sha256': 'bad'}))
    with pytest.raises(ValueError, match='identity'):
        build_transform(tmp_path)
