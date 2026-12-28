import hashlib
import json
from unittest.mock import patch

import pytest

from tools.probe_avr_g26_data_guard_trial import FAST, ANCHOR, SITES as TWO
from tools.probe_avr_g26_data_guard_full_trial import (
    SITES, WRITE_FAST, build_transform, optimize_all_fn_data,
)


def source():
    return ('FW_NOINLINE void mem_write(uint16_t a, uint8_t v, uint32_t at) {\n}\n'
            + FAST + ANCHOR + '\n}\nstatic uint32_t fn_sub_1068() {\n  '
            + '\n  '.join(new for _, new in TWO) + '\n  '
            + '\n  '.join(old for old, _ in SITES) + '\n}\n')


def test_unique_nine_sites_and_exact_fallback_only():
    before = source()
    after = optimize_all_fn_data(before)
    assert after.count(WRITE_FAST) == 1
    assert 'mem_write(a, v, at);' in after
    restored = after.replace(WRITE_FAST, '', 1)
    for old, new in SITES:
        assert new in after and old not in after
        restored = restored.replace(new, old, 1)
    assert restored == before
    for broken in (after, before.replace('0x10A4', '0x10A5'),
                   before.replace('r[1], 0x10B0', 'r[2], 0x10B0')):
        with pytest.raises(ValueError):
            optimize_all_fn_data(broken)


def test_parent_identity_and_regenerated_two_read_source(tmp_path):
    parent = tmp_path / 'g26-data-guard-trial'
    parent.mkdir()
    saved = source()
    (parent / 'generated.cpp').write_text(saved)
    (parent / 'fastpath.hex').write_bytes(b':00000001FF\n')
    digest = hashlib.sha256((parent / 'fastpath.hex').read_bytes()).hexdigest()
    (parent / 'combined.json').write_text(json.dumps({
        'status': 'diagnostic_only', 'previous_guarded_o2_sha256': 'prior',
        'variant_sha256': digest}))
    (parent / 'source_identity.json').write_text(json.dumps({
        'candidate_sha256': digest, 'generated_sha256': hashlib.sha256(saved.encode()).hexdigest()}))
    with patch('tools.probe_avr_g26_data_guard_full_trial.build_two_transform',
               return_value=(lambda _: saved, 'prior')):
        transform, sha = build_transform(tmp_path)
        assert sha == digest and transform('original') == optimize_all_fn_data(saved)
    with patch('tools.probe_avr_g26_data_guard_full_trial.build_two_transform',
               return_value=(lambda _: saved + 'changed', 'prior')):
        transform, _ = build_transform(tmp_path)
        with pytest.raises(ValueError, match='changed'):
            transform('original')
