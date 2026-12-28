"""Guarded data read only changes exact two call sites, never other paths."""
import hashlib
import json
from unittest.mock import patch

import pytest

from tools.probe_avr_g26_data_guard_trial import (
    ANCHOR, FAST, SITES, build_transform, optimize_two_reads,
)


def example_source():
    return ('FW_NOINLINE uint8_t mem_read(uint16_t a, uint32_t at) {\n'
            '  return g_data[a - kRamStart];\n}\n'
            + ANCHOR + '\n}\n'
            'static uint32_t fn_sub_1068() {\n'
            '  ' + SITES[0][0] + '\n'
            '  ' + SITES[1][0] + '\n'
            '}\n')


def test_exact_two_original_ir_sites_and_fallback_only():
    source = example_source()
    changed = optimize_two_reads(source)
    assert changed.count(FAST) == 1 and 'return mem_read(a, at);' in changed
    for old, new in SITES:
        assert old not in changed and changed.count(new) == 1
    restored = changed.replace(FAST, '', 1)
    for old, new in SITES:
        restored = restored.replace(new, old, 1)
    assert restored == source
    for broken in (source.replace('0x1072', '0x1076'),
                   source.replace('r[25] = mem_read', 'r[25] = mem_write'),
                   source + ANCHOR, changed):
        with pytest.raises(ValueError):
            optimize_two_reads(broken)


def test_parent_sha_and_replayed_source_both_required(tmp_path):
    parent = tmp_path / 'pc24-atomic-o2-trial'
    parent.mkdir()
    source = example_source()
    (parent / 'generated.cpp').write_text(source)
    (parent / 'fastpath.hex').write_bytes(b':00000001FF\n')
    sha = hashlib.sha256((parent / 'fastpath.hex').read_bytes()).hexdigest()
    (parent / 'combined.json').write_text(json.dumps({
        'status': 'diagnostic_only', 'prior_guarded_sha256': 'guard', 'variant_sha256': sha}))
    (parent / 'source_identity.json').write_text(json.dumps({
        'candidate_sha256': sha, 'generated_sha256': hashlib.sha256(source.encode()).hexdigest()}))
    with patch('tools.probe_avr_g26_data_guard_trial.build_o2_transform',
               return_value=(lambda _: source, 'guard')):
        transform, got = build_transform(tmp_path)
        assert got == sha and transform('product') == optimize_two_reads(source)
    with patch('tools.probe_avr_g26_data_guard_trial.build_o2_transform',
               return_value=(lambda _: source + 'changed', 'guard')):
        transform, _ = build_transform(tmp_path)
        with pytest.raises(ValueError, match='changed'):
            transform('product')
