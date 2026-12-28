"""Fail closed unless only the pragma changes after an attested O2 build."""
from unittest.mock import patch

import pytest

from tools.probe_avr_pc24_o3_trial import O3_MARKER, build_transform, optimize_o3
from tools.probe_avr_whole_o2_trial import MARKER as O2_MARKER


def test_o3_pragma_one_exact_reversible_change():
    source = 'before\n' + O2_MARKER + 'namespace fw {\n'
    changed = optimize_o3(source)
    assert changed.replace(O3_MARKER, O2_MARKER, 1) == source
    assert changed.count(O3_MARKER) == 1
    for bad in (source + O2_MARKER, source.replace(O2_MARKER, ''), changed):
        with pytest.raises(ValueError):
            optimize_o3(bad)


def test_unattested_parent_cannot_trigger_o3(tmp_path):
    with pytest.raises(FileNotFoundError):
        build_transform(tmp_path)
    assert not (tmp_path / 'pc24-atomic-o3-trial').exists()


def test_regenerated_o2_source_must_match_saved_even_if_hashes_pass(tmp_path):
    import hashlib
    import json
    parent = tmp_path / 'pc24-atomic-o2-trial'
    parent.mkdir()
    saved = O2_MARKER + 'namespace fw {\n'
    (parent / 'generated.cpp').write_text(saved)
    (parent / 'fastpath.hex').write_bytes(b':00000001FF\n')
    digest = hashlib.sha256((parent / 'fastpath.hex').read_bytes()).hexdigest()
    (parent / 'combined.json').write_text(json.dumps({
        'status': 'diagnostic_only', 'prior_guarded_sha256': 'guard',
        'variant_sha256': digest}))
    (parent / 'source_identity.json').write_text(json.dumps({
        'candidate_sha256': digest, 'generated_sha256': hashlib.sha256(saved.encode()).hexdigest()}))
    with patch('tools.probe_avr_pc24_o3_trial.build_o2_transform',
               return_value=(lambda _: saved, 'guard')):
        transform, sha = build_transform(tmp_path)
        assert sha == digest and transform('any') == optimize_o3(saved)
    with patch('tools.probe_avr_pc24_o3_trial.build_o2_transform',
               return_value=(lambda _: saved + 'changed', 'guard')):
        transform, _ = build_transform(tmp_path)
        with pytest.raises(ValueError, match='changed'):
            transform('any')
