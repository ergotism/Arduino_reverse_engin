"""Do not merge different stack variants' I/O windows by name alone."""
import hashlib
import json

import pytest

from tools import probe_avr_virtual_stack_uart as trial


def test_cross_check_requires_same_hex_and_preserves_diagnostic_scope(tmp_path, monkeypatch):
    variant = tmp_path / 'stack-o2-g26/fastpath.hex'
    with pytest.raises(ValueError, match='G26'):
        trial.cross_check(tmp_path)
    variant.parent.mkdir(parents=True)
    variant.write_bytes(b'distinct stack-only AVR HEX')
    digest = hashlib.sha256(variant.read_bytes()).hexdigest()
    destination = tmp_path / 'stack-o2-uart-trial/summary.json'
    destination.parent.mkdir()

    def fake_run(root, *, transform, trial_dir, change):
        assert root == tmp_path and trial_dir == 'stack-o2-uart-trial'
        assert transform is trial.optimize_virtual_stack_source
        assert 'same distinct G26 HEX' in change
        destination.write_text('{}')
        return {'status': 'diagnostic_only', 'equivalence_proven': False,
                'variant_sha256': digest, 'commands': {'I6': {}, 'G5 S1000': {}}}

    monkeypatch.setattr(trial, 'run', fake_run)
    result = trial.cross_check(tmp_path)
    assert result['same_variant_as_active_g26_sha256'] == digest
    assert json.loads(destination.read_text()) == result
    variant.write_bytes(b'a different AVR HEX')
    with pytest.raises(ValueError, match='not the active-G26 HEX'):
        trial.cross_check(tmp_path)
    assert json.loads(destination.read_text())['status'] == 'not_verified'
