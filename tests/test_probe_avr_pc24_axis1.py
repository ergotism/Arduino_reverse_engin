"""Active second-output probe needs prior product and same trial HEX."""
import pytest

from tools.probe_avr_pc24_axis1 import run


def test_absent_axis1_reference_cannot_yield_a_result(tmp_path):
    with pytest.raises(FileNotFoundError):
        run(tmp_path)
    assert not (tmp_path / 'pc24-atomic-trial/axis1/summary.json').exists()
    with pytest.raises(ValueError, match='Unknown'):
        run(tmp_path, trial_dir='../unattested')
