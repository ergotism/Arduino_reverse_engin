"""G26 full-PC replay refuses changed anchors and partial capture."""
from copy import deepcopy

import pytest
from tools.profile_g26_pc_full import assess_repeat, run


def _case():
    rows = [{'firmware': side, 'command_index': i, 'total_steps': 7,
             'top_pcs': [{'pc_word': 10, 'steps': 4}]}
            for side in ('original', 'reconstructed') for i in range(2)]
    old = {'status': 'diagnostic_only', 'original_sha256': 'a',
           'candidate_sha256': 'b', 'rows': rows}
    new = deepcopy(old)
    for row in new['rows']:
        row['top_pcs'].append({'pc_word': 11, 'steps': 3})
    plan = {'serial': {'inputs': [{'text': 'G26\n', 'time_s': 1}]},
            'channels': {'pinA': 'pinB'},
            'pc_time_windows': [{'start_s': 1, 'end_s': 2}] * 4}
    report = {'scenario': plan, 'runner_binary_sha256': 'runner',
              'circuit_source_sha256': 'circuit',
              'runs': [{'request': {'firmware_sha256': sha}} for sha in ('a', 'b')]}
    for side in ('original', 'reconstructed'):
        report[side] = {'signals': {'pinA': {'edges': [[1.3, 1], [2.2, 0]]}}}
        report[f'serial_{side}_hex'] = '4732360a'
        report[f'serial_{side}_time_ps'] = [1, 2, 3, 4]
    return report, deepcopy(report), old, new, [
        {'total_steps': 7, 'other_steps': 0, 'other_scheduled_cycles': 0} for _ in range(4)]


def test_same_hex_exact_replay_requires_full_pc_coverage_and_uart_gpio_identity():
    args = _case()
    assert assess_repeat(*args) is None
    for change in (
        lambda v: v[1].update(serial_reconstructed_time_ps=[1, 2, 3, 5]),
        lambda v: v[1].update(runner_binary_sha256='changed'),
        lambda v: v[1]['runs'][1]['request'].update(firmware_sha256='changed'),
        lambda v: v[1]['scenario'].update(duration_s=3),
        lambda v: v[1]['original']['signals']['pinA']['edges'].append([2.3, 1]),
        lambda v: v[3]['rows'][2].update(total_steps=8),
        lambda v: v[4][0].update(other_scheduled_cycles=1),
        lambda v: v[3].update(candidate_sha256='different'),
    ):
        bad = deepcopy(args)
        change(bad)
        with pytest.raises(ValueError):
            assess_repeat(*bad)


def test_missing_saved_g26_baseline_is_not_verified(tmp_path):
    finding = run(tmp_path)
    assert finding['status'] == 'not_verified'
    assert finding['equivalence_proven'] is False
