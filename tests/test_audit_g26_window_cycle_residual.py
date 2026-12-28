"""Conditional arithmetic must never be mistaken for an executable optimization."""
from copy import deepcopy
import json

import pytest

from tools.audit_g26_window_cycle_residual import audit, run


def _case():
    fc = 16_000_000
    rows = []
    for side, cycles in (('original', 200), ('reconstructed', 1000)):
        for index in range(2):
            start = .01 + index * .01
            rows.append({'firmware': side, 'command_index': index, 'command': str(index),
                         'start_s': start, 'end_s': start + cycles / fc,
                         'total_steps': cycles, 'total_scheduled_cycles': cycles,
                         'other_steps': 0, 'other_scheduled_cycles': 0})
    windows = {'status': 'diagnostic_only', 'candidate_sha256': 'a' * 64, 'rows': rows}
    summaries = [{'command': str(i), 'total_steps': 1000, 'total_scheduled_cycles': 1000,
                  'buckets': {**{k: {'steps': 100, 'scheduled_cycles': 100}
                                 for k in ('push8', 'pop8', 'mem_read', 'mem_write')},
                              'outside_selected_helpers': {'steps': 600, 'scheduled_cycles': 600}}}
                 for i in range(2)]
    summary = {'status': 'diagnostic_only', 'candidate_sha256': 'a' * 64,
               'same_hex_exact_repeat': True, 'rows': summaries}
    return windows, summary


def test_outside_budget_alone_exceeds_reference_but_not_proven_cost():
    windows, summary = _case()
    result = audit(windows, summary, f_cpu=16_000_000, tolerance_s=.00002)
    assert result['status'] == 'conditional_accounting_only'
    assert result['equivalence_proven'] is False
    assert result['model_cycle_tolerance'] == 320
    assert result['rows'][0]['outside_minus_reference_cycles'] == 400
    assert result['rows'][0]['outside_alone_above_tolerance_if_unchanged'] is True
    for mutate in (
        lambda w, s: w['rows'][2].update(other_scheduled_cycles=1),
        lambda w, s: w['rows'][2].update(end_s=.0101),
        lambda w, s: s.update(same_hex_exact_repeat=False),
        lambda w, s: s['rows'][0]['buckets']['outside_selected_helpers'].update(scheduled_cycles=599),
        lambda w, s: s['rows'][0]['buckets'].update(unexpected={'steps': 0, 'scheduled_cycles': 0}),
    ):
        a, b = deepcopy((windows, summary))
        mutate(a, b)
        assert audit(a, b, f_cpu=16_000_000, tolerance_s=.00002)['status'] == 'not_verified'


def test_run_requires_same_original_and_candidate_active_gpio_identity(tmp_path):
    base = tmp_path / 'terminal-gpio-contract/pc-full'
    base.mkdir(parents=True)
    windows, summary = _case()
    summary['original_sha256'] = 'b' * 64
    gpio = {'status': 'diagnostic_only', 'candidate_sha256': 'a' * 64,
            'original_sha256': 'b' * 64, 'tolerance_s': .00002,
            'sides': {'original': {'observed': True}, 'reconstructed': {'observed': True}}}
    for name, value in (('scheduled-windows.json', windows), ('summary.json', summary),
                        ('gpio.json', gpio)):
        (base / name).write_text(json.dumps(value))
    assert run(tmp_path)['status'] == 'conditional_accounting_only'
    gpio['original_sha256'] = 'c' * 64
    (base / 'gpio.json').write_text(json.dumps(gpio))
    with pytest.raises(ValueError, match='identity gate'):
        run(tmp_path)
