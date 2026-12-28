from copy import deepcopy

import pytest

from tools.assess_g26_state_phase import assess


def _fixture():
    scenario = {'pc_time_windows': [{'start_s': i / 100, 'end_s': i / 100 + .001}
                                    for i in range(4)]}
    rows = [{'window': i, 'visits': 2 if i < 2 else 3, 'truncated': False,
             'events': [{'time_ps': round(i / 100 * 1e12) + delta}
                        for delta in ([100, 400] if i < 2 else [200, 300, 600])]}
            for i in range(4)]
    summary = {'status': 'diagnostic_only', 'equivalence_proven': False,
               'selected_gpio_within_tolerance': False,
               'same_hex_uart_vcd_pc_anchors': True, 'candidate_sha256': 'a' * 64,
               'reference_windows': rows[:2], 'candidate_windows': rows[2:]}
    return summary, scenario


def test_entry_phase_conserves_each_own_window_without_claiming_path_alignment():
    summary, scenario = _fixture()
    result = assess(summary, scenario)
    assert result['rows'][0]['udr_to_first_entry_ps'] == 100
    assert result['rows'][2]['first_to_last_entry_ps'] == 400
    assert result['rows'][2]['between_entry_gaps'] == {
        'count': 2, 'min_ps': 100, 'median_ps': 200, 'max_ps': 300}
    assert result['candidate_minus_reference_ps'][0]['window_ps'] == 0
    assert result['candidate_minus_reference_ps'][0]['last_entry_to_gpio_ps'] == -200
    assert result['selected_gpio_within_tolerance'] is False


@pytest.mark.parametrize('mutate', [
    lambda summary, _: summary['candidate_windows'][0].update(truncated=True),
    lambda summary, _: summary['reference_windows'][0]['events'].pop(),
    lambda summary, _: summary['candidate_windows'][0]['events'][0].update(time_ps=0),
    lambda summary, _: summary.update(selected_gpio_within_tolerance=True),
    lambda _, scenario: scenario['pc_time_windows'].pop(),
])
def test_entry_phase_refuses_missing_or_unbounded_evidence(mutate):
    summary, scenario = _fixture()
    mutate(summary, scenario)
    with pytest.raises(ValueError):
        assess(summary, scenario)
