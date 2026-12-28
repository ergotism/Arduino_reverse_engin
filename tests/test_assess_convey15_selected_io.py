from copy import deepcopy

from tools.assess_convey15_selected_io import assess, run


SHA_A = 'a' * 64
SHA_B = 'b' * 64
TOL = 20e-6


def fixture():
    ref = [.09, .12]
    slow = [.1046, .135]
    gpio0 = {'status': 'diagnostic_only', 'original_sha256': SHA_A,
             'candidate_sha256': SHA_B, 'tolerance_s': TOL,
             'signal': 'mega2560-63-PORTD7',
             'sides': {'original': {'observed': True, 'transitions': [
                 {'first_edge_s': x} for x in ref]},
                 'reconstructed': {'observed': True, 'transitions': [
                     {'first_edge_s': x} for x in slow]}},
             'selected_output_edge_times_within_tolerance': False}
    p1 = {'status': 'diagnostic_only', 'original_sha256': SHA_A,
          'candidate_sha256': SHA_B, 'boundary_status': 'diagnostic_only',
          'reference_observed': True, 'candidate_observed': True,
          'axis0_negative_control_edges': {'original': [], 'reconstructed': []},
          'reference_edges_s': ref, 'candidate_edges_s': slow,
          'selected_edge_within_tolerance': False}
    uart = {'original_sha256': SHA_A, 'candidate_sha256': SHA_B,
            'full_uart_match': True,
            'candidate_minus_reference_s': {'I6': {'start_ps': .0058},
                                            'G5 S1000': {'start_ps': .0165}}}
    def scenario(inputs, pins):
        return {'tolerance_s': TOL, 'serial': {'inputs': [{'text': x} for x in inputs]},
                'channels': {pin: pin for pin in pins}}
    kwargs = dict(original_sha=SHA_A, product_sha=SHA_B, uart=uart,
                  gpio0=gpio0, axis1={'product': p1},
                  scenario0=scenario(['G26 S0 P0\n', 'G26 S1 P0\n'], ['mega2560-63-PORTD7']),
                  scenario1=scenario(['G26 S0 P1\n', 'G26 S1 P1\n'],
                                     ['mega2560-63-PORTD7', 'mega2560-63-PORTF2']),
                  scenario_uart=scenario(['I6\n', 'G5 S1000\n'], []))
    return kwargs


def test_selected_io_violations_are_fail_not_successful_ci_or_unverified():
    data = fixture()
    result = assess(**data)
    assert result['status'] == 'fail' and result['equivalence_proven'] is False
    assert len(result['failures']) == 4
    assert result['gpio']['G26 P0/D38']['selected_edge_deltas_s'][0] > .014
    assert result['uart']['I6']['first_tx_delta_s'] > .005
    # Even a selected pass is explicitly narrower than full firmware equivalence.
    good = deepcopy(data)
    for target in (good['gpio0'], good['axis1']['product']):
        target['selected_output_edge_times_within_tolerance' if target is good['gpio0']
               else 'selected_edge_within_tolerance'] = True
    good['gpio0']['sides']['reconstructed']['transitions'] = [
        {'first_edge_s': x + .000001} for x in [.09, .12]]
    good['axis1']['product']['candidate_edges_s'] = [.090001, .120001]
    good['uart']['candidate_minus_reference_s']['I6']['start_ps'] = 1e-6
    good['uart']['candidate_minus_reference_s']['G5 S1000']['start_ps'] = 1e-6
    passed = assess(**good)
    assert passed['status'] == 'selected_contract_pass_only'
    assert passed['equivalence_proven'] is False


def test_missing_wiring_wrong_hex_missing_edge_or_unattested_quiet_control_fail_closed(tmp_path):
    data = fixture()
    changes = (
        lambda d: d['gpio0'].update(candidate_sha256='f' * 64),
        lambda d: d['axis1']['product']['candidate_edges_s'].pop(),
        lambda d: d['axis1']['product']['axis0_negative_control_edges']['original'].append([.1, 1]),
        lambda d: d['scenario1']['channels'].pop('mega2560-63-PORTF2'),
        lambda d: d['uart'].update(full_uart_match=False),
        lambda d: d['gpio0'].update(selected_output_edge_times_within_tolerance=True),
        lambda d: d['scenario_uart'].update(tolerance_s=.1),
    )
    for change in changes:
        broken = deepcopy(data)
        change(broken)
        assert assess(**broken)['status'] == 'not_verified'
    assert run(tmp_path)['status'] == 'not_verified'
    assert (tmp_path / 'selected-io-verdict.json').is_file()
