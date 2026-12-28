import hashlib
import json
from copy import deepcopy

import pytest

from tools.summarize_avr_mem_read_region_trial import audit


def test_retain_read_trial_identity_and_time_arithmetic(tmp_path):
    base = tmp_path / 'mem-read-region-trial'
    source = b'generated variant'
    files = {
        'current-candidate/attestation.json': {'candidate_sha256': 'a' * 64},
        'mem-read-region-trial/experiment.json': {
            'status': 'built_unverified', 'baseline_sha256': 'a' * 64,
            'variant_sha256': 'b' * 64, 'change': 'Only read branch order; product unchanged'},
        'mem-read-region-trial/source_identity.json': {
            'candidate_sha256': 'b' * 64, 'generated_sha256': hashlib.sha256(source).hexdigest()},
        'mem-read-region-trial/summary.json': {
            'status': 'diagnostic_only', 'baseline_sha256': 'a' * 64,
            'variant_sha256': 'b' * 64, 'full_captured_uart_match': True,
            'same_hex_control': {'same_hex_exact_repeat': True, 'firmware_sha256': 'b' * 64},
            'commands': {command: {'variant_minus_product_tx_start_s': -.0001,
                                   'variant_minus_reference_tx_start_s': .0049}
                         for command in ('I6', 'G5 S1000')}},
        'mem-read-region-trial/active-gpio/summary.json': {
            'status': 'diagnostic_only', 'baseline_sha256': 'a' * 64,
            'variant_sha256': 'b' * 64, 'full_captured_uart_match': True,
            'same_hex_control': {'same_hex_exact_repeat': True, 'firmware_sha256': 'b' * 64},
            'selected_gpio_within_tolerance': False,
            'variant_minus_product_selected_edges_s': [-.0001, -.0002],
            'variant_minus_reference': [{'gpio_edge_s': .01}, {'gpio_edge_s': .01}]},
        'uart-command-latency/summary.json': {'product': {
            'candidate_sha256': 'a' * 64, 'candidate_minus_reference_s': {
                command: {'start_ps': .005} for command in ('I6', 'G5 S1000')}}},
    }
    (base / 'generated.cpp').parent.mkdir(parents=True)
    (base / 'generated.cpp').write_bytes(source)
    for name, obj in files.items():
        path = tmp_path / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(obj))
    result = audit(tmp_path)
    assert result['uart'][0]['variant_minus_reference_tx_s'] == .0049
    assert result['equivalence_proven'] is False
    for target, mutate in (
            ('mem-read-region-trial/summary.json',
             lambda x: x['commands']['I6'].update(variant_minus_reference_tx_start_s=.0048)),
            ('mem-read-region-trial/source_identity.json',
             lambda x: x.update(generated_sha256='c' * 64)),
            ('mem-read-region-trial/active-gpio/summary.json',
             lambda x: x['same_hex_control'].update(same_hex_exact_repeat=False))):
        path = tmp_path / target
        original = files[target]
        changed = deepcopy(original)
        mutate(changed)
        path.write_text(json.dumps(changed))
        with pytest.raises(ValueError):
            audit(tmp_path)
        path.write_text(json.dumps(original))
