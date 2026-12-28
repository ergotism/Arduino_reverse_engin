import hashlib
import json
from copy import deepcopy

import pytest

from tools.summarize_avr_virtual_stack_trial import audit


def test_stack_trial_requires_complete_identical_hex_and_consistent_uart_gpio(tmp_path):
    assert audit(tmp_path)['status'] == 'not_verified'
    baseline, variant = 'a' * 64, hashlib.sha256(b'variant').hexdigest()
    originals = {'original': {'observed': True, 'transitions': [
                    {'first_edge_s': .20}, {'first_edge_s': .30}]},
                 'reconstructed': {'observed': True, 'transitions': [
                    {'first_edge_s': .21}, {'first_edge_s': .32}]}}
    data = {
        'current-candidate/attestation.json': {'candidate_sha256': baseline},
        'uart-command-latency/summary.json': {'product': {'candidate_sha256': baseline,
            'candidate_minus_reference_s': {'I6': {'start_ps': .01}, 'G5 S1000': {'start_ps': .01}}}},
        'terminal-gpio-contract/assessment.json': {'status': 'diagnostic_only',
            'candidate_sha256': baseline, 'sides': {'reconstructed': {'transitions': [
                {'first_edge_s': .22}, {'first_edge_s': .33}]}}},
        'stack-o2-g26/experiment.json': {'status': 'built_unverified',
            'baseline_sha256': baseline, 'variant_sha256': variant},
        'stack-o2-g26/assessment.json': {'status': 'diagnostic_only',
            'candidate_sha256': variant, 'sides': originals,
            'selected_output_edge_times_within_tolerance': False},
        'stack-o2-uart-trial/experiment.json': {'status': 'built_unverified',
            'baseline_sha256': baseline, 'variant_sha256': variant},
        'stack-o2-uart-trial/source_identity.json': {'candidate_sha256': variant,
            'generated_sha256': hashlib.sha256(b'source').hexdigest()},
        'stack-o2-uart-trial/summary.json': {'status': 'diagnostic_only',
            'equivalence_proven': False, 'baseline_sha256': baseline,
            'variant_sha256': variant, 'same_variant_as_active_g26_sha256': variant,
            'full_captured_uart_match': True,
            'same_hex_control': {'same_hex_exact_repeat': True, 'firmware_sha256': variant},
            'commands': {command: {'variant_minus_product_tx_start_s': -.001,
                                   'variant_minus_reference_tx_start_s': .009}
                         for command in ('I6', 'G5 S1000')}},
    }
    for name, content in data.items():
        target = tmp_path / name
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(json.dumps(content))
    for name, raw in (('stack-o2-g26/fastpath.hex', b'variant'),
                      ('stack-o2-uart-trial/fastpath.hex', b'variant'),
                      ('stack-o2-uart-trial/generated.cpp', b'source')):
        (tmp_path / name).write_bytes(raw)
    report = audit(tmp_path)
    assert report['status'] == 'diagnostic_only'
    assert report['equivalence_proven'] is False
    assert report['active_g26'][0]['variant_minus_product_s'] == pytest.approx(-.01)
    assert report['uart'][0]['variant_minus_reference_s'] == pytest.approx(.009)
    for name, mutate in (
            ('stack-o2-uart-trial/summary.json',
             lambda obj: obj['commands']['I6'].update(variant_minus_reference_tx_start_s=.008)),
            ('stack-o2-g26/assessment.json',
             lambda obj: obj['sides']['reconstructed'].update(observed=False)),
            ('stack-o2-uart-trial/source_identity.json',
             lambda obj: obj.update(generated_sha256='0' * 64))):
        path = tmp_path / name
        changed = deepcopy(data[name])
        mutate(changed)
        path.write_text(json.dumps(changed))
        with pytest.raises(ValueError):
            audit(tmp_path)
        path.write_text(json.dumps(data[name]))
    (tmp_path / 'stack-o2-g26/fastpath.hex').write_bytes(b'other')
    with pytest.raises(ValueError):
        audit(tmp_path)
