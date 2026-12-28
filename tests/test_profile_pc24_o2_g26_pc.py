"""Refuse stale UART/VCD, runner, circuit, source or same-HEX variant anchors."""
from copy import deepcopy
import hashlib
import json
import shutil

import pytest

from tools.profile_pc24_o2_g26_pc import run, validate_prior, validate_repeat


def _reports():
    prior = {'runner_binary_sha256': 'runner', 'circuit_source_sha256': 'circuit',
             'scenario': {'duration_s': .1, 'serial': {'inputs': [{'text': 'G26 S0 P0\n'},
                                                         {'text': 'G26 S1 P0\n'}]}},
             'serial_matched': True, 'runs': [{'request': {'firmware_sha256': 'a'}},
                                              {'request': {'firmware_sha256': 'b'}}]}
    for side in ('original', 'reconstructed'):
        prior[side] = {'signals': {'pin': [{'state': 0}, {'state': 1}]}}
        prior[f'serial_{side}_hex'] = '4142'
        prior[f'serial_{side}_time_ps'] = [1, 2]
    current = deepcopy(prior)
    current['scenario'].update(pc_time_windows=[{'start_s': .01, 'end_s': .03}] * 4,
                               pc_time_top_limit=16384, pc_time_irq_partition=True)
    for side in ('original', 'reconstructed'):
        current[f'physical_sp_{side}'] = {'outside_sram_count': 0}
    return prior, current


def test_exact_variant_replay_cannot_change_scenario_or_io():
    prior, current = _reports()
    plan = current['scenario']
    validate_repeat(prior, current, plan, 'a', 'b')
    for mutate in (
        lambda p, c: c.update(runner_binary_sha256='other'),
        lambda p, c: c['serial_reconstructed_time_ps'].append(3),
        lambda p, c: c['original']['signals']['pin'].append({'state': 2}),
        lambda p, c: c['runs'][1]['request'].update(firmware_sha256='wrong'),
        lambda p, c: c['scenario'].update(duration_s=.2),
        lambda p, c: c['scenario'].update(pc_time_top_limit=2048),
        lambda p, c: c['physical_sp_original'].update(outside_sram_count=1),
    ):
        left, right = deepcopy((prior, current))
        mutate(left, right)
        with pytest.raises(ValueError):
            validate_repeat(left, right, plan, 'a', 'b')


def test_prior_source_sha_and_gpio_identity_must_match(tmp_path):
    base = tmp_path / 'pc24-atomic-o2-trial'
    (base / 'active-gpio/pair/one').mkdir(parents=True)
    (tmp_path / 'reference').mkdir()
    (tmp_path / 'current-candidate').mkdir()
    original = tmp_path / 'reference/convey15.hex'
    product = tmp_path / 'current-candidate/candidate.hex'
    variant = base / 'fastpath.hex'
    source = base / 'generated.cpp'
    for file, value in ((original, 'original'), (product, 'product'),
                        (variant, 'variant'), (source, 'generated')):
        file.write_text(value)
    a, b, c = (hashlib.sha256(f.read_bytes()).hexdigest() for f in (original, product, variant))
    prior, _ = _reports()
    prior['runs'][0]['request']['firmware_sha256'] = a
    prior['runs'][1]['request']['firmware_sha256'] = c
    prior['serial_matched'] = True
    report = base / 'active-gpio/pair/one/report.json'
    report.write_text(json.dumps(prior))
    combined = {'status': 'diagnostic_only', 'variant_sha256': c,
                'active_g26': {'variant_sha256': c, 'selected_gpio_within_tolerance': False,
                               'same_hex_control': {'same_hex_exact_repeat': True}},
                'uart': {'same_hex_control': {'same_hex_exact_repeat': True}}}
    trial = {'status': 'built_unverified', 'variant_sha256': c, 'baseline_sha256': b}
    uart = {'status': 'diagnostic_only', 'variant_sha256': c}
    gpio = {'status': 'diagnostic_only', 'candidate_sha256': c, 'original_sha256': a,
            'sides': {'original': {'observed': True}, 'reconstructed': {'observed': True}}}
    bounds = {'status': 'diagnostic_only', 'candidate_sha256': c, 'original_sha256': a}
    identity = {'candidate_sha256': c, 'generated_sha256': hashlib.sha256(source.read_bytes()).hexdigest()}
    files = {'combined.json': combined, 'experiment.json': trial, 'summary.json': uart,
             'source_identity.json': identity, 'active-gpio/assessment.json': gpio,
             'active-gpio/rx-gpio-boundaries.json': bounds,
             'active-gpio/pair/comparison.json': {'status': 'mismatch', 'report_path': str(report)}}
    for path, data in files.items():
        (base / path).write_text(json.dumps(data))
    assert validate_prior(tmp_path)[0] == combined
    source.write_text('changed')
    with pytest.raises(ValueError, match='attested'):
        validate_prior(tmp_path)
    assert run(tmp_path)['status'] == 'not_verified'
    with pytest.raises(ValueError, match='Unknown'):
        run(tmp_path, trial_dir='../unattested')
    assert run(tmp_path, trial_dir='stack8-atomic-trial')['status'] == 'not_verified'
    stack = tmp_path / 'stack8-atomic-trial'
    assert stack.is_dir()
    source.write_text('generated')
    shutil.copytree(base, stack, dirs_exist_ok=True)
    stack_combined = dict(combined, previous_pc24_o2_sha256=c)
    (stack / 'combined.json').write_text(json.dumps(stack_combined))
    (stack / 'active-gpio/pair/comparison.json').write_text(json.dumps({
        'status': 'mismatch', 'report_path': str(stack / 'active-gpio/pair/one/report.json')}))
    assert validate_prior(tmp_path, trial_dir='stack8-atomic-trial')[0] == stack_combined
    stack_combined['previous_pc24_o2_sha256'] = 'wrong'
    (stack / 'combined.json').write_text(json.dumps(stack_combined))
    with pytest.raises(ValueError, match='parent exact HEX'):
        validate_prior(tmp_path, trial_dir='stack8-atomic-trial')
