"""Own-HEX full-PC residual after the *attested* guarded-PC24 + O2 trial.

The previously measured variant boundaries, UART, VCD, runner, circuit and
both HEXs must replay unchanged. Full PC location cycles and exact-Flash DWARF
are diagnostic only: IRQ entry can be charged at a preceding PC, and neither
symbol names nor cross-HEX cycle ratios are exclusive costs or equivalence.
"""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path

from core.emulator.simulide_automation import validate_pc_irq_partition
from tools.assess_terminal_gpio_contract import write_assessment as assess_gpio
from tools.attribute_pc_latency_windows import attribute_window_lines
from tools.compare_simulide_pair import compare
from tools.profile_pc_latency_windows import prepare_windows, write_assessment as assess_pc
from tools.segment_terminal_gpio_latency import write_segmentation
from tools.summarize_simulide_baseline import summarize_run


def validate_prior(root: Path, *, trial_dir: str = 'pc24-atomic-o2-trial') -> tuple[dict, dict, dict, dict]:
    if trial_dir not in ('pc24-atomic-o2-trial', 'stack8-atomic-trial'):
        raise ValueError('Unknown sequential trial')
    base = root / trial_dir
    combined = json.loads((base / 'combined.json').read_text())
    trial = json.loads((base / 'experiment.json').read_text())
    uart = json.loads((base / 'summary.json').read_text())
    gpio = json.loads((base / 'active-gpio/assessment.json').read_text())
    bounds = json.loads((base / 'active-gpio/rx-gpio-boundaries.json').read_text())
    prior_manifest = json.loads((base / 'active-gpio/pair/comparison.json').read_text())
    reports = list((base / 'active-gpio/pair').glob('*/report.json'))
    if (len(reports) != 1 or Path(prior_manifest['report_path']).resolve() != reports[0].resolve()):
        raise ValueError('One uniquely attested prior two-HEX report required')
    report = json.loads(reports[0].read_text())
    variant = base / 'fastpath.hex'
    original = root / 'reference/convey15.hex'
    product = root / 'current-candidate/candidate.hex'
    source = base / 'generated.cpp'
    identity = json.loads((base / 'source_identity.json').read_text())
    if trial_dir == 'stack8-atomic-trial':
        parent = json.loads((root / 'pc24-atomic-o2-trial/combined.json').read_text())
        if (parent['status'] != 'diagnostic_only' or
                combined['previous_pc24_o2_sha256'] != parent['variant_sha256'] or
                parent['variant_sha256'] != hashlib.sha256(
                    (root / 'pc24-atomic-o2-trial/fastpath.hex').read_bytes()).hexdigest()):
            raise ValueError('Byte-stack parent exact HEX association unavailable')
    if (combined['status'] != 'diagnostic_only' or trial['status'] != 'built_unverified' or
            uart['status'] != 'diagnostic_only' or gpio['status'] != bounds['status'] or
            gpio['status'] != 'diagnostic_only' or
            not (combined['variant_sha256'] == trial['variant_sha256'] ==
                 uart['variant_sha256'] == gpio['candidate_sha256'] ==
                 bounds['candidate_sha256'] == identity['candidate_sha256'] ==
                 hashlib.sha256(variant.read_bytes()).hexdigest()) or
            not (trial['baseline_sha256'] == hashlib.sha256(product.read_bytes()).hexdigest()) or
            not (gpio['original_sha256'] == bounds['original_sha256'] ==
                 hashlib.sha256(original.read_bytes()).hexdigest()) or
            identity['generated_sha256'] != hashlib.sha256(source.read_bytes()).hexdigest() or
            combined['active_g26']['variant_sha256'] != gpio['candidate_sha256'] or
            combined['active_g26']['selected_gpio_within_tolerance'] is not False or
            combined['uart']['same_hex_control']['same_hex_exact_repeat'] is not True or
            combined['active_g26']['same_hex_control']['same_hex_exact_repeat'] is not True or
            any(not gpio['sides'][side]['observed'] for side in ('original', 'reconstructed')) or
            prior_manifest['status'] == 'not_verified' or not report['serial_matched'] or
            any(report['runs'][i]['request']['firmware_sha256'] != sha for i, sha in
                enumerate((gpio['original_sha256'], gpio['candidate_sha256'])))):
        raise ValueError('Prior sequential variant source/HEX/active GPIO not attested')
    return combined, gpio, bounds, report


def validate_repeat(prior: dict, current: dict, plan: dict, original_sha: str,
                    candidate_sha: str) -> None:
    if (prior['runner_binary_sha256'] != current['runner_binary_sha256'] or
            prior['circuit_source_sha256'] != current['circuit_source_sha256'] or
            prior['scenario'] != {k: v for k, v in current['scenario'].items()
                                  if k not in ('pc_time_windows', 'pc_time_top_limit',
                                               'pc_time_irq_partition')} or
            current['scenario']['pc_time_windows'] != plan['pc_time_windows'] or
            current['scenario']['pc_time_top_limit'] != 16384 or
            current['scenario']['pc_time_irq_partition'] is not True or
            not prior['serial_matched'] or not current['serial_matched'] or
            any(prior[key] != current[key] for key in ('serial_original_hex',
                                                      'serial_original_time_ps',
                                                      'serial_reconstructed_hex',
                                                      'serial_reconstructed_time_ps')) or
            any(prior[side]['signals'] != current[side]['signals'] for side in ('original', 'reconstructed')) or
            any(current['runs'][i]['request']['firmware_sha256'] != sha for i, sha in
                enumerate((original_sha, candidate_sha))) or
            any(current[f'physical_sp_{side}']['outside_sram_count'] for side in ('original', 'reconstructed'))):
        raise ValueError('Variant full-PC replay changed same-HEX UART/VCD/runner/circuit/SP/scenario')


def run(root: Path, *, trial_dir: str = 'pc24-atomic-o2-trial') -> dict:
    if trial_dir not in ('pc24-atomic-o2-trial', 'stack8-atomic-trial'):
        raise ValueError('Unknown sequential trial')
    out = root / trial_dir / 'g26-pc-full'
    out.mkdir(parents=True, exist_ok=True)
    result = {'status': 'not_verified', 'equivalence_proven': False}
    try:
        combined, baseline_gpio, baseline_bounds, previous = validate_prior(root, trial_dir=trial_dir)
        base = root / trial_dir
        plan = json.loads((base / 'active-gpio/scenario.json').read_text())
        if (plan != previous['scenario'] or
                [x['text'] for x in plan['serial']['inputs']] != ['G26 S0 P0\n', 'G26 S1 P0\n']):
            raise ValueError('Original post-ready G26 trial scenario changed')
        plan, labels = prepare_windows(plan, baseline_bounds)
        plan.update(pc_time_top_limit=16384, pc_time_irq_partition=True)
        scenario = out / 'scenario.json'
        scenario.write_text(json.dumps(plan, indent=2) + '\n')
        runner = root / 'simulide-sr2/build-managed/executables/SimulIDE_1.1.0-SR2/simulide'
        circuit = root / 'pair-setup/circuit.sim1'
        original = root / 'reference/convey15.hex'
        variant = base / 'fastpath.hex'
        manifest = compare(runner, circuit, 'mega2560-63', 'atmega2560', original,
                           variant, scenario, out / 'pair', timeout_s=120)
        if manifest['status'] == 'not_verified':
            raise ValueError('Distinct-HEX variant PC replay unavailable: ' + str(manifest.get('error')))
        measured = summarize_run(runner=runner, circuit=circuit, original=original,
                                 candidate=variant, scenario=scenario,
                                 manifest=out / 'pair/comparison.json')
        report = json.loads(Path(manifest['report_path']).read_text())
        validate_repeat(previous, report, plan, baseline_gpio['original_sha256'],
                        baseline_gpio['candidate_sha256'])
        transitions = baseline_gpio['transitions']
        gpio = assess_gpio(measured, report, out / 'gpio.json',
                           signal=baseline_gpio['signal'], transitions=transitions,
                           max_latency_s=baseline_gpio['max_latency_s'])
        replay = write_segmentation(measured, report, gpio, out / 'boundaries.json')
        if (gpio['status'] != replay['status'] or gpio['status'] != 'diagnostic_only' or
                gpio['selected_output_edge_times_within_tolerance'] is not False or
                any(not gpio['sides'][s]['observed'] for s in ('original', 'reconstructed'))):
            raise ValueError('Variant PC replay GPIO or RX boundary NOT_VERIFIED')
        current = assess_pc(baseline_bounds, replay, labels, report,
                            measured['original_sha256'], measured['candidate_sha256'],
                            out / 'histograms.json')
        samples = [validate_pc_irq_partition(report['runs'][i // 2]['response'],
                   plan['pc_time_windows'], report['runs'][i // 2]['response']['flash_size_words'],
                   top_limit=16384)['windows'][i] for i in range(4)]
        if current['status'] != 'diagnostic_only' or any(
                sample['other_steps'] or sample['other_scheduled_cycles'] or
                sample['total_steps'] != row['total_steps'] for sample, row in zip(samples, current['rows'])):
            raise ValueError('Complete own-HEX full PC/IRQ coverage missing')
        full = {'status': 'diagnostic_only', 'candidate_sha256': measured['candidate_sha256'],
                'rows': [{**row, 'total_scheduled_cycles': sample['total_scheduled_cycles'],
                          'top_pc_scheduled_cycles': sample['top_pc_scheduled_cycles'],
                          'other_scheduled_cycles': sample['other_scheduled_cycles']}
                         for row, sample in zip(current['rows'], samples)]}
        (out / 'pc-windows.json').write_text(json.dumps(full, indent=2) + '\n')
        mapping = attribute_window_lines(variant, base / 'generated.cpp', full,
                                         out / 'source', max_pcs=32768)
        if mapping['status'] != 'diagnostic_only' or mapping['debug_flash_identical'] is not True:
            raise ValueError('Exact-Flash variant DWARF unavailable: ' + str(mapping.get('reason')))
        result.update(status='diagnostic_only', original_sha256=measured['original_sha256'],
                      candidate_sha256=measured['candidate_sha256'],
                      trial_dir=trial_dir,
                      previous_guarded_o2_sha256=(combined.get('previous_pc24_o2_sha256')
                                                  if trial_dir == 'stack8-atomic-trial'
                                                  else combined['variant_sha256']),
                      same_hex_uart_vcd_exact_repeat=True, selected_gpio_within_tolerance=False,
                      rows=[{'command': row['command_index'], 'firmware': row['firmware'],
                             'total_steps': row['total_steps'],
                             'total_scheduled_cycles': sample['total_scheduled_cycles'],
                             'irq_partition': sample['irq_partition']}
                            for row, sample in zip(current['rows'], samples)],
                      variant_source_associations=[{
                          'command': window['command_index'],
                          'ranked_scheduled_cycles': window['scheduled_cycle_associations']['ranked_scheduled_cycles'],
                          'mapped_cpp_scheduled_cycles': window['scheduled_cycle_associations']['mapped_cpp_scheduled_cycles'],
                          'unmapped_ranked_scheduled_cycles': window['scheduled_cycle_associations']['unmapped_ranked_scheduled_cycles'],
                          'top_cpp_scheduled_cycle_associations':
                              window['scheduled_cycle_associations']['top_cpp_scheduled_cycle_associations'],
                          'top_function_pc_locations':
                              window['scheduled_cycle_associations']['function_scheduled_cycle_associations'][:8]}
                          for window in mapping['windows']],
                      scope='Attested sequential ' + trial_dir + ' variant, unchanged product/reference, '
                            'attested same-HEX UART/VCD/SP/GPIO and complete own-HEX PC/IRQ replay; '
                            'exact-Flash line/symbol locations are NOT exclusive costs, physical timing, '
                            'general I/O equivalence or a new optimization.')
    except (OSError, KeyError, TypeError, ValueError, IndexError) as exc:
        result['reason'] = f'{type(exc).__name__}: {exc}'[:500]
    (out / 'summary.json').write_text(json.dumps(result, indent=2) + '\n')
    return result


if __name__ == '__main__':
    import argparse
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--trial-dir', choices=('pc24-atomic-o2-trial', 'stack8-atomic-trial'),
                        default='pc24-atomic-o2-trial')
    args = parser.parse_args()
    print(json.dumps(run(Path(os.environ['RUNNER_TEMP']), trial_dir=args.trial_dir),
                     ensure_ascii=False))
