"""Cross-check attested stack fast-path HEX on independently wired active axis-1.

The G26 axis-0 scenario is not enough to license a product change. This uses
the separately attested D56/A2-to-PORTF2 circuit and a quiet axis-0 negative
control. Quiet control is inconclusive for waveform equality, not a PASS;
exact same-HEX UART timestamps and VCD structures are still required.
"""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path

from core.emulator.simulide_automation import SimulIDEAutomation
from tools.assess_terminal_gpio_contract import write_assessment
from tools.compare_simulide_pair import compare
from tools.segment_terminal_gpio_latency import write_segmentation
from tools.summarize_simulide_baseline import summarize_run


def run(root: Path, *, trial_dir: str = 'pc24-atomic-trial') -> dict:
    if trial_dir not in ('pc24-atomic-trial', 'pc24-atomic-o2-trial', 'pc24-atomic-o3-trial', 'stack8-atomic-trial', 'stack8-o3-trial', 'g26-data-guard-trial', 'g26-data-guard-full-trial'):
        raise ValueError('Unknown separately audited PC24 variant directory')
    out = root / trial_dir / 'axis1'
    out.mkdir(parents=True, exist_ok=True)
    trial = json.loads((root / trial_dir / 'combined.json').read_text())
    previous = json.loads((root / 'g26-axis1/summary.json').read_text())['product']
    scenario = root / 'g26-axis1/scenario.json'
    plan = json.loads(scenario.read_text())
    if (trial['status'] != 'diagnostic_only' or
            previous['status'] != 'diagnostic_only' or
            previous['candidate_sha256'] != trial['uart']['baseline_sha256'] or
            not previous['reference_observed'] or not previous['candidate_observed'] or
            [e['text'] for e in plan['serial']['inputs']] != ['G26 S0 P1\n', 'G26 S1 P1\n'] or
            'mega2560-63-PORTF2' not in plan['channels'] or
            'mega2560-63-PORTD7' not in plan['channels']):
        raise ValueError('Prior active axis-1 and quiet axis-0 circuit contract unavailable')
    original = root / 'reference/convey15.hex'
    variant = root / trial_dir / 'fastpath.hex'
    if hashlib.sha256(variant.read_bytes()).hexdigest() != trial['variant_sha256']:
        raise ValueError('Axis-1 PC24 HEX differs from axis-0/UART variant')
    runner = root / 'simulide-sr2/build-managed/executables/SimulIDE_1.1.0-SR2/simulide'
    circuit = root / 'pair-setup/circuit.sim1'
    manifest = compare(runner, circuit, 'mega2560-63', 'atmega2560', original,
                       variant, scenario, out / 'pair', timeout_s=120)
    if manifest['status'] == 'not_verified':
        raise ValueError('PC24 axis-1 pair NOT_VERIFIED: ' + str(manifest.get('error')))
    report = json.loads(Path(manifest['report_path']).read_text())
    measured = summarize_run(runner=runner, circuit=circuit, original=original,
                             candidate=variant, scenario=scenario,
                             manifest=out / 'pair/comparison.json')
    transitions = [{'input_index': i, 'before': i % 2, 'after': 1 - i % 2,
                    'uart_response': f'G26: axis 1 driver={"OFF" if i == 0 else "ON"}'}
                   for i in range(2)]
    assessment = write_assessment(measured, report, out / 'assessment.json',
                                  signal='mega2560-63-PORTF2', transitions=transitions,
                                  max_latency_s=.08)
    bounds = write_segmentation(measured, report, assessment, out / 'boundaries.json')
    pin = 'mega2560-63-PORTF2'
    quiet = 'mega2560-63-PORTD7'
    if (assessment['status'] != 'diagnostic_only' or bounds['status'] != 'diagnostic_only' or
            not report['serial_matched'] or
            not all(assessment['sides'][s]['observed'] for s in ('original', 'reconstructed')) or
            measured['original_sha256'] != previous['original_sha256'] or
            measured['candidate_sha256'] != trial['variant_sha256'] or
            [e['first_edge_s'] for e in assessment['sides']['original']['transitions']] !=
                previous['reference_edges_s'] or
            any(report[f'physical_sp_{s}']['outside_sram_count'] for s in ('original', 'reconstructed')) or
            any([edge for edge in report[s]['signals'][quiet]['edges']
                 if plan['serial']['inputs'][0]['time_s'] <= edge[0] < plan['duration_s']]
                for s in ('original', 'reconstructed'))):
        raise ValueError('PC24 axis-1 UART/selected GPIO/quiet control/physical SP NOT_VERIFIED')
    repeated = SimulIDEAutomation(runner).verify(circuit, 'mega2560-63', 'atmega2560',
                                                  variant, variant, plan, out / 'same-hex')['report']
    if (repeated['runner_binary_sha256'] != report['runner_binary_sha256'] or
            repeated['circuit_source_sha256'] != report['circuit_source_sha256'] or
            repeated['mismatch_count'] != 0 or repeated['serial_matched'] is not True or
            any(channel != quiet for channel in repeated['inconclusive_channels']) or
            any(x['request']['firmware_sha256'] != trial['variant_sha256']
                for x in repeated['runs']) or
            any(repeated[f'serial_{s}_hex'] != report['serial_reconstructed_hex'] or
                repeated[f'serial_{s}_time_ps'] != report['serial_reconstructed_time_ps'] or
                repeated[s]['signals'] != report['reconstructed']['signals']
                for s in ('original', 'reconstructed'))):
        raise ValueError('PC24 axis-1 same-HEX repeat/quiet control NOT_VERIFIED')
    result = {'status': 'diagnostic_only', 'equivalence_proven': False,
              'candidate_sha256': trial['variant_sha256'],
              'same_hex_uart_and_vcd_exact_repeat': True,
              'axis0_no_post_input_edges': True,
              'same_hex_inconclusive_channels': repeated['inconclusive_channels'],
              'selected_axis1_within_tolerance': assessment['selected_output_edge_times_within_tolerance'],
              'selected_edge_deltas_s': [x['first_edge_s'] - y['first_edge_s']
                                         for x, y in zip(assessment['sides']['reconstructed']['transitions'],
                                                         assessment['sides']['original']['transitions'])],
              'product_selected_edge_deltas_s': [x - y for x, y in zip(
                  previous['candidate_edges_s'], previous['reference_edges_s'])],
              'scope': 'Distinct selected axis-1 PORTF2 and quiet axis-0 PORTD7 control on same variant '
                       'HEX, post-ready terminal, full UART/selected GPIO and same-HEX repeats; '
                       'not all outputs, generic I/O equivalence or an exclusive helper cost.'}
    (out / 'summary.json').write_text(json.dumps(result, indent=2) + '\n')
    return result


if __name__ == '__main__':
    print(json.dumps(run(Path(os.environ['RUNNER_TEMP']))))
