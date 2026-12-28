"""Optional full-PC G26 review on unchanged product/reference HEX.

Replay exact post-ready UART-to-GPIO windows from the previously attested
G26 scenario. Require full UART/VCD same-HEX repeats and earlier top-2048 PC
prefixes. Missing coverage or changed anchors is NOT_VERIFIED, not a timing
optimization or evidence of general firmware equivalence.
"""
from __future__ import annotations

import json
import os
from pathlib import Path

from core.emulator.simulide_automation import validate_pc_irq_partition
from core.emulator.simulide_controller import SimulIDEError
from tools.audit_avr_helper_pc_intervals import audit
from tools.assess_terminal_gpio_contract import write_assessment as assess_gpio
from tools.compare_simulide_pair import compare
from tools.profile_pc_latency_windows import write_assessment as assess_pcs
from tools.segment_terminal_gpio_latency import write_segmentation
from tools.summarize_simulide_baseline import summarize_run


def assess_repeat(previous_report: dict, current_report: dict, previous: dict,
                  current: dict, samples: list[dict]) -> None:
    """Refuse changed stimuli, selected capture or full-PC replay anchors."""
    if (previous['status'] != 'diagnostic_only' or current['status'] != 'diagnostic_only' or
            previous['original_sha256'] != current['original_sha256'] or
            previous['candidate_sha256'] != current['candidate_sha256'] or
            len(previous['rows']) != 4 or len(current['rows']) != 4 or len(samples) != 4 or
            [(r['firmware'], r['command_index']) for r in previous['rows']] !=
            [(s, i) for s in ('original', 'reconstructed') for i in range(2)]):
        raise ValueError('G26 previous/current HEX identity or ordered four windows missing')
    for key in ('runner_binary_sha256', 'circuit_source_sha256'):
        if previous_report[key] != current_report[key]:
            raise ValueError('G26 runner or circuit changed during same-HEX replay')
    for index, side in enumerate(('original', 'reconstructed')):
        sha = previous['original_sha256' if index == 0 else 'candidate_sha256']
        if any(report['runs'][index]['request']['firmware_sha256'] != sha
               for report in (previous_report, current_report)):
            raise ValueError('G26 previous/current request HEX differs from assessed image')
        for key in (f'serial_{side}_hex', f'serial_{side}_time_ps'):
            if previous_report[key] != current_report[key]:
                raise ValueError('G26 same-HEX UART bytes/timestamps changed')
        for key in ('signals',):
            if previous_report[side][key] != current_report[side][key]:
                raise ValueError('G26 same-HEX VCD selected signal capture changed')
    def stable_plan(report: dict) -> dict:
        return {k: v for k, v in report['scenario'].items()
                if k not in ('pc_time_top_limit', 'pc_time_irq_partition')}
    if stable_plan(previous_report) != stable_plan(current_report):
        raise ValueError('G26 replay scenario changed beyond requested PC histogram limit')
    for old, new, sample in zip(previous['rows'], current['rows'], samples):
        if (old['firmware'] != new['firmware'] or old['command_index'] != new['command_index'] or
                old['total_steps'] != new['total_steps'] or
                old['top_pcs'] != new['top_pcs'][:len(old['top_pcs'])] or
                sample['total_steps'] != new['total_steps'] or
                sample['other_steps'] or sample['other_scheduled_cycles']):
            raise ValueError('G26 top-2048 PC prefix or full PC coverage changed')


def run(root: Path) -> dict:
    result = {'status': 'not_verified', 'equivalence_proven': False}
    out = root / 'terminal-gpio-contract/pc-full'
    out.mkdir(parents=True, exist_ok=True)
    try:
        base = root / 'terminal-gpio-contract'
        previous = json.loads((base / 'pc-top2048/histograms.json').read_text())
        pair_dir = base / 'pc-top2048/pair'
        saved_manifest = json.loads((pair_dir / 'comparison.json').read_text())
        reports = list(pair_dir.glob('*/report.json'))
        if (len(reports) != 1 or saved_manifest.get('status') == 'not_verified' or
                Path(saved_manifest['report_path']).resolve() != reports[0].resolve()):
            raise ValueError('Unique prior G26 same-HEX replay report not attested')
        previous_report = json.loads(reports[0].read_text())
        baseline = json.loads((base / 'rx-gpio-boundaries.json').read_text())
        plan = json.loads((base / 'pc-top2048/scenario.json').read_text())
        if (plan.get('pc_time_top_limit') != 2048 or len(plan['pc_time_windows']) != 4 or
                baseline['status'] != 'diagnostic_only'):
            raise ValueError('Attested four-window G26 top-2048 replay required')
        plan.update(pc_time_top_limit=16384, pc_time_irq_partition=True)
        scenario = out / 'scenario.json'
        scenario.write_text(json.dumps(plan, indent=2) + '\n')
        runner = root / 'simulide-sr2/build-managed/executables/SimulIDE_1.1.0-SR2/simulide'
        circuit = root / 'pair-setup/circuit.sim1'
        original = root / 'reference/convey15.hex'
        candidate = root / 'current-candidate/candidate.hex'
        manifest = compare(runner, circuit, 'mega2560-63', 'atmega2560', original,
                           candidate, scenario, out / 'pair', timeout_s=120)
        if manifest['status'] == 'not_verified':
            raise ValueError('G26 full-PC pair unavailable: ' + str(manifest.get('error')))
        measured = summarize_run(runner=runner, circuit=circuit, original=original,
                                 candidate=candidate, scenario=scenario,
                                 manifest=out / 'pair/comparison.json')
        report = json.loads(Path(manifest['report_path']).read_text())
        if not report['serial_matched']:
            raise ValueError('G26 full captured UART bytes differ from reference')
        gpio = assess_gpio(measured, report, out / 'gpio.json', signal='mega2560-63-PORTD7',
                           transitions=[{'input_index': 0, 'before': 0, 'after': 1,
                                         'uart_response': 'G26: axis 0 driver=OFF'},
                                        {'input_index': 1, 'before': 1, 'after': 0,
                                         'uart_response': 'G26: axis 0 driver=ON'}],
                           max_latency_s=.08)
        if gpio['status'] != 'diagnostic_only' or not all(
                gpio['sides'][s]['observed'] for s in ('original', 'reconstructed')) or any(
                report[f'physical_sp_{s}']['outside_sram_count'] for s in ('original', 'reconstructed')):
            raise ValueError('G26 full replay GPIO or physical SP not attested')
        replay = write_segmentation(measured, report, gpio, out / 'boundaries.json')
        labels = [{'firmware': side, 'command_index': i}
                  for side in ('original', 'reconstructed') for i in range(2)]
        current = assess_pcs(baseline, replay, labels, report,
                             measured['original_sha256'], measured['candidate_sha256'],
                             out / 'histograms.json')
        samples = [validate_pc_irq_partition(report['runs'][i // 2]['response'],
                   plan['pc_time_windows'], report['runs'][i // 2]['response']['flash_size_words'],
                   top_limit=16384)['windows'][i] for i in range(4)]
        assess_repeat(previous_report, report, previous, current, samples)
        raw = {'status': 'diagnostic_only', 'candidate_sha256': current['candidate_sha256'],
               'rows': [{**row, **{k: sample[k] for k in ('total_scheduled_cycles',
                         'top_pc_scheduled_cycles', 'other_scheduled_cycles')}}
                        for row, sample in zip(current['rows'], samples)]}
        summary = {'status': 'diagnostic_only', 'candidate_sha256': current['candidate_sha256'],
                   'candidate_pc_coverage_complete': True,
                   'rows': [{'firmware': r['firmware'], 'command': str(r['command_index']),
                             'total_steps': r['total_steps'],
                             'total_scheduled_cycles': r['total_scheduled_cycles']}
                            for r in raw['rows']]}
        for row, checked in zip(raw['rows'], summary['rows']):
            row['command'] = checked['command']
        (out / 'scheduled-windows.json').write_text(json.dumps(raw, indent=2) + '\n')
        mapping = json.loads((root / 'uart-command-pc/full/source/attribution.json').read_text())
        budgets = audit(debug_elf=root / 'uart-command-pc/full/source/debug.elf',
                        mapping=mapping, windows=raw, summary=summary)
        if budgets['status'] != 'diagnostic_only':
            raise ValueError('G26 exact-Flash helper budget NOT_VERIFIED: ' + str(budgets.get('reason')))
        result.update(status='diagnostic_only', candidate_sha256=current['candidate_sha256'],
                      original_sha256=current['original_sha256'], same_hex_exact_repeat=True,
                      selected_gpio_within_tolerance=gpio['selected_output_edge_times_within_tolerance'],
                      symbol_pc_intervals=budgets['symbol_pc_intervals'], rows=budgets['rows'],
                      irq_partition=[s['irq_partition'] for s in samples],
                      scope='Selected post-ready G26 axis-0 UART-to-GPIO windows on same product HEX; '
                            'complete PC location budgets, not exclusive helper cost, optimization, '
                            'all-output verification or original-to-C++ equivalence.')
    except (KeyError, TypeError, ValueError, OSError, IndexError, SimulIDEError) as exc:
        result['reason'] = f'{type(exc).__name__}: {exc}'[:500]
    (out / 'summary.json').write_text(json.dumps(result, indent=2) + '\n')
    return result


if __name__ == '__main__':
    print(json.dumps(run(Path(os.environ['RUNNER_TEMP']))))
