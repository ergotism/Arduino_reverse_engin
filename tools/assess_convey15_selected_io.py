"""Fail-closed *selected* original/product I/O verdict, never firmware equivalence.

This joins separately attested post-ready first-TX I6/G5 and two active G26
GPIO axes. A diagnostic workflow can exit SUCCESS while this verdict is FAIL.
No tolerance is fitted to traces, and quiet-axis control is not a GPIO PASS.
"""
from __future__ import annotations

import hashlib
import json
import math
import os
from pathlib import Path


def assess(*, original_sha: str, product_sha: str, uart: dict,
           gpio0: dict, axis1: dict, scenario0: dict, scenario1: dict,
           scenario_uart: dict) -> dict:
    result = {'status': 'not_verified', 'equivalence_proven': False,
              'original_sha256': original_sha, 'candidate_sha256': product_sha,
              'reason': None, 'failures': []}
    try:
        p1 = axis1['product']
        tolerance = gpio0['tolerance_s']
        if (any(type(x) is not str or len(x) != 64 for x in (original_sha, product_sha)) or
                any(item['status'] != 'diagnostic_only' for item in (gpio0, p1)) or
                any(item['original_sha256'] != original_sha or item['candidate_sha256'] != product_sha
                    for item in (gpio0, p1, uart)) or
                uart['full_uart_match'] is not True or
                type(tolerance) not in (int, float) or not math.isfinite(tolerance) or
                tolerance <= 0 or tolerance > .00002 or
                any(s.get('tolerance_s') != tolerance for s in (scenario0, scenario1, scenario_uart)) or
                [row['text'] for row in scenario0['serial']['inputs']] !=
                ['G26 S0 P0\n', 'G26 S1 P0\n'] or
                [row['text'] for row in scenario1['serial']['inputs']] !=
                ['G26 S0 P1\n', 'G26 S1 P1\n'] or
                [row['text'] for row in scenario_uart['serial']['inputs']] !=
                ['I6\n', 'G5 S1000\n'] or
                gpio0['signal'] != 'mega2560-63-PORTD7' or
                not {'mega2560-63-PORTD7', 'mega2560-63-PORTF2'} <= set(scenario1['channels']) or
                not p1['reference_observed'] or not p1['candidate_observed'] or
                any(not gpio0['sides'][side]['observed'] for side in ('original', 'reconstructed')) or
                p1['boundary_status'] != 'diagnostic_only' or
                any(p1['axis0_negative_control_edges'][side]
                    for side in ('original', 'reconstructed'))):
            raise ValueError('Exact HEX, observed UART/GPIO, selected pins, quiet control and 20us scenarios required')
        gpio_results = {}
        for name, observed, reference, candidate in (
            ('G26 P0/D38', gpio0['selected_output_edge_times_within_tolerance'],
             [x['first_edge_s'] for x in gpio0['sides']['original']['transitions']],
             [x['first_edge_s'] for x in gpio0['sides']['reconstructed']['transitions']]),
            ('G26 P1/D56', p1['selected_edge_within_tolerance'],
             p1['reference_edges_s'], p1['candidate_edges_s']),
        ):
            if (len(reference) != 2 or len(candidate) != 2 or type(observed) is not bool or
                    any(type(t) not in (int, float) or not math.isfinite(t) or t <= 0
                        for t in reference + candidate)):
                raise ValueError(f'{name}: two finite active edges per side required')
            deltas = [a - b for a, b in zip(candidate, reference)]
            if observed != all(abs(delta) <= tolerance for delta in deltas):
                raise ValueError(f'{name}: selected-edge verdict disagrees with timestamps')
            gpio_results[name] = {'selected_edge_deltas_s': deltas,
                                  'within_20us': observed}
            if not observed:
                result['failures'].append(name + ': GPIO selected edge exceeds tolerance')
        uart_results = {}
        for command in ('I6', 'G5 S1000'):
            delta = uart['candidate_minus_reference_s'][command]['start_ps']
            if type(delta) not in (int, float) or not math.isfinite(delta):
                raise ValueError(command + ': first TX boundary missing')
            uart_results[command] = {'first_tx_delta_s': delta,
                                     'within_20us': abs(delta) <= tolerance}
            if abs(delta) > tolerance:
                result['failures'].append(command + ': first TX exceeds tolerance')
        result.update(status='fail' if result['failures'] else 'selected_contract_pass_only',
                      tolerance_s=tolerance, gpio=gpio_results, uart=uart_results,
                      reason=None,
                      scope='Only two explicitly driven selected outputs and first post-ready UART '
                            'TX starts on frozen I6/G5/G26 scenarios. Quiet P0 on P1 is a negative '
                            'control, not a waveform PASS. A selected-contract pass is not all-I/O, '
                            'full UART-stream timing, general firmware or timing equivalence.')
    except (KeyError, TypeError, ValueError, IndexError) as exc:
        result.update(status='not_verified', reason=f'{type(exc).__name__}: {exc}'[:500])
    return result


def run(root: Path) -> dict:
    result = {'status': 'not_verified', 'equivalence_proven': False}
    try:
        sha = lambda path: hashlib.sha256((root / path).read_bytes()).hexdigest()
        load = lambda path: json.loads((root / path).read_text())
        result = assess(
            original_sha=sha('reference/convey15.hex'),
            product_sha=sha('current-candidate/candidate.hex'),
            uart=load('uart-command-latency/summary.json')['product'],
            gpio0=load('terminal-gpio-contract/assessment.json'),
            axis1=load('g26-axis1/summary.json'),
            scenario0=load('terminal-gpio-contract/scenario.json'),
            scenario1=load('g26-axis1/scenario.json'),
            scenario_uart=load('io-readable-candidate/post-startup-scenario.json'))
    except (OSError, KeyError, ValueError, TypeError) as exc:
        result['reason'] = f'{type(exc).__name__}: {exc}'[:500]
    out = root / 'selected-io-verdict.json'
    out.write_text(json.dumps(result, indent=2, ensure_ascii=False) + '\n')
    return result


if __name__ == '__main__':
    print(json.dumps(run(Path(os.environ['RUNNER_TEMP'])), ensure_ascii=False))
