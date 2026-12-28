"""Arithmetic, not causal, lower-bound thought experiment for G26 PC budgets.

Even removing every scheduled cycle *located* inside four selected helpers
cannot fit the reference window if the remaining PC budget stays unchanged.
This is conditional arithmetic on attested own-HEX windows, NOT an executable
optimization, proof of exclusivity, calibrated physical clock or I/O verdict.
"""
from __future__ import annotations

import json
import math
from pathlib import Path


def audit(windows: dict, summary: dict, *, f_cpu: int, tolerance_s: float) -> dict:
    result = {'status': 'not_verified', 'equivalence_proven': False}
    try:
        rows, target = windows['rows'], summary['rows']
        if (windows['status'] != summary['status'] or windows['status'] != 'diagnostic_only' or
                windows['candidate_sha256'] != summary['candidate_sha256'] or
                len(rows) != 4 or len(target) != 2 or
                [(r['firmware'], r['command_index']) for r in rows] !=
                [(side, index) for side in ('original', 'reconstructed') for index in range(2)] or
                type(f_cpu) is not int or not 100_000 <= f_cpu < 100_000_000 or
                type(tolerance_s) not in (int, float) or not math.isfinite(tolerance_s) or
                not 0 <= tolerance_s <= .1 or
                set(target[0]['buckets']) != {'push8', 'pop8', 'mem_read', 'mem_write',
                                              'outside_selected_helpers'} or
                set(target[1]['buckets']) != set(target[0]['buckets'])):
            raise ValueError('Four attested own-HEX G26 windows and finite clock/tolerance required')
        if summary.get('same_hex_exact_repeat') is not True:
            raise ValueError('G26 exact UART/VCD same-HEX replay required')
        observations = []
        for row in rows:
            start, end, cycles = row['start_s'], row['end_s'], row['total_scheduled_cycles']
            if (type(start) not in (float, int) or type(end) not in (float, int) or
                    type(cycles) is not int or not math.isfinite(start) or not math.isfinite(end) or
                    not 0 < start < end or cycles <= 0 or
                    row['other_steps'] != 0 or row['other_scheduled_cycles'] != 0):
                raise ValueError('Missing complete PC/cycle timing window')
            start_ps, end_ps = round(start * 1e12), round(end * 1e12)
            nominal = round((end_ps - start_ps) * f_cpu / 1e12)
            offset = cycles - nominal
            if abs(offset) > 2 or abs(start_ps * 1e-12 - start) > 1e-12 or \
                    abs(end_ps * 1e-12 - end) > 1e-12:
                raise ValueError('Scheduled cycles inconsistent with model window time')
            observations.append({'cycles': cycles, 'offset': offset, 'duration_ps': end_ps - start_ps})
        if max(o['offset'] for o in observations) - min(o['offset'] for o in observations) > 1:
            raise ValueError('Own-HEX G26 cycle/time offsets differ across windows')
        threshold = round(tolerance_s * f_cpu)
        findings = []
        for index in range(2):
            original, candidate = rows[index], rows[index + 2]
            b = target[index]
            other = b['buckets']['outside_selected_helpers']
            if (b['command'] != candidate['command'] or
                    b['total_steps'] != candidate['total_steps'] or
                    b['total_scheduled_cycles'] != candidate['total_scheduled_cycles'] or
                    type(other['scheduled_cycles']) is not int or other['scheduled_cycles'] < 0 or
                    sum(v['scheduled_cycles'] for v in b['buckets'].values()) != candidate['total_scheduled_cycles'] or
                    sum(v['steps'] for v in b['buckets'].values()) != candidate['total_steps']):
                raise ValueError('Non-overlapping helper and outside-PC budgets required')
            excess = other['scheduled_cycles'] - original['total_scheduled_cycles']
            findings.append({'command': candidate['command'],
                             'reference_total_scheduled_cycles': original['total_scheduled_cycles'],
                             'candidate_total_scheduled_cycles': candidate['total_scheduled_cycles'],
                             'candidate_outside_four_helpers_scheduled_cycles': other['scheduled_cycles'],
                             'outside_minus_reference_cycles': excess,
                             'outside_minus_reference_nominal_s': excess / f_cpu,
                             'outside_alone_above_tolerance_if_unchanged': excess > threshold})
        result.update(status='conditional_accounting_only', candidate_sha256=windows['candidate_sha256'],
                      f_cpu_hz=f_cpu, tolerance_s=tolerance_s,
                      model_cycle_tolerance=threshold,
                      cycle_time_offsets=[o['offset'] for o in observations], rows=findings,
                      scope='Conditional arithmetic ONLY: if every candidate PC cycle inside four '
                      'helpers vanished while all other scheduled PC cycles and reference path stayed '
                      'unchanged, compare the remaining own-HEX scheduled budget. Such deletion is '
                      'not a valid executable firmware. IRQ entry can charge preceding PC; no causal '
                      'cost, actual speedup, physical calibration or I/O equivalence is established.')
    except (KeyError, TypeError, ValueError, IndexError, OverflowError) as exc:
        result['reason'] = f'{type(exc).__name__}: {exc}'[:500]
    return result


def run(root: Path) -> dict:
    base = root / 'terminal-gpio-contract/pc-full'
    gpio = json.loads((base / 'gpio.json').read_text())
    summary = json.loads((base / 'summary.json').read_text())
    if (gpio['status'] != 'diagnostic_only' or
            gpio['candidate_sha256'] != summary['candidate_sha256'] or
            gpio['original_sha256'] != summary['original_sha256'] or
            not all(gpio['sides'][side]['observed'] for side in ('original', 'reconstructed'))):
        raise ValueError('G26 active-output and HEX identity gate missing')
    result = audit(json.loads((base / 'scheduled-windows.json').read_text()), summary,
                   f_cpu=16_000_000, tolerance_s=gpio['tolerance_s'])
    (base / 'cycle-residual.json').write_text(json.dumps(result, indent=2) + '\n')
    return result


if __name__ == '__main__':
    import os
    print(json.dumps(run(Path(os.environ['RUNNER_TEMP']))))
