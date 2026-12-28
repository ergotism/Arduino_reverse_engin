"""Partition own-time G26 UDR-to-edge windows around raw entry-PC samples.

Only interval arithmetic, not function-exclusive time, path alignment or a fix.
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path
from statistics import median


def assess(summary: dict, scenario: dict) -> dict:
    if (summary.get('status') != 'diagnostic_only' or
            summary.get('selected_gpio_within_tolerance') is not False or
            summary.get('equivalence_proven') is not False or
            summary.get('same_hex_uart_vcd_pc_anchors') is not True or
            len(scenario.get('pc_time_windows', [])) != 4 or
            len(summary.get('reference_windows', [])) != 2 or
            len(summary.get('candidate_windows', [])) != 2):
        raise ValueError('Full attested separate G26 own-time windows required')
    rows = []
    for index, (bounds, observed) in enumerate(zip(scenario['pc_time_windows'],
                summary['reference_windows'] + summary['candidate_windows'])):
        start, end = (round(bounds[key] * 1e12) for key in ('start_s', 'end_s'))
        events = observed['events']
        times = [e['time_ps'] for e in events]
        if (observed['window'] != index or type(observed['visits']) is not int or
                observed['visits'] != len(times) or not 2 <= len(times) <= 32 or
                observed['truncated'] is not False or
                not start <= times[0] <= times[-1] < end or
                any(a > b for a, b in zip(times, times[1:]))):
            raise ValueError('Truncated, missing or unbalanced entry samples')
        gaps = [b - a for a, b in zip(times, times[1:])]
        row = {'side': 'original' if index < 2 else 'candidate', 'command': index % 2,
               'visits': observed['visits'], 'window_ps': end - start,
               'udr_to_first_entry_ps': times[0] - start,
               'first_to_last_entry_ps': times[-1] - times[0],
               'last_entry_to_gpio_ps': end - times[-1],
               'between_entry_gaps': {'count': len(gaps), 'min_ps': min(gaps),
                                      'median_ps': median(gaps), 'max_ps': max(gaps)}}
        if sum(gaps) != row['first_to_last_entry_ps']:
            raise ValueError('PC entry gaps do not conserve entry span')
        if sum(row[key] for key in ('udr_to_first_entry_ps', 'first_to_last_entry_ps',
                                     'last_entry_to_gpio_ps')) != row['window_ps']:
            raise ValueError('PC entry phase arithmetic does not conserve own window')
        rows.append(row)
    deltas = []
    keys = ('window_ps', 'udr_to_first_entry_ps', 'first_to_last_entry_ps',
            'last_entry_to_gpio_ps')
    for index in range(2):
        left, right = rows[index], rows[index + 2]
        delta = {key: right[key] - left[key] for key in keys}
        if delta['window_ps'] != sum(delta[k] for k in keys[1:]):
            raise ValueError('Differential window phase arithmetic not conserved')
        deltas.append({'command': index, **delta})
    return {'status': 'diagnostic_only', 'equivalence_proven': False,
            'selected_gpio_within_tolerance': False,
            'candidate_sha256': summary['candidate_sha256'], 'rows': rows,
            'candidate_minus_reference_ps': deltas,
            'scope': 'Own-HEX UDR-to-GPIO window arithmetic around first/last exact function-entry '
                     'PC visits. Different PCs, timing, path and 14 versus 23 visits; phases include '
                     'all intervening foreground, helpers and IRQ, not exclusive function cost, '
                     'causality, alignment, I/O equivalence or an optimization.'}


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--summary', type=Path, required=True)
    parser.add_argument('--scenario', type=Path, required=True)
    args = parser.parse_args()
    print(json.dumps(assess(json.loads(args.summary.read_text()),
                            json.loads(args.scenario.read_text())), separators=(',', ':')))


if __name__ == '__main__':
    main()
