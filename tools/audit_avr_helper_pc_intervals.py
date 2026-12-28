"""Bounded, non-overlapping *PC location* accounting for virtual AVR helpers.

An exact-Flash debug ELF supplies symbol extents. The already attested complete
PC histogram supplies scheduled cycles at each PC. This is location, NOT call
stack, exclusive helper cost, removed latency, or cross-HEX equivalence: IRQ
entry may be charged to the previous PC. Unmapped cycles stay visible.
"""
from __future__ import annotations

import json
import re
import subprocess
from pathlib import Path

from tools.measure_avr_helper_entry_pcs import HELPERS

_SYMBOL = re.compile(r'^([0-9a-fA-F]+) ([0-9a-fA-F]+) [Tt] fw::(push8|pop8|mem_read|mem_write)\(.*\)$')


def audit(*, debug_elf: Path, mapping: dict, windows: dict, summary: dict,
          nm: str = 'avr-nm') -> dict:
    result = {'status': 'not_verified', 'equivalence_proven': False}
    try:
        if (mapping['status'] != 'diagnostic_only' or windows['status'] != 'diagnostic_only' or
                summary['status'] != 'diagnostic_only' or mapping['debug_flash_identical'] is not True or
                summary['candidate_pc_coverage_complete'] is not True or not debug_elf.is_file() or
                not (mapping['candidate_sha256'] == windows['candidate_sha256'] ==
                     summary['candidate_sha256']) or len(windows['rows']) != 4 or
                len(summary['rows']) != 4):
            raise ValueError('Exact-Flash ELF and four complete same-HEX PC windows required')
        text = subprocess.run([nm, '-n', '-C', '-S', str(debug_elf)], check=True,
                              capture_output=True, text=True, timeout=30).stdout
        if len(text) > 2_000_000:
            raise ValueError('Symbol table exceeds bound')
        intervals = {}
        for line in text.splitlines():
            match = _SYMBOL.fullmatch(line)
            if not match:
                continue
            start, size, name = int(match[1], 16), int(match[2], 16), match[3]
            if (name in intervals or start < 2 or start % 2 or size < 2 or size % 2 or
                    start + size > 524288):
                raise ValueError('Duplicate, unaligned or out-of-Flash helper extent')
            intervals[name] = (start // 2, (start + size) // 2)
        if set(intervals) != set(HELPERS):
            raise ValueError('Missing sized out-of-line helper symbol')
        for name, (start, end) in intervals.items():
            if any(other != name and start < stop and begin < end
                   for other, (begin, stop) in intervals.items()):
                raise ValueError('Overlapping helper symbols')
        rows = []
        for raw, checked in zip(windows['rows'], summary['rows']):
            if (raw['firmware'] != checked['firmware'] or raw['command'] != checked['command'] or
                    raw['total_steps'] != checked['total_steps'] or
                    raw['total_scheduled_cycles'] != checked['total_scheduled_cycles'] or
                    raw['other_steps'] != 0 or raw['other_scheduled_cycles'] != 0):
                raise ValueError('PC coverage/identity disagreement')
            if raw['firmware'] != 'reconstructed':
                continue
            pcs = raw['top_pcs']
            cycles = raw['top_pc_scheduled_cycles']
            if (len(pcs) != len(cycles) or len({p['pc_word'] for p in pcs}) != len(pcs) or
                    any(type(c) is not int or c <= 0 for c in cycles) or
                    sum(cycles) != raw['total_scheduled_cycles'] or
                    sum(p['steps'] for p in pcs) != raw['total_steps']):
                raise ValueError('Incomplete or duplicated per-PC scheduled-cycle accounting')
            buckets = {name: {'steps': 0, 'scheduled_cycles': 0} for name in HELPERS}
            buckets['outside_selected_helpers'] = {'steps': 0, 'scheduled_cycles': 0}
            for item, cost in zip(pcs, cycles):
                pc = item['pc_word']
                if type(pc) is not int or pc < 0 or type(item['steps']) is not int or item['steps'] <= 0:
                    raise ValueError('Malformed PC/steps')
                hit = next((name for name, (start, end) in intervals.items() if start <= pc < end),
                           'outside_selected_helpers')
                buckets[hit]['steps'] += item['steps']
                buckets[hit]['scheduled_cycles'] += cost
            if (sum(b['steps'] for b in buckets.values()) != raw['total_steps'] or
                    sum(b['scheduled_cycles'] for b in buckets.values()) != raw['total_scheduled_cycles'] or
                    any(not buckets[name]['steps'] for name in HELPERS)):
                raise ValueError('Missing helper observation or unbalanced partition')
            rows.append({'command': checked['command'], 'total_steps': raw['total_steps'],
                         'total_scheduled_cycles': raw['total_scheduled_cycles'], 'buckets': buckets})
        if len(rows) != 2:
            raise ValueError('Expected I6/G5 candidate rows')
        result.update(status='diagnostic_only', candidate_sha256=summary['candidate_sha256'],
                      symbol_pc_intervals={k: list(v) for k, v in intervals.items()}, rows=rows,
                      scope='Exact-Flash sized non-overlapping symbol PC intervals in fully captured candidate '
                            'UDR-to-TX windows. Remaining steps/cycles explicitly outside selected helpers. '
                            'Scheduled cycles may include IRQ entry charged at previous PC; not exclusive '
                            'function time, removable delay, physical clock calibration, or I/O equivalence.')
    except (KeyError, TypeError, ValueError, OSError, subprocess.SubprocessError) as exc:
        result['reason'] = f'{type(exc).__name__}: {exc}'[:500]
    return result


def run(root: Path) -> dict:
    base = root / 'uart-command-pc/full'
    result = audit(debug_elf=base / 'source/debug.elf',
                   mapping=json.loads((base / 'source/attribution.json').read_text()),
                   windows=json.loads((base / 'pc-windows.json').read_text()),
                   summary=json.loads((base / 'summary.json').read_text()))
    (base / 'helper-pc-intervals.json').write_text(json.dumps(result, indent=2) + '\n')
    return result


if __name__ == '__main__':
    import os
    print(json.dumps(run(Path(os.environ['RUNNER_TEMP']))))
