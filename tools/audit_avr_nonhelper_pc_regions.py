"""Locate remaining G26 candidate scheduled cycles outside four helper PC extents.

Exact-Flash sized ELF symbols supply only an address label. Overlap, no symbol,
IRQ entry charging and indirect calls forbid interpreting labels as exclusive
function cost or identifying an optimization. All cycles remain in the balance.
"""
from __future__ import annotations

import json
import re
import subprocess
from pathlib import Path

HELPERS = ('push8', 'pop8', 'mem_read', 'mem_write')
SYMBOL = re.compile(r'^([0-9a-fA-F]+) ([0-9a-fA-F]+) [Tt] (.+)$')


def audit(debug_elf: Path, mapping: dict, whole: dict, budget: dict,
          *, nm: str = 'avr-nm') -> dict:
    result = {'status': 'not_verified', 'equivalence_proven': False}
    try:
        if (mapping['status'] != 'diagnostic_only' or mapping['debug_flash_identical'] is not True or
                whole['status'] != 'diagnostic_only' or budget['status'] != 'diagnostic_only' or
                not (mapping['candidate_sha256'] == whole['candidate_sha256'] == budget['candidate_sha256']) or
                len(whole['rows']) != 4 or len(budget['rows']) != 2 or not debug_elf.is_file()):
            raise ValueError('Exact-Flash complete G26 PC windows and helper budgets required')
        text = subprocess.run([nm, '-n', '-C', '-S', str(debug_elf)], capture_output=True,
                              text=True, check=True, timeout=30).stdout
        if len(text) > 3_000_000:
            raise ValueError('Symbol table exceeds bound')
        intervals: list[tuple[int, int, str]] = []
        for line in text.splitlines():
            match = SYMBOL.fullmatch(line)
            if not match:
                continue
            begin, size = int(match[1], 16), int(match[2], 16)
            if begin % 2 or size % 2 or not 0 < size or begin + size > 524288:
                continue  # unusable extent cannot support a named attribution
            name = match[3]
            if any(name.startswith('fw::' + helper + '(') for helper in HELPERS):
                continue  # the independently validated helper bucket owns these PCs
            intervals.append((begin // 2, (begin + size) // 2, name))
        if not intervals:
            raise ValueError('No sized non-helper text symbols in exact-Flash ELF')
        rows = []
        for index, row in enumerate(whole['rows'][2:]):
            prior = budget['rows'][index]
            if (row['firmware'] != 'reconstructed' or row['command'] != prior['command'] or
                    row['total_steps'] != prior['total_steps'] or
                    row['total_scheduled_cycles'] != prior['total_scheduled_cycles'] or
                    row['other_steps'] != 0 or row['other_scheduled_cycles'] != 0 or
                    len(row['top_pcs']) != len(row['top_pc_scheduled_cycles'])):
                raise ValueError('G26 PC/cycle budget differs from helper audit')
            outside = prior['buckets']['outside_selected_helpers']
            by_name: dict[str, dict[str, int]] = {}
            groups = {'named_other': {'steps': 0, 'scheduled_cycles': 0},
                      'no_sized_symbol': {'steps': 0, 'scheduled_cycles': 0},
                      'overlapping_symbols': {'steps': 0, 'scheduled_cycles': 0}}
            observed = set()
            helper_steps = helper_cycles = 0
            for pc, cycles in zip(row['top_pcs'], row['top_pc_scheduled_cycles']):
                address, steps = pc['pc_word'], pc['steps']
                if (type(address) is not int or address < 0 or address in observed or
                        type(steps) is not int or steps <= 0 or
                        type(cycles) is not int or cycles <= 0):
                    raise ValueError('Malformed or duplicate PC budget')
                observed.add(address)
                if any(start <= address < end for start, end in budget['symbol_pc_intervals'].values()):
                    helper_steps += steps
                    helper_cycles += cycles
                    continue
                matches = [name for start, end, name in intervals if start <= address < end]
                kind = ('named_other' if len(matches) == 1 else
                        'no_sized_symbol' if not matches else 'overlapping_symbols')
                groups[kind]['steps'] += steps
                groups[kind]['scheduled_cycles'] += cycles
                if kind == 'named_other':
                    item = by_name.setdefault(matches[0], {'steps': 0, 'scheduled_cycles': 0})
                    item['steps'] += steps
                    item['scheduled_cycles'] += cycles
            if (helper_steps != sum(prior['buckets'][h]['steps'] for h in HELPERS) or
                    helper_cycles != sum(prior['buckets'][h]['scheduled_cycles'] for h in HELPERS) or
                    sum(group['steps'] for group in groups.values()) != outside['steps'] or
                    sum(group['scheduled_cycles'] for group in groups.values()) != outside['scheduled_cycles'] or
                    sum(item['scheduled_cycles'] for item in by_name.values()) !=
                    groups['named_other']['scheduled_cycles']):
                raise ValueError('Non-helper PC attribution lost cycles or overlaps helper')
            top = sorted(by_name.items(), key=lambda p: (-p[1]['scheduled_cycles'], p[0]))[:12]
            rows.append({'command': row['command'], 'outside_selected_helpers': outside,
                         'groups': groups, 'top_named_other_pc_locations': [
                             {'symbol': name, **counts} for name, counts in top],
                         'other_named_symbol_scheduled_cycles':
                             groups['named_other']['scheduled_cycles'] -
                             sum(counts['scheduled_cycles'] for _, counts in top)})
        result.update(status='diagnostic_only', candidate_sha256=whole['candidate_sha256'],
                      rows=rows, scope='Complete exact-Flash G26 PC location buckets outside four helpers; '
                      'ambiguous and missing symbols explicit, top-12 is not the whole named bucket. '
                      'Symbol addresses are not call stacks, exclusive costs, removable delays or I/O equivalence.')
    except (KeyError, TypeError, ValueError, OSError, IndexError, subprocess.SubprocessError) as exc:
        result['reason'] = f'{type(exc).__name__}: {exc}'[:500]
    return result


def run(root: Path) -> dict:
    base = root / 'terminal-gpio-contract/pc-full'
    source = root / 'uart-command-pc/full/source'
    result = audit(source / 'debug.elf',
                   json.loads((source / 'attribution.json').read_text()),
                   json.loads((base / 'scheduled-windows.json').read_text()),
                   json.loads((base / 'summary.json').read_text()))
    (base / 'nonhelper-pc-regions.json').write_text(json.dumps(result, indent=2) + '\n')
    return result


if __name__ == '__main__':
    import os
    print(json.dumps(run(Path(os.environ['RUNNER_TEMP']))))
