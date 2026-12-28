"""Locate exact-Flash PC observations inside one generated function.

This is a bounded DWARF address-to-line association, not a call stack, a
function's exclusive running time, a removable delay, or an optimization.
"""
from __future__ import annotations

import hashlib
import json
import re
import subprocess
from collections import defaultdict
from pathlib import Path

from tools.audit_avr_nonhelper_pc_regions import SYMBOL

TARGET = 'fw::fn_sub_1068()'


def audit(*, elf: Path, generated: Path, mapping: dict, windows: dict,
          budget: dict, nonhelper: dict, nm: str = 'avr-nm', addr2line: str = 'avr-addr2line') -> dict:
    result = {'status': 'not_verified', 'equivalence_proven': False}
    try:
        if (not elf.is_file() or not generated.is_file() or
                mapping['status'] != 'diagnostic_only' or windows['status'] != 'diagnostic_only' or
                mapping['debug_flash_identical'] is not True or
                budget['status'] != 'diagnostic_only' or nonhelper['status'] != 'diagnostic_only' or
                len(windows['rows']) != 4 or len(budget['rows']) != len(nonhelper['rows']) != 2 or
                not (mapping['candidate_sha256'] == windows['candidate_sha256'] ==
                     budget['candidate_sha256'] == nonhelper['candidate_sha256']) or
                hashlib.sha256(generated.read_bytes()).hexdigest() != mapping['source_sha256']):
            raise ValueError('Attested same-Flash source, full PC and disjoint helper audit required')
        symbols = subprocess.run([nm, '-n', '-C', '-S', str(elf)], text=True,
                                 capture_output=True, check=True, timeout=30).stdout
        if len(symbols) > 3_000_000:
            raise ValueError('Unbounded symbol listing')
        hits = [m for line in symbols.splitlines() if (m := SYMBOL.fullmatch(line)) and m[3] == TARGET]
        if len(hits) != 1:
            raise ValueError('Expected unique sized target symbol')
        begin, length = int(hits[0][1], 16), int(hits[0][2], 16)
        if begin % 2 or length % 2 or not 0 < length < 16384 or begin + length > 524288:
            raise ValueError('Malformed target extent')
        start, end = begin // 2, (begin + length) // 2
        if any(a < end and start < b for a, b in budget['symbol_pc_intervals'].values()):
            raise ValueError('Target overlaps any selected helper')
        source_lines = generated.read_text(encoding='utf-8').splitlines()
        selected = []
        pc_set: set[int] = set()
        for index, row in enumerate(windows['rows'][2:]):
            prior, other = budget['rows'][index], nonhelper['rows'][index]
            chosen = [(p['pc_word'], p['steps'], c) for p, c in
                      zip(row['top_pcs'], row['top_pc_scheduled_cycles']) if start <= p['pc_word'] < end]
            expected = next((item for item in other['top_named_other_pc_locations']
                             if item['symbol'] == TARGET), None)
            if (row['firmware'] != 'reconstructed' or row['command'] != prior['command'] != other['command'] or
                    len(row['top_pcs']) != len(row['top_pc_scheduled_cycles']) or
                    row['other_scheduled_cycles'] or row['other_steps'] or
                    row['total_scheduled_cycles'] != prior['total_scheduled_cycles'] or
                    not chosen or expected is None or
                    sum(x[1] for x in chosen) != expected['steps'] or
                    sum(x[2] for x in chosen) != expected['scheduled_cycles']):
                raise ValueError('Selected target PC coverage differs from complete named-symbol audit')
            selected.append((row['command'], chosen))
            pc_set.update(x[0] for x in chosen)
        pcs = sorted(pc_set)
        if len(pcs) > 8192:
            raise ValueError('Too many target PCs')
        locations = {}
        for index in range(0, len(pcs), 500):
            batch = pcs[index:index + 500]
            found = subprocess.run([addr2line, '-f', '-C', '-e', str(elf),
                                    *(f'0x{pc * 2:x}' for pc in batch)], text=True,
                                   capture_output=True, check=True, timeout=30).stdout.splitlines()
            if len(found) != 2 * len(batch):
                raise ValueError('Incomplete DWARF locations')
            for pc, function, location in zip(batch, found[::2], found[1::2]):
                match = re.search(r'(?:^|/)generated\.cpp:(\d+)(?:\s|$)', location)
                lineno = int(match[1]) if match else None
                if function != TARGET or lineno is None or not 1 <= lineno <= len(source_lines):
                    raise ValueError('Target PC lacks exact generated source line')
                locations[pc] = lineno
        rows = []
        for command, counts in selected:
            lines: dict[int, list[int]] = defaultdict(lambda: [0, 0])
            for pc, steps, cycles in counts:
                line = lines[locations[pc]]
                line[0] += steps
                line[1] += cycles
            ranked = sorted(lines.items(), key=lambda kv: (-kv[1][1], kv[0]))
            rows.append({'command': command, 'target_pc_count': len(counts),
                         'target_scheduled_cycles': sum(c for _, _, c in counts),
                         'mapped_scheduled_cycles': sum(v[1] for _, v in ranked),
                         'top_cpp_line_locations': [
                             {'line': number, 'steps': value[0], 'scheduled_cycles': value[1],
                              'text': source_lines[number - 1].strip()[:220]}
                             for number, value in ranked[:12]]})
        result.update(status='diagnostic_only', candidate_sha256=windows['candidate_sha256'],
                      source_sha256=mapping['source_sha256'], target=TARGET,
                      target_pc_interval_words=[start, end], rows=rows,
                      scope='Exact-Flash sized symbol PC interval and DWARF source locations, balanced '
                      'against complete G26 histogram; not exclusive function cost or removable cycles. '
                      'IRQ entry may be charged at the prior PC. No cross-HEX equivalence inferred.')
    except (OSError, KeyError, TypeError, ValueError, IndexError, subprocess.SubprocessError) as exc:
        result['reason'] = f'{type(exc).__name__}: {exc}'[:500]
    return result


def run(root: Path) -> dict:
    base = root / 'terminal-gpio-contract/pc-full'
    source = root / 'uart-command-pc/full/source'
    result = audit(elf=source / 'debug.elf', generated=root / 'current-candidate/generated.cpp',
                   mapping=json.loads((source / 'attribution.json').read_text()),
                   windows=json.loads((base / 'scheduled-windows.json').read_text()),
                   budget=json.loads((base / 'summary.json').read_text()),
                   nonhelper=json.loads((base / 'nonhelper-pc-regions.json').read_text()))
    (base / 'hot-function-lines.json').write_text(json.dumps(result, ensure_ascii=False, indent=2) + '\n')
    return result


if __name__ == '__main__':
    import os
    print(json.dumps(run(Path(os.environ['RUNNER_TEMP']))))
