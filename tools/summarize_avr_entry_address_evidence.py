"""Audit saved same-HEX helper-entry address bins; no exclusive cost inference."""
from __future__ import annotations

import argparse
import json
from pathlib import Path

NAMES = ('register', 'io_or_virtual_control', 'virtual_data',
         'unmapped_gap', 'virtual_stack', 'out_of_virtual_memory')
HELPERS = ('mem_read', 'mem_write')
COMMANDS = ('I6', 'G5 S1000')


def _whole(value: object) -> bool:
    return type(value) in (int, float) and 0 <= value < 2**53 and int(value) == value


def summarize(root: Path) -> dict:
    base = root / 'uart-command-pc/full'
    selection = json.loads((base / 'helper-entry-address-selection.json').read_text())
    replay = json.loads((base / 'entry-address-replay/summary.json').read_text())
    entries = json.loads((base / 'helper-entry-pcs.json').read_text())
    fixture = json.loads((root / 'abi-entry-fixture/replay/entry-address-smoke.json').read_text())
    build = json.loads((root / 'current-candidate/attestation.json').read_text())
    candidate_sha = build['candidate_sha256']
    fixture_sha = fixture['firmware_sha256']
    if (build.get('status') != 'candidate_unverified' or
            build.get('source_sha256') != selection.get('source_sha256') or
            not all(isinstance(sha, str) and len(sha) == 64 and
                    all(c in '0123456789abcdef' for c in sha)
                    for sha in (candidate_sha, fixture_sha))):
        raise ValueError('No attested generated source and firmware identity')
    if (selection['status'] != 'diagnostic_only' or replay['status'] != 'diagnostic_only' or
            entries['status'] != 'diagnostic_only' or fixture['status'] != 'diagnostic_only' or
            not replay['same_hex_exact_repeat'] or not fixture['same_hex_repeat'] or
            replay['regions'] != list(NAMES) or
            any(x['candidate_sha256'] != candidate_sha for x in (selection, replay, entries)) or
            replay['independent_328p_fixture_sha256'] != fixture_sha or
            fixture['firmware_sha256'] != fixture_sha or
            len(replay['rows']) != 2 or len(entries['rows']) != 2):
        raise ValueError('Missing or inconsistent attested fixture, candidate or region names')
    control = fixture['observation']['counts']
    if (len(control) != 6 or any(not _whole(n) or n <= 0 for n in
                                 (control[0], control[1], control[2], control[4])) or
            control[3] or control[5]):
        raise ValueError('Known-literal ABI fixture did not populate expected bins')
    observations = []
    for row, visits, command in zip(replay['rows'], entries['rows'], COMMANDS):
        if row['command'] != command or visits['command'] != command or len(row['probes']) != 2:
            raise ValueError('Unexpected command or missing helper')
        pair = {}
        for helper, probe in zip(HELPERS, row['probes']):
            expected = selection['probes'][helper]
            entry = visits['helper_entry_pc_visits'][helper]
            bins = probe['regions']
            total = probe['entries']
            if (not _whole(probe['pc_word']) or probe['pc_word'] != expected['pc_word'] or
                    entry['pc_word'] != expected['pc_word'] or
                    not _whole(total) or total != entry['entry_pc_steps'] or total < 1 or
                    not isinstance(bins, list) or len(bins) != 6 or
                    any(not _whole(n) or n < 0 for n in bins) or sum(bins) != total):
                raise ValueError('Selected ABI regions do not balance observed exact-PC visits')
            pair[helper] = {'entry_pc_steps': total, 'argument_bins': dict(zip(NAMES, bins))}
        observations.append({'command': command, 'helpers': pair})
    return {'status': 'diagnostic_only', 'equivalence_proven': False,
            'candidate_sha256': candidate_sha, 'fixture_sha256': fixture_sha,
            'fixture_argument_bins': dict(zip(NAMES, control)),
            'observations': observations,
            'scope': 'First 16-bit argument at exact-Flash helper entry PC in two post-ready '
                     'windows; same-HEX UART/VCD/PC/IRQ replay and independent known-literal '
                     '328P control. Not an exclusive cost, number of logical IR accesses, '
                     'cross-HEX I/O equivalence or cause of observed timing differences.'}


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--root', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    result = summarize(args.root)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(result, ensure_ascii=False, indent=2) + '\n')
    print(json.dumps(result, ensure_ascii=False))


if __name__ == '__main__':
    main()
