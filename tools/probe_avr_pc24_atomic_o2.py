"""Sequential trial: add whole-unit O2 to the already separately attested PC24 guard.

Only a compiler pragma is added *relative to the validated guarded source*.
Never combine unrelated unverified optimizations or replace product HEX. Full
post-ready UART and active GPIO plus same-HEX repeats remain mandatory.
"""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path

from tools.probe_avr_mem_read_o2_trial import run as run_uart
from tools.probe_avr_mem_read_o2_trial import run_g26
from tools.probe_avr_pc24_atomic_trial import optimize_pc24_atomic
from tools.probe_avr_whole_o2_trial import MARKER, optimize_whole_translation


def build_transform(root: Path):
    previous_dir = root / 'pc24-atomic-trial'
    previous = json.loads((previous_dir / 'combined.json').read_text())
    identity = json.loads((previous_dir / 'source_identity.json').read_text())
    previous_source = (previous_dir / 'generated.cpp').read_text()
    if (previous['status'] != 'diagnostic_only' or
            previous['variant_sha256'] != identity['candidate_sha256'] or
            hashlib.sha256(previous_source.encode()).hexdigest() != identity['generated_sha256']):
        raise ValueError('Attested guarded PC24 exact source/HEX identity required')

    def transform(source: str) -> str:
        guarded = optimize_pc24_atomic(source)
        if guarded != previous_source:
            raise ValueError('Guarded PC24 source changed since isolated trial')
        changed = optimize_whole_translation(guarded)
        if changed.replace(MARKER, '', 1) != guarded:
            raise ValueError('O2 trial changed more than the compiler pragma')
        return changed
    return transform, previous['variant_sha256']


def run(root: Path) -> dict:
    transform, previous_sha = build_transform(root)
    uart = run_uart(root, transform=transform, trial_dir='pc24-atomic-o2-trial',
                    change='Only whole-unit O2 added to exact guarded PC24 source; unchanged product')
    gpio = run_g26(root, trial_dir='pc24-atomic-o2-trial')
    if uart['variant_sha256'] == previous_sha or uart['variant_sha256'] != gpio['variant_sha256']:
        raise ValueError('New compiler-only HEX not distinct or cross-workload HEX differs')
    finding = {'status': 'diagnostic_only', 'equivalence_proven': False,
               'prior_guarded_sha256': previous_sha, 'variant_sha256': uart['variant_sha256'],
               'single_additional_change': 'whole-translation O2 pragma',
               'uart': uart, 'active_g26': gpio,
               'scope': 'Sequential compilation experiment, same guarded source plus only O2 pragma; '
                        'own distinct HEX on post-ready UART/G26, not product or all-I/O proof.'}
    (root / 'pc24-atomic-o2-trial/combined.json').write_text(json.dumps(finding, indent=2) + '\n')
    return finding


if __name__ == '__main__':
    print(json.dumps(run(Path(os.environ['RUNNER_TEMP']))))
