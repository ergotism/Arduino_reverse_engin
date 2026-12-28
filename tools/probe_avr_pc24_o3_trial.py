"""Isolated O3 compiler probe after exact attested guarded-PC24 plus O2.

One pragma change only; separate compiled HEX must pass selected post-ready
UART, both active GPIO axes, same-HEX replay and physical SP checks. This is
not product code, an equivalence proof, or a promised timing improvement.
"""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path

from tools.probe_avr_mem_read_o2_trial import run as run_uart, run_g26
from tools.probe_avr_pc24_atomic_o2 import build_transform as build_o2_transform
from tools.probe_avr_whole_o2_trial import MARKER as O2_MARKER

O3_MARKER = '// Experimental whole-translation O3; not product or a timing claim.\n#pragma GCC optimize ("O3")\n'


def optimize_o3(source: str) -> str:
    if source.count(O2_MARKER) != 1 or O3_MARKER in source:
        raise ValueError('Expected exactly one guarded-PC24 whole-O2 pragma')
    changed = source.replace(O2_MARKER, O3_MARKER, 1)
    if changed.replace(O3_MARKER, O2_MARKER, 1) != source:
        raise ValueError('O3 transform changed more than the compiler pragma')
    return changed


def build_transform(root: Path):
    parent = root / 'pc24-atomic-o2-trial'
    combined = json.loads((parent / 'combined.json').read_text())
    identity = json.loads((parent / 'source_identity.json').read_text())
    saved = (parent / 'generated.cpp').read_text()
    prior_transform, guarded_sha = build_o2_transform(root)
    if (combined['status'] != 'diagnostic_only' or
            combined['prior_guarded_sha256'] != guarded_sha or
            combined['variant_sha256'] != identity['candidate_sha256'] or
            combined['variant_sha256'] != hashlib.sha256((parent / 'fastpath.hex').read_bytes()).hexdigest() or
            identity['generated_sha256'] != hashlib.sha256(saved.encode()).hexdigest()):
        raise ValueError('Exact guarded-PC24 plus O2 parent source/HEX not attested')

    def transform(source: str) -> str:
        previous = prior_transform(source)
        if previous != saved:
            raise ValueError('Regenerated guarded-PC24 plus O2 source changed')
        return optimize_o3(previous)
    return transform, combined['variant_sha256']


def run(root: Path) -> dict:
    transform, parent_sha = build_transform(root)
    uart = run_uart(root, transform=transform, trial_dir='pc24-atomic-o3-trial',
                    change='Only O2 pragma replaced by O3 on attested guarded-PC24 source')
    gpio = run_g26(root, trial_dir='pc24-atomic-o3-trial')
    if uart['variant_sha256'] == parent_sha or uart['variant_sha256'] != gpio['variant_sha256']:
        raise ValueError('Distinct O3 HEX or same-HEX UART/G26 identity missing')
    result = {'status': 'diagnostic_only', 'equivalence_proven': False,
              'previous_guarded_o2_sha256': parent_sha,
              'variant_sha256': uart['variant_sha256'], 'uart': uart,
              'active_g26': gpio,
              'scope': 'Only O2 to O3 compiler pragma on previously attested guarded-PC24 '
                       'source, own HEX, same-HEX selected UART/active G26; no product or '
                       'all-I/O/timing equivalence claim.'}
    (root / 'pc24-atomic-o3-trial/combined.json').write_text(json.dumps(result, indent=2) + '\n')
    return result


if __name__ == '__main__':
    print(json.dumps(run(Path(os.environ['RUNNER_TEMP']))))
