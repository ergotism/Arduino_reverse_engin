"""Bounded O3-on-byte-stack experiment after attested guarded-PC24+whole-O2.

Only the exact push8/pop8 qualifiers change; their full bodies, fallbacks,
virtual SP, SREG and SRAM behavior are untouched. AVR-GCC compilation, IRQ
fixture and distinct-HEX UART/both active GPIO axes must be checked separately.
Never product code or a timing-equivalence claim.
"""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path

from tools.probe_avr_mem_read_o2_trial import run as run_uart, run_g26
from tools.probe_avr_pc24_atomic_o2 import build_transform as build_o2_transform
from tools.probe_avr_stack8_atomic_trial import PUSH, POP

O3 = '__attribute__((optimize("O3"))) '


def optimize_byte_stack_o3(source: str) -> str:
    changed = source
    for helper in (PUSH, POP):
        if changed.count(helper) != 1 or O3 in helper:
            raise ValueError('Expected exact pre-O3 virtual byte-stack function')
        replacement = helper.replace('FW_NOINLINE ', 'FW_NOINLINE ' + O3, 1)
        if replacement in changed:
            raise ValueError('Byte-stack already optimized')
        changed = changed.replace(helper, replacement, 1)
    if changed.replace('FW_NOINLINE ' + O3, 'FW_NOINLINE ', 2) != source:
        raise ValueError('Changed more than two function qualifiers')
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
        return optimize_byte_stack_o3(previous)
    return transform, combined['variant_sha256']


def run(root: Path) -> dict:
    transform, parent_sha = build_transform(root)
    uart = run_uart(root, transform=transform, trial_dir='stack8-o3-trial',
                    change='Only two byte-stack helper function qualifiers O2 to O3 after attested guarded PC24 plus O2')
    if uart['variant_sha256'] == parent_sha:
        raise ValueError('Byte-stack-only O3 compiled to byte-identical parent HEX; no distinct speed trial')
    gpio = run_g26(root, trial_dir='stack8-o3-trial')
    if uart['variant_sha256'] != gpio['variant_sha256']:
        raise ValueError('Same-HEX UART/G26 identity missing')
    result = {'status': 'diagnostic_only', 'equivalence_proven': False,
              'previous_guarded_o2_sha256': parent_sha,
              'variant_sha256': uart['variant_sha256'], 'uart': uart,
              'active_g26': gpio,
              'scope': 'Only O3 per-function qualifiers for two unchanged virtual byte-stack '
                       'helpers; distinct own HEX, selected UART/active G26 and same-HEX repeat; '
                       'not product, all-I/O or timing equivalence.'}
    (root / 'stack8-o3-trial/combined.json').write_text(json.dumps(result, indent=2) + '\n')
    return result


if __name__ == '__main__':
    print(json.dumps(run(Path(os.environ['RUNNER_TEMP']))))
