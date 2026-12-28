"""Isolated full-generated-translation O2 timing probe; NEVER a product setting.

Compiler inlining, layout, interrupt timing and Flash size can all change. A
successful build and an earlier edge are not original-to-C++ I/O equivalence.
The existing same-HEX UART and active-GPIO gates must both be run.
"""
from __future__ import annotations

import json
import os
from pathlib import Path

from tools.probe_avr_mem_read_o2_trial import run as run_uart
from tools.probe_avr_mem_read_o2_trial import run_g26

MARKER = '// Experimental whole-translation O2; not product or a timing claim.\n#pragma GCC optimize ("O2")\n'


def optimize_whole_translation(source: str) -> str:
    anchor = 'namespace fw {\n'
    if source.count(anchor) != 1 or MARKER in source or source.count('FW_NOINLINE uint8_t mem_read(') != 1:
        raise ValueError('Unexpected generated C++ layout; whole-O2 trial refused')
    return source.replace(anchor, MARKER + anchor, 1)


def run(root: Path) -> dict:
    result = run_uart(root, transform=optimize_whole_translation,
                      trial_dir='whole-o2-trial',
                      change='Whole generated translation unit compiled O2 via GCC pragma (product remains Os)')
    gpio = run_g26(root, trial_dir='whole-o2-trial')
    if gpio['variant_sha256'] != result['variant_sha256']:
        raise ValueError('Whole-O2 UART and active-GPIO HEX differ')
    combined = {'status': 'diagnostic_only', 'equivalence_proven': False,
                'variant_sha256': result['variant_sha256'], 'uart': result,
                'active_g26': gpio, 'scope': 'One compiler-only whole-unit O2 trial on unchanged reference/product HEX; '
                'different firmware binary, same variant on both post-ready scenarios; not all-I/O equivalence.'}
    (root / 'whole-o2-trial/combined.json').write_text(json.dumps(combined, indent=2) + '\n')
    return combined


if __name__ == '__main__':
    print(json.dumps(run(Path(os.environ['RUNNER_TEMP'])), ensure_ascii=False))
