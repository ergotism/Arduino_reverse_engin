"""Isolated wide-PC push24/pop24 inlining trial on active UART and GPIO.

Only the two three-byte return-address wrappers change; push8/pop8, memory
semantics, product HEX and reference stay untouched. A faster edge alone is
not an I/O pass or exclusive wrapper cost.
"""
from __future__ import annotations

import json
import os
from pathlib import Path

from tools.probe_avr_mem_read_o2_trial import run as run_uart
from tools.probe_avr_mem_read_o2_trial import run_g26


WRAPPERS = ('FW_NOINLINE void push24(uint32_t v, uint32_t at) {',
            'FW_NOINLINE uint32_t pop24(uint32_t at) {')


def inline_wide_pc_wrappers(source: str) -> str:
    if any(source.count(wrapper) != 1 for wrapper in WRAPPERS):
        raise ValueError('Expected one of each wide-PC return-address wrapper')
    return source.replace(WRAPPERS[0], WRAPPERS[0].replace('FW_NOINLINE', 'FW_INLINE'), 1).replace(
        WRAPPERS[1], WRAPPERS[1].replace('FW_NOINLINE', 'FW_INLINE'), 1)


def run(root: Path) -> dict:
    uart = run_uart(root, transform=inline_wide_pc_wrappers,
                    trial_dir='pc24-inline-trial',
                    change='Only wide-PC push24/pop24 forced inline; push8/pop8 and product unchanged')
    gpio = run_g26(root, trial_dir='pc24-inline-trial')
    if uart['variant_sha256'] != gpio['variant_sha256']:
        raise ValueError('Wide-PC wrapper trial HEX differs between UART and G26')
    finding = {'status': 'diagnostic_only', 'equivalence_proven': False,
               'variant_sha256': uart['variant_sha256'], 'uart': uart, 'active_g26': gpio,
               'scope': 'One source change restricted to wide-PC return-address wrappers. '
                        'Same distinct HEX on post-ready UART and active selected GPIO; '
                        'not a general firmware or timing equivalence proof.'}
    (root / 'pc24-inline-trial/combined.json').write_text(json.dumps(finding, indent=2) + '\n')
    return finding


if __name__ == '__main__':
    print(json.dumps(run(Path(os.environ['RUNNER_TEMP']))))
