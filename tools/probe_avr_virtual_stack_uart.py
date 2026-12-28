"""Cross-check the already-isolated G26 stack-O2 experiment on post-ready I6/G5.

Rebuild from the frozen product source, and require the result to be byte-for-
byte the very same variant HEX tested on active GPIO. Never modify product.
"""
from __future__ import annotations

import hashlib
import json
from pathlib import Path

from tools.probe_avr_mem_read_o2_trial import run
from tools.probe_avr_stack_inline import optimize_virtual_stack_source


def cross_check(root: Path) -> dict:
    earlier = root / 'stack-o2-g26/fastpath.hex'
    if not earlier.is_file():
        raise ValueError('G26 virtual-stack variant absent; no cross-workload I/O claim')
    expected = hashlib.sha256(earlier.read_bytes()).hexdigest()
    result = run(root, transform=optimize_virtual_stack_source,
                 trial_dir='stack-o2-uart-trial',
                 change='Only out-of-line push8/pop8 compiled O2; same distinct G26 HEX')
    summary_path = root / 'stack-o2-uart-trial/summary.json'
    if result['variant_sha256'] != expected:
        result.update(status='not_verified', equivalence_proven=False,
                      reason='I6/G5 stack variant is not the active-G26 HEX; cannot combine evidence')
        summary_path.write_text(json.dumps(result, indent=2) + '\n')
        raise ValueError(result['reason'])
    result['same_variant_as_active_g26_sha256'] = expected
    summary_path.write_text(json.dumps(result, indent=2) + '\n')
    return result
