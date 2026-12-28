"""Two-site guarded virtual data read trial in exact G26 generated function.

Only replace the original IR Y and Y+1 read calls in SHA-checked sequential
PC24+O2 source. If address is proven by a runtime guard to be virtual data,
read the same volatile byte; otherwise use the unchanged mem_read including
register/IO/SREG/SP/stack/trap paths. Not a generalized backend, ISR timing
proof or product change; compile a separate HEX and measure both active axes.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
from pathlib import Path

from tools.probe_avr_mem_read_o2_trial import run as run_uart, run_g26
from tools.probe_avr_pc24_atomic_o2 import build_transform as build_o2_transform

ANCHOR = 'FW_NOINLINE void push8(uint8_t v, uint32_t at) {'
FAST = '''FW_INLINE uint8_t mem_read_data_guard(uint16_t a, uint32_t at) {
  if (a >= kRamStart && (uint16_t)(a - kRamStart) < kDataSize)
    return g_data[a - kRamStart];
  return mem_read(a, at);
}
'''
SITES = (
    ('r[24] = mem_read(pair(28), 0x1072);  // 1072: ld r24, Y',
     'r[24] = mem_read_data_guard(pair(28), 0x1072);  // 1072: ld r24, Y'),
    ('r[25] = mem_read((uint16_t)(pair(28) + 1), 0x1074);  // 1074: ldd r25, Y+1',
     'r[25] = mem_read_data_guard((uint16_t)(pair(28) + 1), 0x1074);  // 1074: ldd r25, Y+1'),
)


def optimize_two_reads(source: str) -> str:
    if (source.count(ANCHOR) != 1 or FAST in source or
            source.count('FW_NOINLINE uint8_t mem_read(uint16_t a, uint32_t at) {') != 1):
        raise ValueError('Expected exact AVR Mega virtual memory and byte-stack layout')
    matches = list(re.finditer(r'static uint32_t fn_sub_1068\(\) \{\n.*?\n\}', source, re.DOTALL))
    if len(matches) != 1:
        raise ValueError('Unique G26 generated function required')
    body = matches[0].group()
    for old, new in SITES:
        if body.count(old) != 1 or new in body or source.count(old) != 1:
            raise ValueError('Expected one exact original IR Y read site: ' + old[:45])
        body = body.replace(old, new, 1)
    changed = source[:matches[0].start()] + body + source[matches[0].end():]
    changed = changed.replace(ANCHOR, FAST + ANCHOR, 1)
    reversed_source = changed.replace(FAST, '', 1)
    for old, new in SITES:
        reversed_source = reversed_source.replace(new, old, 1)
    if reversed_source != source:
        raise ValueError('Read trial changed more than guarded helper and two IR sites')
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
        raise ValueError('Exact guarded-PC24+O2 parent source/HEX not attested')

    def transform(source: str) -> str:
        previous = prior_transform(source)
        if previous != saved:
            raise ValueError('Regenerated guarded-PC24+O2 source changed')
        return optimize_two_reads(previous)
    return transform, combined['variant_sha256']


def run(root: Path) -> dict:
    transform, parent_sha = build_transform(root)
    uart = run_uart(root, transform=transform, trial_dir='g26-data-guard-trial',
                    change='Only two 0x1072/0x1074 guarded virtual-data reads in exact G26 function after PC24+O2')
    if uart['variant_sha256'] == parent_sha:
        raise ValueError('Two-site guard compiled to byte-identical parent HEX; no distinct speed trial')
    gpio = run_g26(root, trial_dir='g26-data-guard-trial')
    if uart['variant_sha256'] != gpio['variant_sha256']:
        raise ValueError('Distinct guarded-read UART/G26 HEX identity missing')
    result = {'status': 'diagnostic_only', 'equivalence_proven': False,
              'previous_guarded_o2_sha256': parent_sha,
              'variant_sha256': uart['variant_sha256'], 'uart': uart,
              'active_g26': gpio,
              'scope': 'Only two guarded virtual-data reads, unchanged fallback and product, '
                       'own separate HEX, selected UART and active G26 same-HEX repeats; '
                       'not generalized alias/ISR timing or all-I/O equivalence.'}
    (root / 'g26-data-guard-trial/combined.json').write_text(json.dumps(result, indent=2) + '\n')
    return result


if __name__ == '__main__':
    print(json.dumps(run(Path(os.environ['RUNNER_TEMP']))))
