"""Isolated G26 fn_sub_1068 guarded Y/Z data sites after attested two-read trial.

Expand only four additional Y reads and five Y/Z writes, retaining exact
fallback mem_read/mem_write and volatile virtual data. A runtime bounds guard
protects register, SREG, SP, memory-mapped IO, stack and trap cases. Source and
HEX identity, both active GPIO axes, same-HEX UART and ISR still need checking.
This is firmware-specific diagnostic code, not a generic/product optimization.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
from pathlib import Path

from tools.probe_avr_mem_read_o2_trial import run as run_uart, run_g26
from tools.probe_avr_g26_data_guard_trial import build_transform as build_two_transform, ANCHOR

WRITE_FAST = '''FW_INLINE void mem_write_data_guard(uint16_t a, uint8_t v, uint32_t at) {
  if (a >= kRamStart && (uint16_t)(a - kRamStart) < kDataSize) {
    g_data[a - kRamStart] = v;
    return;
  }
  mem_write(a, v, at);
}
'''
SITES = (
    ('r[18] = mem_read((uint16_t)(pair(28) + 2), 0x107A);  // 107A: ldd r18, Y+2',
     'r[18] = mem_read_data_guard((uint16_t)(pair(28) + 2), 0x107A);  // 107A: ldd r18, Y+2'),
    ('r[19] = mem_read((uint16_t)(pair(28) + 3), 0x107C);  // 107C: ldd r19, Y+3',
     'r[19] = mem_read_data_guard((uint16_t)(pair(28) + 3), 0x107C);  // 107C: ldd r19, Y+3'),
    ('r[18] = mem_read((uint16_t)(pair(28) + 4), 0x10A6);  // 10A6: ldd r18, Y+4',
     'r[18] = mem_read_data_guard((uint16_t)(pair(28) + 4), 0x10A6);  // 10A6: ldd r18, Y+4'),
    ('r[19] = mem_read((uint16_t)(pair(28) + 5), 0x10A8);  // 10A8: ldd r19, Y+5',
     'r[19] = mem_read_data_guard((uint16_t)(pair(28) + 5), 0x10A8);  // 10A8: ldd r19, Y+5'),
    ('mem_write((uint16_t)(pair(28) + 1), r[25], 0x109E);  // 109E: std Y+1, r25',
     'mem_write_data_guard((uint16_t)(pair(28) + 1), r[25], 0x109E);  // 109E: std Y+1, r25'),
    ('mem_write(pair(28), r[24], 0x10A0);  // 10A0: st Y, r24',
     'mem_write_data_guard(pair(28), r[24], 0x10A0);  // 10A0: st Y, r24'),
    ('mem_write((uint16_t)(pair(28) + 3), r[17], 0x10A2);  // 10A2: std Y+3, r17',
     'mem_write_data_guard((uint16_t)(pair(28) + 3), r[17], 0x10A2);  // 10A2: std Y+3, r17'),
    ('mem_write((uint16_t)(pair(28) + 2), r[16], 0x10A4);  // 10A4: std Y+2, r16',
     'mem_write_data_guard((uint16_t)(pair(28) + 2), r[16], 0x10A4);  // 10A4: std Y+2, r16'),
    ('mem_write(pair(30), r[1], 0x10B0);  // 10B0: st Z, r1',
     'mem_write_data_guard(pair(30), r[1], 0x10B0);  // 10B0: st Z, r1'),
)


def optimize_all_fn_data(source: str) -> str:
    if (source.count(ANCHOR) != 1 or WRITE_FAST in source or
            source.count('FW_INLINE uint8_t mem_read_data_guard(') != 1 or
            source.count('FW_NOINLINE void mem_write(uint16_t a, uint8_t v, uint32_t at) {') != 1):
        raise ValueError('Expected exact two-read guarded Mega parent')
    matches = list(re.finditer(r'static uint32_t fn_sub_1068\(\) \{\n.*?\n\}', source, re.DOTALL))
    if len(matches) != 1:
        raise ValueError('Unique G26 generated function required')
    body = matches[0].group()
    for old, new in SITES:
        if body.count(old) != 1 or new in body or source.count(old) != 1:
            raise ValueError('Expected exact additional IR memory site: ' + old[:46])
        body = body.replace(old, new, 1)
    changed = source[:matches[0].start()] + body + source[matches[0].end():]
    changed = changed.replace(ANCHOR, WRITE_FAST + ANCHOR, 1)
    restored = changed.replace(WRITE_FAST, '', 1)
    for old, new in SITES:
        restored = restored.replace(new, old, 1)
    if restored != source:
        raise ValueError('Changed more than nine guarded G26 sites and write helper')
    return changed


def build_transform(root: Path):
    parent = root / 'g26-data-guard-trial'
    combined = json.loads((parent / 'combined.json').read_text())
    identity = json.loads((parent / 'source_identity.json').read_text())
    saved = (parent / 'generated.cpp').read_text()
    two_transform, previous_sha = build_two_transform(root)
    if (combined['status'] != 'diagnostic_only' or
            combined['previous_guarded_o2_sha256'] != previous_sha or
            combined['variant_sha256'] != identity['candidate_sha256'] or
            combined['variant_sha256'] != hashlib.sha256((parent / 'fastpath.hex').read_bytes()).hexdigest() or
            identity['generated_sha256'] != hashlib.sha256(saved.encode()).hexdigest()):
        raise ValueError('Exact two-read parent source/HEX not attested')

    def transform(source: str) -> str:
        previous = two_transform(source)
        if previous != saved:
            raise ValueError('Regenerated two-read source changed')
        return optimize_all_fn_data(previous)
    return transform, combined['variant_sha256']


def run(root: Path) -> dict:
    transform, parent_sha = build_transform(root)
    uart = run_uart(root, transform=transform, trial_dir='g26-data-guard-full-trial',
                    change='Only additional four Y reads/five Y/Z writes in exact fn_sub_1068 after two-read guard')
    if uart['variant_sha256'] == parent_sha:
        raise ValueError('Expanded G26 guard compiled to byte-identical parent HEX')
    gpio = run_g26(root, trial_dir='g26-data-guard-full-trial')
    if uart['variant_sha256'] != gpio['variant_sha256']:
        raise ValueError('Expanded G26 data-guard UART/GPIO HEX differs')
    result = {'status': 'diagnostic_only', 'equivalence_proven': False,
              'previous_two_read_sha256': parent_sha,
              'variant_sha256': uart['variant_sha256'], 'uart': uart,
              'active_g26': gpio,
              'scope': 'Bounded eleven G26 virtual data read/write sites with original fallback; '
                       'separate HEX on selected UART/G26, not product or all-I/O/ISR equivalence.'}
    (root / 'g26-data-guard-full-trial/combined.json').write_text(json.dumps(result, indent=2) + '\n')
    return result


if __name__ == '__main__':
    print(json.dumps(run(Path(os.environ['RUNNER_TEMP']))))
