"""Isolated, fail-closed virtual-data-first mem_read trial, NOT product code.

Entry-address evidence from CI 52010549794: in selected post-ready I6/G5
windows, 2/264 and 2/730 mem_read entry arguments are I/O/control, while the
other 262/728 split between virtual data and stack. This is a testable order
hypothesis, not a claim about exclusive helper cost or arbitrary firmware.
"""
from __future__ import annotations

import re

_PREFIX = '''  if (a < 0x20) return r[a];
  if (a < kRamStart) {
'''
_DATA = '  if ((uint16_t)(a - kRamStart) < kDataSize) return g_data[a - kRamStart];\n'
_STACK = '  if ((uint16_t)(a - kStackBase) < kStackSize) return g_stack[a - kStackBase];\n'


def data_first_mem_read(source: str) -> str:
    pattern = r'FW_NOINLINE uint8_t mem_read\(uint16_t a, uint(?:16|32)_t at\) \{\n.*?\n\}'
    matches = list(re.finditer(pattern, source, re.DOTALL))
    if len(matches) != 1 or source.count('FW_NOINLINE void mem_write(') != 1:
        raise ValueError('Expected exactly one unchanged virtual-memory read/write layout')
    start, end = matches[0].span()
    body = source[start:end]
    if (body.count(_PREFIX) != 1 or body.count(_DATA) != 1 or
            body.count(_STACK) != 1 or body.count('  trap(at);\n}') != 1 or
            body.index(_PREFIX) > body.index(_DATA) or body.index(_DATA) > body.index(_STACK)):
        raise ValueError('Expected exact generated helper layout; no trial built')
    # Both lower bounds matter: they prevent low SFR/register addresses being
    # interpreted as SRAM through unsigned wraparound. Preserve all special
    # SREG/SP/RAMPZ/EIND branches verbatim and retain the original trap.
    changed = body.replace(_DATA, '').replace(_STACK, '')
    changed = changed.replace(_PREFIX,
        '  if (a >= kRamStart && (uint16_t)(a - kRamStart) < kDataSize) '
        'return g_data[a - kRamStart];\n'
        '  if (a >= kStackBase && (uint16_t)(a - kStackBase) < kStackSize) '
        'return g_stack[a - kStackBase];\n' + _PREFIX)
    if changed == body:
        raise ValueError('No virtual-memory branch order changed')
    return source[:start] + changed + source[end:]
