"""Isolated stack-first virtual-memory write trial, not a product optimization.

Only the *order* of mutually disjoint virtual data and stack regions changes.
All register, SREG/SP, RAMPZ/EIND and SFR writes retain their original cases.
The generated source/HEX must be rebuilt and checked on independent circuits.
"""
from __future__ import annotations

import re

_STACK = '  else if ((uint16_t)(a - kStackBase) < kStackSize) g_stack[a - kStackBase] = v;\n'
_DATA = ('  if (a >= kRamStart && (uint16_t)(a - kRamStart) < kDataSize) '
         'g_data[a - kRamStart] = v;\n')
_START = ('  // Common SRAM writes first; the lower bound prevents unsigned I/O aliasing.\n'
          + _DATA)


def stack_first_mem_write(source: str) -> str:
    pattern = r'FW_NOINLINE void mem_write\(uint16_t a, uint8_t v, uint(?:16|32)_t at\) \{\n.*?\n\}'
    matches = list(re.finditer(pattern, source, re.DOTALL))
    if len(matches) != 1 or source.count('FW_NOINLINE uint8_t mem_read(') != 1:
        raise ValueError('Expected exactly one generated virtual write/read layout')
    constants = {}
    for key in ('kRamStart', 'kDataSize', 'kStackBase', 'kStackSize'):
        values = re.findall(rf'constexpr uint16_t {key} = 0x([0-9A-Fa-f]+);', source)
        if len(values) != 1:
            raise ValueError(f'Expected one generated {key} constant')
        constants[key] = int(values[0], 16)
    ram, data = constants['kRamStart'], constants['kDataSize']
    stack, count = constants['kStackBase'], constants['kStackSize']
    if not (0x20 <= ram <= 0xffff and data > 0 and count > 0 and
            ram + data <= stack and stack + count <= 0x10000):
        raise ValueError('Virtual data/stack overlap or wrap; reordering is unsafe')
    start, end = matches[0].span()
    body = source[start:end]
    if (body.count(_START) != 1 or body.count(_STACK) != 1 or
            body.count('  else trap(at);\n}') != 1 or body.index(_START) > body.index(_STACK)):
        raise ValueError('Unexpected virtual write helper layout; no variant built')
    changed = body.replace(_STACK, '')
    changed = changed.replace(_START,
        '  // Isolated trial: check virtual stack before virtual data.\n'
        '  if (a >= kStackBase && (uint16_t)(a - kStackBase) < kStackSize) '
        'g_stack[a - kStackBase] = v;\n'
        '  else if (a >= kRamStart && (uint16_t)(a - kRamStart) < kDataSize) '
        'g_data[a - kRamStart] = v;\n')
    if changed == body:
        raise ValueError('No virtual-memory write order changed')
    return source[:start] + changed + source[end:]
