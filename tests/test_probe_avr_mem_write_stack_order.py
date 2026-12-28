"""Exhaustive host equivalence of isolated write-order trial, no AVR timing claim."""
import re
import shutil
import subprocess

import pytest

from core.analysis.ir_cpp_runtime import core_runtime
from tools.probe_avr_mem_write_stack_order import stack_first_mem_write


WRITE = re.compile(r'FW_NOINLINE void mem_write\(.*?\n\}', re.DOTALL)
CONSTANTS = ('constexpr uint16_t kRamStart = 0x0200;\n'
             'constexpr uint16_t kDataSize = 0x1400;\n'
             'constexpr uint16_t kStackBase = 0x1E00;\n'
             'constexpr uint16_t kStackSize = 0x0400;\n')


def _source():
    return CONSTANTS + core_runtime('', True, True)


def test_transform_changes_only_virtual_write_and_refuses_layout_drift():
    source = _source()
    changed = stack_first_mem_write(source)
    assert changed != source
    assert changed[:changed.index('FW_NOINLINE void mem_write(')] == source[
        :source.index('FW_NOINLINE void mem_write(')]
    with pytest.raises(ValueError):
        stack_first_mem_write(changed)
    with pytest.raises(ValueError):
        stack_first_mem_write(source.replace('else trap(at);', 'else return;', 1))
    with pytest.raises(ValueError, match='overlap'):
        stack_first_mem_write(source.replace('kStackBase = 0x1E00', 'kStackBase = 0x1000'))
    with pytest.raises(ValueError, match='overlap'):
        stack_first_mem_write(source.replace('kStackBase = 0x1E00', 'kStackBase = 0xFF00'))


def _namespace(label, function, start, data, stack, count):
    return f'''
namespace {label} {{
constexpr uint16_t kRamStart = {start}, kDataSize = {data};
constexpr uint16_t kStackBase = {stack}, kStackSize = {count};
uint8_t r[32] = {{}}, sfr[512] = {{}}, g_data[kDataSize] = {{}}, g_stack[kStackSize] = {{}};
uint8_t sr = 0, sreg_i = 0, g_rampz = 0, g_eind = 0;
uint16_t vsp = 0x1234;
uint32_t trap_count = 0;
void vsp_set(uint16_t v) {{ vsp = v; }}
void sreg_set(uint8_t v) {{ sr = v & 127; sreg_i = v & 128; }}
void trap(uint32_t) {{ ++trap_count; }}
#define _SFR_MEM8(a) sfr[a]
#define FW_NOINLINE
{function}
#undef FW_NOINLINE
#undef _SFR_MEM8
}}
'''


@pytest.mark.skipif(shutil.which('g++') is None, reason='Host C++ compiler missing')
def test_all_65536_addresses_and_side_effects_on_328p_and_2560_layouts(tmp_path):
    source = _source()
    old = WRITE.findall(source)
    new = WRITE.findall(stack_first_mem_write(source))
    assert len(old) == len(new) == 1
    parts = ['#include <cstdint>\n#include <cstring>\n']
    checks = []
    for i, (start, data, stack, count) in enumerate(((0x100, 1024, 0x800, 256),
                                                      (0x200, 4096, 0x1E00, 1024),
                                                      (0x200, 5120, 0x1E00, 1024))):
        a, b = f'old{i}', f'new{i}'
        parts.extend((_namespace(a, old[0], start, data, stack, count),
                      _namespace(b, new[0], start, data, stack, count)))
        fields = ('r', 'sfr', 'g_data', 'g_stack')
        equal = ' && '.join(f'!memcmp({a}::{field}, {b}::{field}, sizeof({a}::{field}))'
                            for field in fields)
        checks.append(f'''
for (unsigned address = 0; address <= 0xffff; ++address) {{
    const uint8_t v = uint8_t(address ^ (address >> 8));
    {a}::mem_write(uint16_t(address), v, 0x1234);
    {b}::mem_write(uint16_t(address), v, 0x1234);
    if (!({equal}) || {a}::vsp != {b}::vsp || {a}::sr != {b}::sr ||
        {a}::sreg_i != {b}::sreg_i || {a}::g_rampz != {b}::g_rampz ||
        {a}::g_eind != {b}::g_eind || {a}::trap_count != {b}::trap_count)
        return {i + 1};
}}
''')
    path = tmp_path / 'test.cpp'
    path.write_text(''.join(parts) + 'int main() {\n' + ''.join(checks) + 'return 0;\n}\n')
    exe = tmp_path / 'test'
    subprocess.run(['g++', '-std=c++14', '-O2', str(path), '-o', str(exe)],
                   capture_output=True, check=True, text=True, timeout=30)
    subprocess.run([str(exe)], check=True, capture_output=True, timeout=30)
