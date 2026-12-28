"""Exhaustive host semantics of both read orders; not AVR timing proof."""
import re
import shutil
import subprocess

import pytest

from core.analysis.ir_cpp_runtime import core_runtime
from tools.probe_avr_mem_read_region_order import data_first_mem_read


FUNC = re.compile(r'FW_NOINLINE uint8_t mem_read\(.*?\n\}', re.DOTALL)


def test_reorder_fails_closed_on_other_generator_layout():
    source = core_runtime('', True, True)
    changed = data_first_mem_read(source)
    assert changed != source
    assert changed[changed.index('FW_NOINLINE void mem_write('):] == source[
        source.index('FW_NOINLINE void mem_write('):]
    with pytest.raises(ValueError):
        data_first_mem_read(changed)
    with pytest.raises(ValueError):
        data_first_mem_read(source.replace('  trap(at);', '  return 0;', 1))


def _variant(label, function, start, data_size, stack_base, stack_size):
    return f'''
namespace {label} {{
constexpr uint16_t kRamStart = {start}, kDataSize = {data_size};
constexpr uint16_t kStackBase = {stack_base}, kStackSize = {stack_size};
uint8_t r[32], sfr[512], sr, g_rampz, g_eind;
uint16_t vsp;
uint8_t g_data[kDataSize], g_stack[kStackSize];
uint8_t sreg_get() {{ return sr; }}
[[noreturn]] void trap(uint32_t) {{ throw 1; }}
#define FW_NOINLINE
#define _SFR_MEM8(a) sfr[a]
{function}
#undef _SFR_MEM8
#undef FW_NOINLINE
}}
'''


@pytest.mark.skipif(shutil.which('g++') is None, reason='Host C++ compiler unavailable')
def test_every_16bit_input_returns_same_byte_or_traps(tmp_path):
    src = core_runtime('', True, True)
    ordered = data_first_mem_read(src)
    originals = FUNC.findall(src)
    variants = FUNC.findall(ordered)
    assert len(originals) == len(variants) == 1
    parts = ['#include <cstdint>\n']
    checks = []
    for index, (start, size, stack, stack_size) in enumerate((
            (0x100, 0x400, 0x800, 0x100), (0x200, 0x1000, 0x1E00, 0x400),
            (0x200, 0x1400, 0x1E00, 0x400))):
        old, new = f'old{index}', f'new{index}'
        parts.extend((_variant(old, originals[0], start, size, stack, stack_size),
                      _variant(new, variants[0], start, size, stack, stack_size)))
        checks.append(f'''
for (unsigned p = 0; p <= 0xffff; ++p) {{
    int old_trap = 0, new_trap = 0;
    int old_value = -1, new_value = -1;
    try {{ old_value = {old}::mem_read(uint16_t(p), 7); }} catch (int) {{ old_trap = 1; }}
    try {{ new_value = {new}::mem_read(uint16_t(p), 7); }} catch (int) {{ new_trap = 1; }}
    if (old_trap != new_trap || old_value != new_value) return {index + 1};
}}
''')
    path = tmp_path / 'test.cpp'
    path.write_text(''.join(parts) + 'int main() {\n' + ''.join(checks) + 'return 0;\n}\n')
    binary = tmp_path / 'test'
    subprocess.run(['g++', '-std=c++14', '-O2', str(path), '-o', str(binary)],
                   check=True, capture_output=True, text=True, timeout=30)
    subprocess.run([str(binary)], check=True, capture_output=True, timeout=30)
