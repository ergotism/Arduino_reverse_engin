"""Actual guarded write C++ agrees with fallback including low IO/control."""
import shutil
import subprocess

import pytest

from tools.probe_avr_g26_data_guard_full_trial import WRITE_FAST


def test_exact_guarded_write_across_all_16bit_addresses(tmp_path):
    compiler = shutil.which('g++')
    if compiler is None:
        pytest.skip('Host compiler unavailable')
    src = '''#include <cstdint>
#include <cstdio>
#define FW_INLINE inline
constexpr uint16_t kRamStart=0x0200;
constexpr uint16_t kDataSize=256;
static volatile uint8_t g_data[kDataSize];
static uint8_t memory[65536];
static unsigned fallback=0;
void mem_write(uint16_t a, uint8_t v, uint32_t) {
  ++fallback;
  if (a>=kRamStart && uint16_t(a-kRamStart)<kDataSize) g_data[a-kRamStart]=v;
  else memory[a]=v;  // virtual register, IO, SP, SREG, stack or trap surrogate
}
''' + WRITE_FAST + '''
int main() {
  for (unsigned a=0; a<65536; ++a) {
    const uint8_t value=uint8_t(a*13);
    memory[a]=0x33;
    if (a>=kRamStart && a<kRamStart+kDataSize) g_data[a-kRamStart]=0x33;
    fallback=0;
    mem_write(uint16_t(a), value, 0x1234);
    const uint8_t expected=(a>=kRamStart && a<kRamStart+kDataSize)
      ? g_data[a-kRamStart] : memory[a];
    if (expected!=value || fallback!=1) return 1;
    memory[a]=0x33;
    if (a>=kRamStart && a<kRamStart+kDataSize) g_data[a-kRamStart]=0x33;
    fallback=0;
    mem_write_data_guard(uint16_t(a), value, 0x1234);
    const uint8_t actual=(a>=kRamStart && a<kRamStart+kDataSize)
      ? g_data[a-kRamStart] : memory[a];
    if (actual!=expected || fallback!=(a>=kRamStart && a<kRamStart+kDataSize ? 0u : 1u)) return 2;
  }
  std::puts("guarded write matches all address classes");
}
'''
    code, exe = tmp_path / 'write.cpp', tmp_path / 'write'
    code.write_text(src)
    built = subprocess.run([compiler, '-std=c++11', '-O2', '-Wall', '-Wextra',
                            str(code), '-o', str(exe)], capture_output=True, text=True, timeout=30)
    assert built.returncode == 0, built.stderr
    ran = subprocess.run([str(exe)], capture_output=True, text=True, timeout=30)
    assert ran.returncode == 0, ran.stdout + ran.stderr
