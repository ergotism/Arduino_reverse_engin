"""Host-compiled exact new helper matches old read across virtual address map."""
import shutil
import subprocess

import pytest

from tools.probe_avr_g26_data_guard_trial import FAST


def test_real_guarded_cpp_read_preserves_io_sreg_sp_stack_and_fallback(tmp_path):
    compiler = shutil.which('g++')
    if compiler is None:
        pytest.skip('Host C++ compiler not available')
    code = '''#include <cstdint>
#include <cstdio>
#define FW_INLINE inline
constexpr uint16_t kRamStart=0x0200;
constexpr uint16_t kDataSize=256;
constexpr uint16_t kStackBase=0x2100;
constexpr uint16_t kStackSize=32;
static volatile uint8_t g_data[kDataSize];
static volatile uint8_t g_stack[kStackSize];
static uint8_t regs[32];
static uint8_t io[512];
static uint8_t sr=0x82;
static uint16_t vsp=0x211d;
static unsigned fallback=0;
uint8_t mem_read(uint16_t a, uint32_t at) {
  ++fallback;
  if (a<32) return regs[a];
  if (a<kRamStart) {
    if (a==0x5d) return uint8_t(vsp);
    if (a==0x5e) return uint8_t(vsp>>8);
    if (a==0x5f) return sr;
    return io[a];
  }
  if (uint16_t(a-kRamStart)<kDataSize) return g_data[a-kRamStart];
  if (uint16_t(a-kStackBase)<kStackSize) return g_stack[a-kStackBase];
  return uint8_t(at);
}
''' + FAST + '''
int main() {
  for (unsigned i=0; i<32; ++i) regs[i]=uint8_t(0xa0+i);
  for (unsigned i=0; i<512; ++i) io[i]=uint8_t(i*3);
  for (unsigned i=0; i<kDataSize; ++i) g_data[i]=uint8_t(i*7);
  for (unsigned i=0; i<kStackSize; ++i) g_stack[i]=uint8_t(i*11);
  for (unsigned a=0; a<65536; ++a) {
    fallback=0;
    const uint8_t before=mem_read(uint16_t(a), 0x1234);
    const uint8_t after=mem_read_data_guard(uint16_t(a), 0x1234);
    if (before!=after) return 1;
    if (fallback!=(a>=kRamStart && a<kRamStart+kDataSize ? 1u : 2u)) return 2;
  }
  std::puts("full virtual address map agrees");
}
'''
    src = tmp_path / 'guard.cpp'
    exe = tmp_path / 'guard'
    src.write_text(code)
    built = subprocess.run([compiler, '-std=c++11', '-O2', '-Wall', '-Wextra',
                            str(src), '-o', str(exe)], capture_output=True, text=True, timeout=30)
    assert built.returncode == 0, built.stderr
    run = subprocess.run([str(exe)], capture_output=True, text=True, timeout=30)
    assert run.returncode == 0, run.stdout + run.stderr
    assert 'map agrees' in run.stdout
