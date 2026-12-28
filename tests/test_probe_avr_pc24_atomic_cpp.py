"""Host-compiled comparison of actual old/new wide-PC wrapper source.

An independent mock data/stack model checks every boundary, fallback and
byte ordering. This is NOT an AVR interrupt/timing or all-firmware proof.
"""
import shutil
import subprocess

import pytest

from tools.probe_avr_pc24_atomic_trial import PUSH, POP, optimize_pc24_atomic


PREFIX = r'''
#include <cstdint>
#include <cstdio>
#include <cstring>
#define FW_NOINLINE __attribute__((noinline))
namespace CASE {
constexpr uint16_t kStackBase = 0x0200;
constexpr uint16_t kStackSize = 32;
uint8_t SREG = 0x80;
uint16_t vsp = 0;
volatile uint8_t g_stack[kStackSize] = {};
uint8_t memory[65536] = {};
unsigned fallback = 0;
void cli() { SREG &= ~0x80; }
void vsp_set(uint16_t p) { const uint8_t s = SREG; cli(); vsp = p; SREG = s; }
void mem_write(uint16_t p, uint8_t v, uint32_t) { memory[p] = v; ++fallback; }
uint8_t mem_read(uint16_t p, uint32_t) { ++fallback; return memory[p]; }
void push8(uint8_t v, uint32_t at) {
  const uint16_t p = vsp;
  vsp_set((uint16_t)(p - 1));
  if ((uint16_t)(p - kStackBase) < kStackSize) g_stack[p - kStackBase] = v;
  else mem_write(p, v, at);
}
uint8_t pop8(uint32_t at) {
  const uint16_t p = (uint16_t)(vsp + 1);
  const uint8_t v = (uint16_t)(p - kStackBase) < kStackSize ? g_stack[p - kStackBase] : mem_read(p, at);
  vsp_set(p);
  return v;
}
'''


def test_compiled_old_and_guarded_new_pc24_are_state_equivalent(tmp_path):
    compiler = shutil.which('g++')
    if not compiler:
        pytest.skip('Host C++ compiler not installed')
    original = PUSH + '\n' + POP
    updated = optimize_pc24_atomic(original)
    main = r'''
int main() {
  for (unsigned sp = 0x01fd; sp <= 0x0223; ++sp) {
    for (uint32_t value : {0u, 0xabcdefu, 0xffffffu, 0x42u}) {
      ref::vsp = trial::vsp = (uint16_t)sp;
      ref::fallback = trial::fallback = 0;
      ref::SREG = trial::SREG = 0x80;
      for (unsigned i=0; i<32; ++i) ref::g_stack[i] = trial::g_stack[i] = (uint8_t)(i ^ value);
      for (unsigned i=0; i<65536; ++i) ref::memory[i] = trial::memory[i] = (uint8_t)(i ^ value);
      ref::push24(value, 99); trial::push24(value, 99);
      if (ref::vsp != trial::vsp || ref::SREG != trial::SREG ||
          ref::fallback != trial::fallback ||
          std::memcmp(ref::memory, trial::memory, sizeof(ref::memory))) return 1;
      for (unsigned i=0; i<32; ++i) if (ref::g_stack[i] != trial::g_stack[i]) return 2;
      const uint32_t left = ref::pop24(99), right = trial::pop24(99);
      if (left != right || left != (value & 0xffffffu) ||
          ref::vsp != trial::vsp || ref::vsp != sp || ref::SREG != trial::SREG ||
          ref::fallback != trial::fallback) return 3;
    }
  }
  std::puts("PC24 bounded old/new sequential state agrees");
}
'''
    # Both versions are compiled from the *actual* snippets used by the
    # isolated transform. The rest of the harness is a separate mock model.
    code = ('#include <initializer_list>\n' +
            PREFIX.replace('CASE', 'ref') + original + '\n}\n' +
            PREFIX.replace('CASE', 'trial') + updated + '\n}\n' + main)
    source, exe = tmp_path / 'pc24.cpp', tmp_path / 'pc24'
    source.write_text(code)
    result = subprocess.run([compiler, '-std=c++17', '-O2', '-Wall', '-Wextra',
                             '-o', str(exe), str(source)], capture_output=True, text=True, timeout=30)
    assert result.returncode == 0, result.stderr
    result = subprocess.run([str(exe)], capture_output=True, text=True, timeout=30)
    assert result.returncode == 0, result.stdout + result.stderr
    assert 'state agrees' in result.stdout
