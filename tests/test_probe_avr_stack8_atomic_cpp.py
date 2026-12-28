"""Host compile exact old/new byte-stack snippets against independent memory.

Sequential state and boundary check only; AVR ISR/timing fixture is separate.
"""
import shutil
import subprocess

import pytest

from tools.probe_avr_stack8_atomic_trial import PUSH, POP, optimize_stack8_atomic

PREFIX = r'''
#include <cstdint>
#include <cstdio>
#include <cstring>
#define FW_NOINLINE __attribute__((noinline))
namespace CASE {
constexpr uint16_t kStackBase=0x200;
constexpr uint16_t kStackSize=32;
uint8_t SREG=0x80;
uint16_t vsp=0;
volatile uint8_t g_stack[kStackSize]={};
uint8_t memory[65536]={};
unsigned fallback=0;
void cli() { SREG &= ~0x80; }
void vsp_set(uint16_t p) { const uint8_t s=SREG; cli(); vsp=p; SREG=s; }
void mem_write(uint16_t p, uint8_t v, uint32_t) { memory[p]=v; ++fallback; }
uint8_t mem_read(uint16_t p, uint32_t) { ++fallback; return memory[p]; }
'''


def test_compiled_guarded_byte_helpers_preserve_boundary_state(tmp_path):
    compiler = shutil.which('g++')
    if not compiler:
        pytest.skip('Host compiler unavailable')
    source = PUSH + '\n' + POP
    guarded = optimize_stack8_atomic(source)
    main = r'''
int main() {
  const uint16_t positions[] = {0, 1, 0x1fe, 0x1ff, 0x200, 0x201, 0x21d,
                                 0x21e, 0x21f, 0x220, 0x221, 65534, 65535};
  for (uint16_t p : positions) for (uint8_t s : {uint8_t(0x80), uint8_t(0x00),
                                                uint8_t(0xff), uint8_t(0x15)}) {
    for (unsigned byte : {0u, 0x55u, 0xffu}) {
      ref::vsp=trial::vsp=p;
      ref::SREG=trial::SREG=s;
      ref::fallback=trial::fallback=0;
      for (unsigned i=0;i<32;++i) ref::g_stack[i]=trial::g_stack[i]=(uint8_t)i;
      for (unsigned i=0;i<65536;++i) ref::memory[i]=trial::memory[i]=(uint8_t)i;
      ref::push8((uint8_t)byte, 99); trial::push8((uint8_t)byte, 99);
      if (ref::vsp!=trial::vsp || ref::SREG!=trial::SREG ||
          ref::fallback!=trial::fallback ||
          std::memcmp(ref::memory,trial::memory,sizeof(ref::memory))) return 1;
      for (unsigned i=0;i<32;++i) if(ref::g_stack[i]!=trial::g_stack[i]) return 2;
      const uint8_t a=ref::pop8(99), b=trial::pop8(99);
      if(a!=b || ref::vsp!=trial::vsp || ref::vsp!=p ||
         ref::SREG!=trial::SREG || ref::fallback!=trial::fallback) return 3;
    }
  }
  std::puts("byte-stack source sequential state agrees");
}
'''
    code = ('#include <initializer_list>\n' +
            PREFIX.replace('CASE', 'ref') + source + '\n}\n' +
            PREFIX.replace('CASE', 'trial') + guarded + '\n}\n' + main)
    cpp, executable = tmp_path / 'fixture.cpp', tmp_path / 'fixture'
    cpp.write_text(code)
    completed = subprocess.run([compiler, '-std=c++17', '-O2', '-Wall', '-Wextra',
                                str(cpp), '-o', str(executable)], capture_output=True, text=True, timeout=30)
    assert completed.returncode == 0, completed.stderr
    completed = subprocess.run([str(executable)], capture_output=True, text=True, timeout=30)
    assert completed.returncode == 0, completed.stdout + completed.stderr
    assert 'state agrees' in completed.stdout
