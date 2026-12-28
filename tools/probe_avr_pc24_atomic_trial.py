"""Isolated CALL/RET 24-bit virtual-stack fast path, never product code.

Native AVR CALL/RET moves its return address as one non-interruptible
instruction. For three slots proven inside the existing virtual stack array,
perform the same byte accesses and one IRQ-masked vsp update; retain the exact
previous helper sequence outside that region (including all traps/SFR cases).
A separate HEX still requires post-ready UART, active GPIO and same-HEX replay.
"""
from __future__ import annotations

import json
import os
from pathlib import Path

from tools.probe_avr_mem_read_o2_trial import run as run_uart
from tools.probe_avr_mem_read_o2_trial import run_g26

PUSH = """FW_NOINLINE void push24(uint32_t v, uint32_t at) {
  push8((uint8_t)v, at);
  push8((uint8_t)(v >> 8), at);
  push8((uint8_t)(v >> 16), at);
}"""
POP = """FW_NOINLINE uint32_t pop24(uint32_t at) {
  const uint8_t top = pop8(at);
  const uint8_t hi = pop8(at);
  const uint8_t lo = pop8(at);
  return ((uint32_t)top << 16) | ((uint16_t)hi << 8) | lo;
}"""

PUSH_FAST = """  // Snapshot virtual SP under one IRQ mask, including guard; no stale SP.
  const uint8_t s = SREG;
  cli();
  const uint16_t p = vsp;
  const uint16_t i = (uint16_t)(p - kStackBase);
  if (i >= 2 && i < kStackSize) {
    vsp = (uint16_t)(p - 3);
    g_stack[i] = (uint8_t)v;
    g_stack[i - 1] = (uint8_t)(v >> 8);
    g_stack[i - 2] = (uint8_t)(v >> 16);
    SREG = s;
    return;
  }
  SREG = s;  // restore before the unchanged out-of-range fallback
"""
POP_FAST = """  // Snapshot virtual SP under one IRQ mask, including guard; no stale SP.
  const uint8_t s = SREG;
  cli();
  const uint16_t p = vsp;
  const uint16_t i = (uint16_t)(p - kStackBase);
  if (kStackSize >= 4 && i < kStackSize - 3) {
    const uint8_t top = g_stack[i + 1];
    const uint8_t hi = g_stack[i + 2];
    const uint8_t lo = g_stack[i + 3];
    vsp = (uint16_t)(p + 3);
    SREG = s;
    return ((uint32_t)top << 16) | ((uint16_t)hi << 8) | lo;
  }
  SREG = s;  // restore before the unchanged out-of-range fallback
"""


def optimize_pc24_atomic(source: str) -> str:
    if source.count(PUSH) != 1 or source.count(POP) != 1 or PUSH_FAST in source or POP_FAST in source:
        raise ValueError('Expected exact wide-PC push/pop wrappers, no existing fast path')
    return source.replace(PUSH, PUSH.replace('{\n', '{\n' + PUSH_FAST, 1), 1).replace(
        POP, POP.replace('{\n', '{\n' + POP_FAST, 1), 1)


def run(root: Path) -> dict:
    uart = run_uart(root, transform=optimize_pc24_atomic,
                    trial_dir='pc24-atomic-trial',
                    change='Only 24-bit return-address wrappers use one guarded atomic SRAM fast path; '
                           'fallback and product unchanged')
    gpio = run_g26(root, trial_dir='pc24-atomic-trial')
    if uart['variant_sha256'] != gpio['variant_sha256']:
        raise ValueError('PC24 atomic trial UART/GPIO variant HEX differs')
    finding = {'status': 'diagnostic_only', 'equivalence_proven': False,
               'variant_sha256': uart['variant_sha256'], 'uart': uart, 'active_g26': gpio,
               'scope': 'One guarded wide-PC return-address fast path; not product, generic equivalence, '
                        'exclusive cost or full-I/O proof.'}
    (root / 'pc24-atomic-trial/combined.json').write_text(json.dumps(finding, indent=2) + '\n')
    return finding


if __name__ == '__main__':
    print(json.dumps(run(Path(os.environ['RUNNER_TEMP']))))
