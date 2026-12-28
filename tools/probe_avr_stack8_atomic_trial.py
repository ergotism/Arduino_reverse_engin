"""Sequential, isolated AVR virtual byte-stack atomic fast path experiment.

Change ONLY push8/pop8 on the previously attested guarded-PC24+whole-O2
source. The guarded path masks interrupts BEFORE virtual SP snapshot/guard and
restores the original SREG; the previous helper body is an unchanged fallback.
This is not generic ISR-equivalence or product firmware. A distinct HEX must
pass post-ready UART, active GPIO, same-HEX repeat and independent fixtures.
"""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path

from tools.probe_avr_mem_read_o2_trial import run as run_uart
from tools.probe_avr_mem_read_o2_trial import run_g26
from tools.probe_avr_pc24_atomic_o2 import build_transform as build_prior_transform

PUSH = """FW_NOINLINE void push8(uint8_t v, uint32_t at) {
  const uint16_t p = vsp;
  vsp_set((uint16_t)(p - 1));
  if ((uint16_t)(p - kStackBase) < kStackSize) g_stack[p - kStackBase] = v;
  else mem_write(p, v, at);
}"""
POP = """FW_NOINLINE uint8_t pop8(uint32_t at) {
  const uint16_t p = (uint16_t)(vsp + 1);
  const uint8_t v = (uint16_t)(p - kStackBase) < kStackSize ? g_stack[p - kStackBase] : mem_read(p, at);
  vsp_set(p);
  return v;
}"""

PUSH_FAST = """  {
    // AVR PUSH is one non-interruptible instruction: SP and byte move together.
    const uint8_t s = SREG;
    cli();
    const uint16_t guarded_p = vsp;
    if ((uint16_t)(guarded_p - kStackBase) < kStackSize) {
      vsp = (uint16_t)(guarded_p - 1);
      g_stack[guarded_p - kStackBase] = v;
      SREG = s;
      return;
    }
    SREG = s;  // no virtual I/O, trap or fallback while masked
  }
"""
POP_FAST = """  {
    // AVR POP is atomic with respect to IRQ; snapshot SP under the mask.
    const uint8_t s = SREG;
    cli();
    const uint16_t guarded_p = (uint16_t)(vsp + 1);
    if ((uint16_t)(guarded_p - kStackBase) < kStackSize) {
      const uint8_t guarded_v = g_stack[guarded_p - kStackBase];
      vsp = guarded_p;
      SREG = s;
      return guarded_v;
    }
    SREG = s;  // legacy out-of-stack path remains unchanged
  }
"""


def optimize_stack8_atomic(source: str) -> str:
    if (source.count(PUSH) != 1 or source.count(POP) != 1 or
            PUSH_FAST in source or POP_FAST in source):
        raise ValueError('Expected exact out-of-line Mega byte-stack helpers')
    return source.replace(PUSH, PUSH.replace('{\n', '{\n' + PUSH_FAST, 1), 1).replace(
        POP, POP.replace('{\n', '{\n' + POP_FAST, 1), 1)


def build_transform(root: Path):
    parent = root / 'pc24-atomic-o2-trial'
    combined = json.loads((parent / 'combined.json').read_text())
    identity = json.loads((parent / 'source_identity.json').read_text())
    saved = (parent / 'generated.cpp').read_text()
    prior_transform, guarded_sha = build_prior_transform(root)
    if (combined['status'] != 'diagnostic_only' or
            combined['prior_guarded_sha256'] != guarded_sha or
            combined['variant_sha256'] != identity['candidate_sha256'] or
            combined['variant_sha256'] != hashlib.sha256((parent / 'fastpath.hex').read_bytes()).hexdigest() or
            identity['generated_sha256'] != hashlib.sha256(saved.encode()).hexdigest()):
        raise ValueError('Exact prior sequential source/HEX identity unavailable')

    def transform(source: str) -> str:
        prior = prior_transform(source)
        if prior != saved:
            raise ValueError('Sequential guarded-PC24+O2 source changed')
        changed = optimize_stack8_atomic(prior)
        if changed.replace(PUSH_FAST, '', 1).replace(POP_FAST, '', 1) != prior:
            raise ValueError('Trial changed more than guarded byte-stack fast paths')
        return changed
    return transform, combined['variant_sha256']


def run(root: Path) -> dict:
    transform, parent_sha = build_transform(root)
    uart = run_uart(root, transform=transform, trial_dir='stack8-atomic-trial',
                    change='Only IRQ-guarded byte-stack common path after attested PC24+O2 source')
    gpio = run_g26(root, trial_dir='stack8-atomic-trial')
    if uart['variant_sha256'] == parent_sha or uart['variant_sha256'] != gpio['variant_sha256']:
        raise ValueError('Distinct byte-stack variant missing or UART/GPIO HEX differs')
    result = {'status': 'diagnostic_only', 'equivalence_proven': False,
              'previous_pc24_o2_sha256': parent_sha, 'variant_sha256': uart['variant_sha256'],
              'uart': uart, 'active_g26': gpio,
              'scope': 'Only byte-stack common fast path changed after prior attested PC24+O2. '
                       'IRQ masked before SP snapshot and restored before unchanged fallback. '
                       'Separate HEX and selected own-HEX UART/GPIO; not product or general equivalence.'}
    (root / 'stack8-atomic-trial/combined.json').write_text(json.dumps(result, indent=2) + '\n')
    return result


if __name__ == '__main__':
    print(json.dumps(run(Path(os.environ['RUNNER_TEMP']))))
