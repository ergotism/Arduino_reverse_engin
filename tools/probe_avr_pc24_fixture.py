"""Independent Mega2560 active GPIO control for wide-PC wrapper semantics.

A minimal AVR-GCC firmware exercises push/pop with a periodic hardware timer
ISR. Two separate HEX images contain the actual old and guarded new snippets.
Only this fixture's selected GPIO and state assertions are tested, not an
arbitrary user's binary or physical timing equivalence.
"""
from __future__ import annotations

import hashlib
import json
import subprocess
from pathlib import Path

from core.emulator.simulide_automation import SimulIDEAutomation
from tools.compare_simulide_pair import compare
from tools.probe_avr_pc24_atomic_trial import POP, PUSH, optimize_pc24_atomic

START = r'''
#include <avr/io.h>
#include <avr/interrupt.h>
#include <stdint.h>
#define FW_NOINLINE static __attribute__((noinline, used))
namespace fw {
constexpr uint16_t kStackBase = 0x0200;
constexpr uint16_t kStackSize = 32;
static volatile uint16_t vsp = kStackBase + 29;
static volatile uint8_t g_stack[kStackSize];
static volatile uint8_t fault;
static void vsp_set(uint16_t p) { const uint8_t s=SREG; cli(); vsp=p; SREG=s; }
static void mem_write(uint16_t, uint8_t, uint32_t) { fault=1; }
static uint8_t mem_read(uint16_t, uint32_t) { fault=1; return 0; }
static void push8(uint8_t v, uint32_t at) {
  const uint16_t p=vsp;
  vsp_set((uint16_t)(p-1));
  if ((uint16_t)(p-kStackBase)<kStackSize) g_stack[p-kStackBase]=v;
  else mem_write(p,v,at);
}
static uint8_t pop8(uint32_t at) {
  const uint16_t p=(uint16_t)(vsp+1);
  const uint8_t v=(uint16_t)(p-kStackBase)<kStackSize ? g_stack[p-kStackBase] : mem_read(p,at);
  vsp_set(p);
  return v;
}
'''
END = r'''
}
ISR(TIMER0_OVF_vect) {
  static uint8_t count;
  if (fw::fault) PORTD &= (uint8_t)~_BV(PD7);
  else if (++count == 1 || count == 2) PORTD ^= _BV(PD7);
}
int main() {
  DDRD |= _BV(DDD7);
  PORTD &= (uint8_t)~_BV(PD7);
  TCCR0B = _BV(CS02) | _BV(CS00);  // 16 MHz / 1024 / 256: two visible edges in 40 ms.
  TIMSK0 = _BV(TOIE0);
  sei();
  for (;;) {
    for (uint16_t i=0; i<48; ++i) {
      const uint16_t prior=fw::vsp;
      const uint32_t word=(uint32_t)(0x123400u | i);
      fw::push24(word, 0);
      if (fw::pop24(0) != word || fw::vsp != prior) fw::fault=1;
    }
  }
}
'''


def make_source(fast: bool) -> str:
    wrappers = PUSH + '\n' + POP
    if fast:
        wrappers = optimize_pc24_atomic(wrappers)
    return START + wrappers + END


def run(root: Path) -> dict:
    out = root / 'pc24-independent-fixture'
    out.mkdir(parents=True, exist_ok=True)
    for label, fast in (('baseline', False), ('guarded', True)):
        src, elf, image = (out / f'{label}.{ext}' for ext in ('cpp', 'elf', 'hex'))
        src.write_text(make_source(fast))
        subprocess.run(['avr-g++', '-mmcu=atmega2560', '-DF_CPU=16000000UL', '-Os',
                        '-std=gnu++11', '-fno-exceptions', str(src), '-o', str(elf)],
                       check=True, capture_output=True, text=True, timeout=45)
        subprocess.run(['avr-objcopy', '-O', 'ihex', '-R', '.eeprom', str(elf), str(image)],
                       check=True, capture_output=True, text=True, timeout=15)
    images = [out / f'{label}.hex' for label in ('baseline', 'guarded')]
    digests = [hashlib.sha256(path.read_bytes()).hexdigest() for path in images]
    if len(set(digests)) != 2:
        raise ValueError('Independent fixture images identical; no two-HEX trial')
    plan = {'duration_s': .04, 'tolerance_s': .00002, 'inputs': [],
            'channels': {'mega2560-63-PORTD7': 'mega2560-63-PORTD7'}}
    scenario = out / 'scenario.json'
    scenario.write_text(json.dumps(plan, indent=2) + '\n')
    runner = root / 'simulide-sr2/build-managed/executables/SimulIDE_1.1.0-SR2/simulide'
    circuit = root / 'pair-setup/circuit.sim1'
    manifest = compare(runner, circuit, 'mega2560-63', 'atmega2560',
                       *images, scenario, out / 'pair', timeout_s=120)
    if manifest['status'] != 'observations_match':
        raise ValueError('Independent fixture active GPIO cross-HEX NOT_VERIFIED or mismatch: '
                         + str(manifest.get('error', manifest.get('mismatch_count'))))
    report = json.loads(Path(manifest['report_path']).read_text())
    if (not report['matched_observations'] or report['mismatch_count'] or
            any(report[side]['signals']['mega2560-63-PORTD7']['initial_level'] != 0 or
                len(report[side]['signals']['mega2560-63-PORTD7']['edges']) != 2 or
                [e[1] for e in report[side]['signals']['mega2560-63-PORTD7']['edges']] != [1, 0]
                for side in ('original', 'reconstructed'))):
        raise ValueError('Independent fixture did not show exactly two active timer edges')
    for index, label in enumerate(('baseline', 'guarded')):
        repeated = SimulIDEAutomation(runner).verify(circuit, 'mega2560-63', 'atmega2560',
                         images[index], images[index], plan, out / f'{label}-repeat')['report']
        if (not repeated['matched_observations'] or
                repeated['runner_binary_sha256'] != report['runner_binary_sha256'] or
                repeated['circuit_source_sha256'] != report['circuit_source_sha256'] or
                any(r['request']['firmware_sha256'] != digests[index] for r in repeated['runs']) or
                any(repeated[side]['signals'] != report[('original', 'reconstructed')[index]]['signals']
                    for side in ('original', 'reconstructed'))):
            raise ValueError(f'{label} fixture same-HEX active GPIO repeat NOT_VERIFIED')
    finding = {'status': 'diagnostic_only', 'equivalence_proven': False,
               'baseline_sha256': digests[0], 'guarded_sha256': digests[1],
               'same_hex_exact_repeat': True, 'selected_gpio_matched_within_tolerance': True,
               'selected_edges': {side: report[side]['signals']['mega2560-63-PORTD7']['edges']
                                  for side in ('original', 'reconstructed')},
               'scope': 'Independent 2560 C++ fixture exercises both wrapper snippets with Timer0 ISR, '
                        'two active selected GPIO edges and same-HEX repeats; no claim for product '
                        'firmware, unseen I/O, all stack addresses or physical hardware.'}
    (out / 'summary.json').write_text(json.dumps(finding, indent=2) + '\n')
    return finding


if __name__ == '__main__':
    import os
    print(json.dumps(run(Path(os.environ['RUNNER_TEMP']))))
