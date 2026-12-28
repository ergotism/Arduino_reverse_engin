"""Independent Mega2560 IRQ/active-GPIO fixture for exact old/new push8/pop8.

Two distinct AVR-GCC HEX images execute the actual helper snippets. Timer0 ISR
pushes/pops a byte on the *same* virtual stack used by foreground. Selected
GPIO timing and same-HEX replay are fixture-only, not product equivalence.
"""
from __future__ import annotations

import hashlib
import json
import os
import subprocess
from pathlib import Path

from core.analysis.ir_cpp_runtime import _PC24
from core.emulator.simulide_automation import SimulIDEAutomation
from tools.compare_simulide_pair import compare
from tools.probe_avr_stack8_atomic_trial import PUSH, POP, optimize_stack8_atomic

START = r'''
#include <avr/io.h>
#include <avr/interrupt.h>
#include <stdint.h>
#define FW_NOINLINE static __attribute__((noinline, used))
namespace fw {
constexpr uint16_t kStackBase=0x0200;
constexpr uint16_t kStackSize=32;
static volatile uint16_t vsp=kStackBase+29;
static volatile uint8_t g_stack[kStackSize];
static volatile uint8_t fault;
static volatile uint8_t foreground_stack_phase;
static void vsp_set(uint16_t p) { const uint8_t s=SREG; cli(); vsp=p; SREG=s; }
static void mem_write(uint16_t, uint8_t, uint32_t) { fault=1; }
static uint8_t mem_read(uint16_t, uint32_t) { fault=1; return 0; }
'''
END = r'''
}
ISR(TIMER0_OVF_vect) {
  static uint8_t count;
  const uint16_t prior=fw::vsp;
  fw::push8(0x5a, 0);
  if (fw::pop8(0)!=0x5a || fw::vsp!=prior) fw::fault=1;
  if (fw::fault) PORTD &= (uint8_t)~_BV(PD7);
  // Active output proves at least two interrupts during a foreground stack phase.
  else if (fw::foreground_stack_phase && (++count==1 || count==2)) PORTD ^= _BV(PD7);
}
int main() {
  DDRD |= _BV(DDD7);
  PORTD &= (uint8_t)~_BV(PD7);
  TCCR0B = _BV(CS02) | _BV(CS00);
  TIMSK0 = _BV(TOIE0);
  sei();
  for (;;) for (uint16_t i=0; i<48; ++i) {
    const uint16_t prior=fw::vsp;
    const uint32_t word=(uint32_t)(0x123400u | i);
    fw::foreground_stack_phase=1;
    fw::push24(word, 0);
    const uint32_t popped=fw::pop24(0);
    fw::foreground_stack_phase=0;
    if (popped!=word || fw::vsp!=prior) fw::fault=1;
  }
}
'''


def make_source(fast: bool) -> str:
    helpers = PUSH + '\n' + POP
    if fast:
        helpers = optimize_stack8_atomic(helpers)
    return START + helpers + '\n' + _PC24 + END


def validate_overlap_edges(report: dict) -> None:
    """Do not treat a quiet or single-overlap fixture as a timing PASS."""
    if (report.get('matched_observations') is not True or report.get('mismatch_count') != 0):
        raise ValueError('Independent byte-stack fixture observations mismatch')
    for side in ('original', 'reconstructed'):
        pin = report[side]['signals']['mega2560-63-PORTD7']
        edges = pin['edges']
        if (pin['initial_level'] != 0 or pin.get('unknown') is not False or
                pin.get('same_tick_transitions') is not False or len(edges) != 2 or
                [edge[1] for edge in edges] != [1, 0] or
                any(type(edge[0]) not in (int, float) or not 0 < edge[0] < .12
                    for edge in edges) or edges[0][0] >= edges[1][0]):
            raise ValueError('Independent byte-stack fixture lacks two active GPIO edges')


def run(root: Path) -> dict:
    out = root / 'stack8-atomic-fixture'
    out.mkdir(parents=True, exist_ok=True)
    for name, fast in (('baseline', False), ('guarded', True)):
        cpp, elf, image = (out / f'{name}.{ext}' for ext in ('cpp', 'elf', 'hex'))
        cpp.write_text(make_source(fast))
        subprocess.run(['avr-g++', '-mmcu=atmega2560', '-DF_CPU=16000000UL', '-Os',
                        '-std=gnu++11', '-fno-exceptions', str(cpp), '-o', str(elf)],
                       check=True, capture_output=True, text=True, timeout=45)
        subprocess.run(['avr-objcopy', '-O', 'ihex', '-R', '.eeprom', str(elf), str(image)],
                       check=True, capture_output=True, text=True, timeout=15)
    images = [out / f'{name}.hex' for name in ('baseline', 'guarded')]
    digests = [hashlib.sha256(image.read_bytes()).hexdigest() for image in images]
    if digests[0] == digests[1]:
        raise ValueError('Fixture images identical; distinct-HEX check missing')
    # First overflow can land outside the marked foreground interval; require
    # two witnessed overlaps rather than counting an unwitnessed quiet tick.
    plan = {'duration_s': .12, 'tolerance_s': .00002, 'inputs': [],
            'channels': {'mega2560-63-PORTD7': 'mega2560-63-PORTD7'}}
    scenario = out / 'scenario.json'
    scenario.write_text(json.dumps(plan, indent=2) + '\n')
    runner = root / 'simulide-sr2/build-managed/executables/SimulIDE_1.1.0-SR2/simulide'
    circuit = root / 'pair-setup/circuit.sim1'
    manifest = compare(runner, circuit, 'mega2560-63', 'atmega2560',
                       *images, scenario, out / 'pair', timeout_s=120)
    if manifest['status'] != 'observations_match':
        raise ValueError('Independent byte-stack fixture GPIO mismatch/NOT_VERIFIED: '
                         + str(manifest.get('error', manifest.get('mismatch_count'))))
    report = json.loads(Path(manifest['report_path']).read_text())
    validate_overlap_edges(report)
    for index, label in enumerate(('baseline', 'guarded')):
        replay = SimulIDEAutomation(runner).verify(circuit, 'mega2560-63', 'atmega2560',
                               images[index], images[index], plan, out / f'{label}-repeat')['report']
        if (not replay['matched_observations'] or
                replay['runner_binary_sha256'] != report['runner_binary_sha256'] or
                replay['circuit_source_sha256'] != report['circuit_source_sha256'] or
                any(row['request']['firmware_sha256'] != digests[index] for row in replay['runs']) or
                any(replay[side]['signals'] != report[('original', 'reconstructed')[index]]['signals']
                    for side in ('original', 'reconstructed'))):
            raise ValueError(f'{label} byte-stack same-HEX GPIO replay NOT_VERIFIED')
    result = {'status': 'diagnostic_only', 'equivalence_proven': False,
              'baseline_sha256': digests[0], 'guarded_sha256': digests[1],
              'same_hex_exact_repeat': True, 'selected_gpio_matched_within_tolerance': True,
              'selected_edges': {side: report[side]['signals']['mega2560-63-PORTD7']['edges']
                                 for side in ('original', 'reconstructed')},
              'scope': 'Independent Mega virtual byte-stack foreground and Timer0 ISR use exact '
                       'old/new snippets; two distinct HEX, selected active GPIO and same-HEX replay. '
                       'Not product timing, all addresses or general ISR equivalence.'}
    (out / 'summary.json').write_text(json.dumps(result, indent=2) + '\n')
    return result


if __name__ == '__main__':
    print(json.dumps(run(Path(os.environ['RUNNER_TEMP']))))
