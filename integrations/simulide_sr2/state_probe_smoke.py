"""Same-HEX exact-ELF virtual-state fixture; diagnostic only, never cross-HEX PASS."""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from core.emulator.simulide_automation import SimulIDEAutomation, validate_pc_state_probes


def symbol_addresses(elf: Path) -> dict[str, int]:
    lines = subprocess.run(['avr-nm', '-n', str(elf)], capture_output=True,
                           text=True, check=True, timeout=15).stdout.splitlines()
    wanted = {'state_checkpoint', 'virtual_r', 'virtual_sr', 'virtual_sp'}
    found: dict[str, int] = {}
    for line in lines:
        match = re.fullmatch(r'([0-9a-fA-F]+) ([a-zA-Z]) (\w+)', line)
        if match and match[3] in wanted:
            if match[3] in found:
                raise ValueError('Duplicate ELF fixture symbol')
            address = int(match[1], 16)
            if match[3] == 'state_checkpoint':
                if match[2] not in 'Tt' or address % 2:
                    raise ValueError('Unaligned or non-text checkpoint')
                address //= 2
            else:
                if match[2] not in 'BbDd' or not 0x800100 <= address < 0x801000:
                    raise ValueError('Fixture symbol outside 328P SRAM')
                address -= 0x800000
            found[match[3]] = address
    if set(found) != wanted or not (found['virtual_r'] + 32 <= 0x900 and
                                   found['virtual_sr'] < 0x900 and
                                   found['virtual_sp'] + 2 <= 0x900):
        raise ValueError('Missing or out-of-bounds ELF fixture symbols')
    return found


def run(runner: Path, circuit: Path, firmware: Path, elf: Path, output: Path) -> dict:
    output.mkdir(parents=True, exist_ok=True)
    symbols = symbol_addresses(elf)
    probe = {'pc_word': symbols['state_checkpoint'], 'register_base': symbols['virtual_r'],
             'flags_low_address': symbols['virtual_sr'],
             'stack_pointer_address': symbols['virtual_sp']}
    window = {'start_s': .001, 'end_s': .002}
    scenario = {'duration_s': .003, 'tolerance_s': .00002, 'inputs': [],
                'channels': {'mega328-109-PORTB0': 'mega328-109-PORTB0'},
                'pc_time_windows': [window], 'pc_time_irq_partition': True,
                'pc_state_probes': [probe]}
    report = SimulIDEAutomation(runner, timeout_s=120).verify(
        circuit, 'mega328-109', 'atmega328p', firmware, firmware, scenario, output)['report']
    if not report['matched_observations']:
        raise ValueError('Active same-HEX PB0 control inconclusive')
    observations = []
    for side in report['runs']:
        reply = side['response']
        row = validate_pc_state_probes(reply, [window], reply['flash_size_words'],
                                       [probe])['windows'][0]
        sample = row['state_probes'][0]
        if not sample['events'] or row['irq_partition']['entries'] or row['irq_partition']['exits']:
            raise ValueError('Missing foreground checkpoint visits')
        for event in sample['events']:
            raw = bytes.fromhex(event['r_hex'])
            if raw[0] != 0x26 or raw[31] != 0xa7 or any(raw[1:31]) or \
                    event['virtual_sr'] != 0x35 or event['vsp'] != 0x0347:
                raise ValueError('Known virtual-state fixture bytes disagree with ELF')
        observations.append(sample)
    if observations[0] != observations[1]:
        raise ValueError('Same-HEX raw state samples not repeatable')
    finding = {'status': 'diagnostic_only', 'equivalence_proven': False,
               'firmware_sha256': hashlib.sha256(firmware.read_bytes()).hexdigest(),
               'probe': probe, 'same_hex_repeat': True, 'observation': observations[0],
               'scope': 'Independent 328P exact ELF and raw virtual bytes; not original-to-C++ semantics or timing.'}
    (output / 'state-probe-smoke.json').write_text(json.dumps(finding, indent=2) + '\n')
    return finding


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    for key in ('runner', 'circuit', 'firmware', 'elf', 'output'):
        parser.add_argument('--' + key, type=Path, required=True)
    print(json.dumps(run(**vars(parser.parse_args())), indent=2))
