"""Two-HEX G26 raw virtual-state checkpoint; diagnostic only, never equivalence."""
from __future__ import annotations

import hashlib
import json
import os
import re
import subprocess
from pathlib import Path

from core.emulator.simulide_automation import validate_pc_state_probes
from tools.compare_simulide_pair import compare
from tools.audit_g26_original_ir_visits import IR_SITES

EXPECTED_VARIANT = 'b583a09f'  # pinned sequential guarded-PC24+O2 variant prefix


def select(elf: Path, candidate: Path, attribution: dict) -> dict:
    if (attribution.get('debug_flash_identical') is not True or
            attribution.get('candidate_sha256') != hashlib.sha256(candidate.read_bytes()).hexdigest()):
        raise ValueError('Exact-Flash candidate ELF attestation missing')
    text = subprocess.run(['avr-nm', '-n', '-C', '-S', str(elf)], check=True,
                          text=True, capture_output=True, timeout=20).stdout
    if len(text) > 3_000_000:
        raise ValueError('Unbounded exact-ELF symbol table')
    sizes = {'r': 32, 'sr': 1, 'vsp': 2}
    addresses: dict[str, int] = {}
    entries = []
    for line in text.splitlines():
        m = re.fullmatch(r'([0-9a-fA-F]+) ([0-9a-fA-F]+) ([a-zA-Z]) (.+)', line)
        if not m:
            continue
        address, size, symbol = int(m[1], 16), int(m[2], 16), m[4]
        if symbol.startswith('fw::') and symbol[4:] in sizes and m[3] in 'bBdD':
            name = symbol[4:]
            if name in addresses or size != sizes[name] or not 0x800200 <= address < 0x802200:
                raise ValueError('Missing unique bounded virtual-state symbol: ' + name)
            addresses[name] = address - 0x800000
        if symbol == 'fw::fn_sub_1068()' and m[3] in 'tT':
            if address % 2 or not 0 < size < 16384:
                raise ValueError('Invalid native exact-Flash target')
            entries.append(address // 2)
    if set(addresses) != set(sizes) or len(entries) != 1 or len(set(addresses.values())) != 3:
        raise ValueError('Incomplete virtual-state addresses or duplicated target PC')
    if addresses['r'] + 32 > 0x2200 or addresses['vsp'] + 2 > 0x2200:
        raise ValueError('Virtual-state symbols outside mega2560 SRAM')
    return {'pc_word': entries[0], 'register_base': addresses['r'],
            'flags_low_address': addresses['sr'], 'stack_pointer_address': addresses['vsp']}


def selected_windows(windows: list[dict], side_index: int) -> list[tuple[int, dict]]:
    """Four disjoint time windows: original uses 0/1, candidate uses 2/3."""
    if len(windows) != 4 or side_index not in (0, 1):
        raise ValueError('G26 own-time window assignment unavailable')
    offset = side_index * 2
    return list(enumerate(windows[offset:offset + 2], offset))


def run(root: Path) -> dict:
    out = root / 'g26-virtual-state'
    out.mkdir(parents=True, exist_ok=True)
    result = {'status': 'not_verified', 'equivalence_proven': False}
    try:
        base = root / 'pc24-atomic-o2-trial'
        candidate = base / 'fastpath.hex'
        original = root / 'reference/convey15.hex'
        variant_sha = hashlib.sha256(candidate.read_bytes()).hexdigest()
        fixture = json.loads((root / 'state-probe-fixture/replay/state-probe-smoke.json').read_text())
        if (not variant_sha.startswith(EXPECTED_VARIANT) or
                fixture.get('status') != 'diagnostic_only' or fixture.get('same_hex_repeat') is not True or
                fixture.get('firmware_sha256') != hashlib.sha256(
                    (root / 'state-probe-fixture/control.hex').read_bytes()).hexdigest()):
            raise ValueError('Pinned candidate or independent AVR state control missing')
        prior_dir = base / 'g26-pc-full'
        prior_manifest = json.loads((prior_dir / 'pair/comparison.json').read_text())
        prior = json.loads(Path(prior_manifest['report_path']).read_text())
        prior_summary = json.loads((prior_dir / 'summary.json').read_text())
        scenario = json.loads((prior_dir / 'scenario.json').read_text())
        if (prior_summary.get('status') != 'diagnostic_only' or
                prior_summary.get('selected_gpio_within_tolerance') is not False or
                scenario.get('pc_time_top_limit') != 16384 or
                scenario.get('pc_time_irq_partition') is not True or
                len(scenario.get('pc_time_windows', [])) != 4 or
                prior['scenario'] != scenario or
                prior['runs'][1]['request']['firmware_sha256'] != variant_sha or
                prior['runs'][0]['request']['firmware_sha256'] != hashlib.sha256(original.read_bytes()).hexdigest()):
            raise ValueError('Previously attested full-PC G26 two-HEX FAIL unavailable')
        source = prior_dir / 'source'
        probe = select(source / 'debug.elf', candidate,
                       json.loads((source / 'attribution.json').read_text()))
        # Original IR entry is an independently observed original Flash word;
        # its register file and physical SPL/SPH are AVR data-space addresses.
        # Do not infer that ordinal visits of the two images are aligned.
        original_probe = {'pc_word': IR_SITES['entry_push_r16'], 'register_base': 0,
                          'flags_low_address': 0x5f, 'stack_pointer_address': 0x5d}
        probes = [original_probe, probe]
        if (probe['pc_word'] == original_probe['pc_word'] or
                any(sum(item['steps'] for item in old['top_pcs']
                        if item['pc_word'] == original_probe['pc_word']) != 14
                    for _, old in selected_windows(
                        prior['runs'][0]['response']['bounded_pc_time_windows']['windows'], 0))):
            raise ValueError('Reference exact original entry PC or 14 visits unavailable')
        scenario['pc_state_probes'] = probes
        (out / 'scenario.json').write_text(json.dumps(scenario, indent=2) + '\n')
        manifest = compare(root / 'simulide-sr2/build-managed/executables/SimulIDE_1.1.0-SR2/simulide',
                           root / 'pair-setup/circuit.sim1', 'mega2560-63', 'atmega2560',
                           original, candidate, out / 'scenario.json', out / 'pair', timeout_s=120)
        if manifest['status'] == 'not_verified':
            raise ValueError('Raw state two-HEX replay unavailable: ' + str(manifest.get('error')))
        report = json.loads(Path(manifest['report_path']).read_text())
        if (report['runner_binary_sha256'] != prior['runner_binary_sha256'] or
                report['circuit_source_sha256'] != prior['circuit_source_sha256'] or
                report['serial_matched'] != prior['serial_matched'] or
                report['matched_observations'] != prior['matched_observations'] or
                report['mismatch_count'] != prior['mismatch_count'] or
                any(report[key] != prior[key] for key in ('serial_original_hex', 'serial_original_time_ps',
                     'serial_reconstructed_hex', 'serial_reconstructed_time_ps')) or
                any(report[side]['signals'] != prior[side]['signals'] for side in ('original', 'reconstructed'))):
            raise ValueError('Two-HEX replay changed attested UART, VCD or runner anchors')
        rows = []
        reference_rows = []
        for side_index, side in enumerate(report['runs']):
            reply = side['response']
            windows = validate_pc_state_probes(reply, scenario['pc_time_windows'],
                                               reply['flash_size_words'], probes, top_limit=16384)['windows']
            previous = prior['runs'][side_index]['response']['bounded_pc_time_windows']['windows']
            if any(any(row.get(k) != old.get(k) for k in ('total_steps', 'total_scheduled_cycles',
                       'top_pcs', 'top_pc_scheduled_cycles', 'other_steps', 'other_scheduled_cycles'))
                   for row, old in zip(windows, previous)):
                raise ValueError('State observer changed prior complete PC and cycle counts')
            if side_index == 0:
                reference_rows = [{'window': i, 'visits': row['state_probes'][0]['total_visits'],
                                   'truncated': row['state_probes'][0]['truncated'],
                                   'events': row['state_probes'][0]['events']}
                                  for i, row in selected_windows(windows, 0)]
            else:
                rows = [{'window': i, 'visits': row['state_probes'][1]['total_visits'],
                         'truncated': row['state_probes'][1]['truncated'],
                         'events': row['state_probes'][1]['events']}
                        for i, row in selected_windows(windows, 1)]
        if ([row['visits'] for row in reference_rows] != [14, 14] or
                not all(row['visits'] for row in rows)):
            raise ValueError('Original IR or candidate exact-Flash checkpoint visits missing')
        result.update(status='diagnostic_only', candidate_sha256=variant_sha,
                      original_sha256=hashlib.sha256(original.read_bytes()).hexdigest(),
                      selected_gpio_within_tolerance=False, same_hex_uart_vcd_pc_anchors=True,
                      probe=probe, original_probe=original_probe,
                      reference_windows=reference_rows, candidate_windows=rows,
                      scope='Original hardware register/SP bytes at original IR entry, separately '
                            'candidate virtual RAM at exact-Flash function entry; first 32 visits '
                            'per selected G26 window. Different PCs, visit counts and timings: ordinal '
                            'samples are NOT aligned or compared as equal. GPIO still FAIL.')
    except (OSError, KeyError, TypeError, ValueError, IndexError, subprocess.SubprocessError) as exc:
        result['reason'] = f'{type(exc).__name__}: {exc}'[:500]
    (out / 'summary.json').write_text(json.dumps(result, indent=2) + '\n')
    return result


if __name__ == '__main__':
    print(json.dumps(run(Path(os.environ['RUNNER_TEMP'])), ensure_ascii=False))
