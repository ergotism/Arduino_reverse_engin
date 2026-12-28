"""Count selected original AVR IR PCs in attested full G26 windows.

This is raw original-HEX PC accounting, not a C++ call count or proof that
candidate and reference take the same path. Never infer cost from a C++ line.
"""
from __future__ import annotations

import json
from pathlib import Path

# Word PCs from original AVR byte addresses in fn_sub_1068, not candidate PCs.
ORIGINAL_FN_INTERVAL_WORDS = (0x1068 // 2, 0x10B8 // 2)
IR_SITES = {name: address // 2 for name, address in {
    'entry_push_r16': 0x1068, 'load_Y': 0x1072,
    'call_sub_5b4e': 0x1096, 'branch_10ac': 0x10AC,
    'store_Z': 0x10B0}.items()}


def audit(windows: dict, summary: dict, hot: dict) -> dict:
    result = {'status': 'not_verified', 'equivalence_proven': False}
    try:
        rows = windows['rows']
        if (windows['status'] != 'diagnostic_only' or summary['status'] != 'diagnostic_only' or
                hot['status'] != 'diagnostic_only' or
                summary['same_hex_exact_repeat'] is not True or
                not (windows['candidate_sha256'] == summary['candidate_sha256'] == hot['candidate_sha256']) or
                hot['target'] != 'fw::fn_sub_1068()' or
                type(hot.get('target_pc_interval_words')) is not list or
                len(hot['target_pc_interval_words']) != 2 or
                any(type(pc) is not int for pc in hot['target_pc_interval_words']) or
                not 0 < hot['target_pc_interval_words'][0] < hot['target_pc_interval_words'][1] or
                len(rows) != 4 or
                len(summary['rows']) != 2 or len(hot['rows']) != 2 or
                [(r['firmware'], r['command_index']) for r in rows] !=
                [(side, i) for side in ('original', 'reconstructed') for i in range(2)] or
                any(row['other_steps'] or row['other_scheduled_cycles'] or
                    sum(pc['steps'] for pc in row['top_pcs']) != row['total_steps'] or
                    sum(row['top_pc_scheduled_cycles']) != row['total_scheduled_cycles'] or
                    len(row['top_pcs']) != len(row['top_pc_scheduled_cycles'])
                    for row in rows)):
            raise ValueError('Complete own-HEX G26 and same-HEX identity required')
        findings = []
        for original, candidate, hot_row in zip(rows[:2], rows[2:], hot['rows']):
            if (original['command'] != candidate['command'] or
                    original['command'] != hot_row['command'] or
                    candidate['total_scheduled_cycles'] != summary['rows'][original['command_index']]['total_scheduled_cycles']):
                raise ValueError('G26 command identity changed')
            observed = {pc['pc_word']: (pc['steps'], cycles) for pc, cycles in
                        zip(original['top_pcs'], original['top_pc_scheduled_cycles'])}
            if len(observed) != len(original['top_pcs']):
                raise ValueError('Duplicate original PC entry')
            candidate_entry_pc = hot['target_pc_interval_words'][0]
            candidate_observed = {pc['pc_word']: (pc['steps'], cycles) for pc, cycles in
                                  zip(candidate['top_pcs'], candidate['top_pc_scheduled_cycles'])}
            if (len(candidate_observed) != len(candidate['top_pcs']) or
                    candidate_entry_pc not in candidate_observed):
                raise ValueError('Candidate exact-Flash sized function entry PC missing or duplicated')
            original_inside = [(pc['steps'], cycles) for pc, cycles in
                               zip(original['top_pcs'], original['top_pc_scheduled_cycles'])
                               if ORIGINAL_FN_INTERVAL_WORDS[0] <= pc['pc_word'] < ORIGINAL_FN_INTERVAL_WORDS[1]]
            if not original_inside:
                raise ValueError('Original IR function PC interval not visited')
            findings.append({'command': original['command'],
                             'reference_total_scheduled_cycles': original['total_scheduled_cycles'],
                             'reference_ir_pc_interval_words': list(ORIGINAL_FN_INTERVAL_WORDS),
                             'reference_ir_function_location_steps': sum(s for s, _ in original_inside),
                             'reference_ir_function_location_scheduled_cycles': sum(c for _, c in original_inside),
                             'reference_original_entry_pc_visits': observed.get(IR_SITES['entry_push_r16'], (0, 0))[0],
                             'candidate_exact_flash_function_entry_pc_word': candidate_entry_pc,
                             'candidate_exact_flash_function_entry_pc_visits': candidate_observed[candidate_entry_pc][0],
                             'reference_selected_original_ir_pc_visits': {
                                 name: {'pc_word': pc, 'steps': observed.get(pc, (0, 0))[0],
                                        'scheduled_cycles': observed.get(pc, (0, 0))[1]}
                                 for name, pc in IR_SITES.items()},
                             'candidate_generated_function_pc_cycles': hot_row['target_scheduled_cycles']})
        result.update(status='diagnostic_only', candidate_sha256=windows['candidate_sha256'], rows=findings,
                      scope='Original own-HEX PC-word visits and separately mapped candidate sized-symbol PC '
                      'locations in same selected G26 windows. Original IR address interval is [0x1068, '
                      '0x10B8) from the emitted function, not a native ELF symbol. PC location budgets '
                      'can charge interrupt entry to previous PC. No cross-image cost or equivalence '
                      'inference: the candidate has distinct PCs and IR-to-native expansion.')
    except (KeyError, TypeError, ValueError, IndexError) as exc:
        result['reason'] = f'{type(exc).__name__}: {exc}'[:500]
    return result


def run(root: Path) -> dict:
    base = root / 'terminal-gpio-contract/pc-full'
    result = audit(json.loads((base / 'scheduled-windows.json').read_text()),
                   json.loads((base / 'summary.json').read_text()),
                   json.loads((base / 'hot-function-lines.json').read_text()))
    (base / 'original-ir-visits.json').write_text(json.dumps(result, indent=2) + '\n')
    return result


if __name__ == '__main__':
    import os
    print(json.dumps(run(Path(os.environ['RUNNER_TEMP']))))
