from copy import deepcopy

from tools.audit_g26_original_ir_visits import IR_SITES, audit


def test_reference_original_pc_visits_do_not_claim_candidate_equivalence():
    windows = {'status': 'diagnostic_only', 'candidate_sha256': 'a' * 64, 'rows': []}
    for side in ('original', 'reconstructed'):
        for index in range(2):
            windows['rows'].append({'firmware': side, 'command_index': index,
                                    'command': str(index), 'total_steps': 5,
                                    'top_pcs': [{'pc_word': (IR_SITES['entry_push_r16'] if side == 'original' else 3000), 'steps': 5}],
                                    'top_pc_scheduled_cycles': [7], 'total_scheduled_cycles': 7,
                                    'other_steps': 0, 'other_scheduled_cycles': 0})
    summary = {'status': 'diagnostic_only', 'candidate_sha256': 'a' * 64,
               'same_hex_exact_repeat': True,
               'rows': [{'total_scheduled_cycles': 7} for _ in range(2)]}
    hot = {'status': 'diagnostic_only', 'candidate_sha256': 'a' * 64,
           'target': 'fw::fn_sub_1068()', 'target_pc_interval_words': [3000, 3001],
           'rows': [{'command': str(i), 'target_scheduled_cycles': 15} for i in range(2)]}
    finding = audit(windows, summary, hot)
    assert finding['status'] == 'diagnostic_only'
    assert finding['equivalence_proven'] is False
    assert finding['rows'][0]['reference_selected_original_ir_pc_visits']['entry_push_r16']['steps'] == 5
    assert finding['rows'][0]['candidate_exact_flash_function_entry_pc_visits'] == 5
    assert finding['rows'][0]['reference_ir_function_location_scheduled_cycles'] == 7
    assert finding['rows'][0]['reference_selected_original_ir_pc_visits']['load_Y']['steps'] == 0
    changed = deepcopy(windows)
    changed['rows'][0]['top_pc_scheduled_cycles'] = [6]
    assert audit(changed, summary, hot)['status'] == 'not_verified'
    changed = deepcopy(windows)
    changed['rows'][2]['top_pcs'][0]['pc_word'] = 3001
    assert audit(changed, summary, hot)['status'] == 'not_verified'
    changed = deepcopy(hot)
    changed['target'] = 'another_function'
    assert audit(windows, summary, changed)['status'] == 'not_verified'
