"""Sparse PC windows are bounded, attest totals, and never assert coverage."""
from copy import deepcopy

import pytest

from core.emulator.simulide_automation import (validate_pc_time_windows,
                                              validate_pc_scheduled_cycles, validate_pc_irq_partition,
                                              validate_pc_branch_watch, validate_pc_entry_address_probes,
                                              validate_pc_state_probes, validate_scenario)
from core.emulator.simulide_controller import SimulIDEError


def _reply():
    return {'bounded_pc_time_windows': {'requested': [{'start_s': .1, 'end_s': .2}],
            'windows': [{'index': 0, 'total_steps': 10, 'distinct_pcs': 2,
                         'other_steps': 0, 'top_pcs': [
                             {'pc_word': 4, 'steps': 8}, {'pc_word': 6, 'steps': 2}]}]}}


def test_scheduled_pc_cycles_are_separate_fail_closed_runner_evidence():
    req = [{'start_s': .1, 'end_s': .2}]
    with pytest.raises(SimulIDEError):
        validate_pc_scheduled_cycles(_reply(), req, 1024)  # old runner cannot certify cycles
    sample = _reply()
    row = sample['bounded_pc_time_windows']['windows'][0]
    row.update(total_scheduled_cycles=16, top_pc_scheduled_cycles=[12, 4],
               other_scheduled_cycles=0)
    assert validate_pc_scheduled_cycles(sample, req, 1024)['windows'][0]['total_scheduled_cycles'] == 16
    for mutation in (lambda r: r.update(total_scheduled_cycles=15),
                     lambda r: r.update(top_pc_scheduled_cycles=[7, 9]),
                     lambda r: r.update(top_pc_scheduled_cycles=[12]),
                     lambda r: r.update(other_scheduled_cycles=-1)):
        invalid = deepcopy(sample)
        mutation(invalid['bounded_pc_time_windows']['windows'][0])
        with pytest.raises(SimulIDEError):
            validate_pc_scheduled_cycles(invalid, req, 1024)


def test_irq_partition_balances_every_observed_step_and_model_cycle():
    req = [{'start_s': .1, 'end_s': .2}]
    value = _reply()
    row = value['bounded_pc_time_windows']['windows'][0]
    row.update(total_scheduled_cycles=16, top_pc_scheduled_cycles=[12, 4],
               other_scheduled_cycles=0,
               irq_partition={'foreground_steps': 4, 'foreground_scheduled_cycles': 6,
                              'transition_steps': 2, 'transition_scheduled_cycles': 4,
                              'entries': 1, 'exits': 1,
                              'irq_interior': [{'name': 'USART0_R', 'steps': 4,
                                                'scheduled_cycles': 6}]})
    assert validate_pc_irq_partition(value, req, 1024)['windows'][0]['irq_partition']['entries'] == 1
    for mutation in (
            lambda x: x.pop('irq_partition'),
            lambda x: x['irq_partition'].update(foreground_scheduled_cycles=5),
            lambda x: x['irq_partition'].update(entries=3),
            lambda x: x['irq_partition']['irq_interior'][0].update(steps=5),
            lambda x: x['irq_partition']['irq_interior'].append(
                {'name': 'USART0_R', 'steps': 1, 'scheduled_cycles': 1}),
            lambda x: x['irq_partition']['irq_interior'][0].update(name=''),
    ):
        invalid = deepcopy(value)
        mutation(invalid['bounded_pc_time_windows']['windows'][0])
        with pytest.raises(SimulIDEError):
            validate_pc_irq_partition(invalid, req, 1024)
    with pytest.raises(SimulIDEError):
        validate_pc_irq_partition(value, req * 5, 1024)


def test_branch_watch_requires_full_pc_coverage_and_exact_decision_sum():
    req = [{'start_s': .1, 'end_s': .2}]
    sample = _reply()
    row = sample['bounded_pc_time_windows']['windows'][0]
    row.update(total_scheduled_cycles=16, top_pc_scheduled_cycles=[12, 4],
               other_scheduled_cycles=0,
               irq_partition={'foreground_steps': 10, 'foreground_scheduled_cycles': 16,
                              'transition_steps': 0, 'transition_scheduled_cycles': 0,
                              'entries': 0, 'exits': 0, 'irq_interior': []},
               branch_watch=[{'pc_word': 4, 'opcode_word': 0xF409,
                              'taken': 3, 'fallthrough': 5}])
    sample['bounded_pc_time_windows']['branch_words'] = [4]
    assert validate_pc_branch_watch(sample, req, 1024, [4])['windows'][0]['branch_watch'][0]['taken'] == 3
    for mutation in (
            lambda x: x['bounded_pc_time_windows']['windows'][0]['branch_watch'][0].update(taken=4),
            lambda x: x['bounded_pc_time_windows']['windows'][0]['branch_watch'][0].update(opcode_word=0),
            lambda x: x['bounded_pc_time_windows']['windows'][0]['branch_watch'][0].update(opcode_word=0xF001),
            lambda x: x['bounded_pc_time_windows']['windows'][0].update(other_steps=1),
            lambda x: x['bounded_pc_time_windows'].update(branch_words=[5]),
    ):
        changed = deepcopy(sample)
        mutation(changed)
        with pytest.raises(SimulIDEError):
            validate_pc_branch_watch(changed, req, 1024, [4])


def test_entry_address_regions_partition_exact_pc_visits_without_abi_claim():
    req = [{'start_s': .1, 'end_s': .2}]
    probe = {'pc_word': 4, 'ram_start': 0x100, 'data_end': 0x200,
             'stack_start': 0x300, 'stack_end': 0x500}
    sample = _reply()
    row = sample['bounded_pc_time_windows']['windows'][0]
    row.update(total_scheduled_cycles=16, top_pc_scheduled_cycles=[12, 4],
               other_scheduled_cycles=0,
               irq_partition={'foreground_steps': 10, 'foreground_scheduled_cycles': 16,
                              'transition_steps': 0, 'transition_scheduled_cycles': 0,
                              'entries': 0, 'exits': 0, 'irq_interior': []},
               entry_address_probes=[{'pc_word': 4, 'entries': 8,
                                      'regions': [1, 2, 3, 0, 2, 0]}])
    sample['bounded_pc_time_windows']['entry_probes'] = [probe]
    assert validate_pc_entry_address_probes(sample, req, 1024, [probe])['windows'][0][
        'entry_address_probes'][0]['entries'] == 8
    for mutation in (
        lambda x: x['bounded_pc_time_windows']['windows'][0]['entry_address_probes'][0]['regions'].__setitem__(0, 2),
        lambda x: x['bounded_pc_time_windows']['windows'][0]['entry_address_probes'][0].update(entries=9),
        lambda x: x['bounded_pc_time_windows']['windows'][0].update(other_steps=1),
        lambda x: x['bounded_pc_time_windows'].update(entry_probes=[]),
    ):
        changed = deepcopy(sample)
        mutation(changed)
        with pytest.raises(SimulIDEError):
            validate_pc_entry_address_probes(changed, req, 1024, [probe])


def test_state_probes_are_bounded_raw_bytes_at_balanced_exact_visits():
    req = [{'start_s': .1, 'end_s': .2}]
    probe = {'pc_word': 4, 'register_base': 0x100,
             'flags_low_address': 0x120, 'stack_pointer_address': 0x122}
    sample = _reply()
    row = sample['bounded_pc_time_windows']['windows'][0]
    row.update(total_scheduled_cycles=16, top_pc_scheduled_cycles=[12, 4],
               other_scheduled_cycles=0,
               irq_partition={'foreground_steps': 10, 'foreground_scheduled_cycles': 16,
                              'transition_steps': 0, 'transition_scheduled_cycles': 0,
                              'entries': 0, 'exits': 0, 'irq_interior': []},
               state_probes=[{'pc_word': 4, 'total_visits': 8, 'truncated': False,
                              'events': [{'time_ps': 100000000001 + i,
                                          'r_hex': '26' + '00' * 31,
                                          'virtual_sr': 0x35, 'physical_sreg': 0x80,
                                          'vsp': 0x347} for i in range(8)]}])
    sample['bounded_pc_time_windows']['state_probes'] = [probe]
    assert validate_pc_state_probes(sample, req, 1024, [probe])['windows'][0][
        'state_probes'][0]['total_visits'] == 8
    other_probe = {**probe, 'pc_word': 6}
    dual = deepcopy(sample)
    dual['bounded_pc_time_windows']['state_probes'].append(other_probe)
    dual['bounded_pc_time_windows']['windows'][0]['state_probes'].append({
        'pc_word': 6, 'total_visits': 2, 'truncated': False,
        'events': [{'time_ps': 100000000050 + i, 'r_hex': '00' * 32,
                    'virtual_sr': 0, 'physical_sreg': 0, 'vsp': 0} for i in range(2)]})
    assert validate_pc_state_probes(dual, req, 1024, [probe, other_probe])['windows'][0][
        'state_probes'][1]['total_visits'] == 2
    for mutation in (
        lambda x: x['bounded_pc_time_windows']['windows'][0]['state_probes'][0].update(total_visits=7),
        lambda x: x['bounded_pc_time_windows']['windows'][0]['state_probes'][0]['events'].pop(),
        lambda x: x['bounded_pc_time_windows']['windows'][0]['state_probes'][0]['events'][0].update(r_hex='XY'),
        lambda x: x['bounded_pc_time_windows']['windows'][0]['state_probes'][0]['events'][0].update(virtual_sr=256),
        lambda x: x['bounded_pc_time_windows']['windows'][0]['state_probes'][0]['events'][0].update(time_ps=200000000000),
        lambda x: x['bounded_pc_time_windows']['windows'][0].update(other_steps=1),
        lambda x: x['bounded_pc_time_windows'].update(state_probes=[]),
    ):
        changed = deepcopy(sample)
        mutation(changed)
        with pytest.raises(SimulIDEError):
            validate_pc_state_probes(changed, req, 1024, [probe])


def test_state_probe_caps_events_at_32_while_preserving_total_visits():
    req = [{'start_s': .1, 'end_s': .2}]
    probe = {'pc_word': 4, 'register_base': 0x100,
             'flags_low_address': 0x120, 'stack_pointer_address': 0x122}
    reply = _reply()
    row = reply['bounded_pc_time_windows']['windows'][0]
    row.update(total_steps=35, total_scheduled_cycles=40, top_pc_scheduled_cycles=[37, 3],
               other_scheduled_cycles=0, irq_partition={
                   'foreground_steps': 35, 'foreground_scheduled_cycles': 40,
                   'transition_steps': 0, 'transition_scheduled_cycles': 0,
                   'entries': 0, 'exits': 0, 'irq_interior': []},
               state_probes=[{'pc_word': 4, 'total_visits': 33, 'truncated': True,
                              'events': [{'time_ps': 100000000000 + i,
                                          'r_hex': '00' * 32, 'virtual_sr': 0,
                                          'physical_sreg': 0, 'vsp': 0}
                                         for i in range(32)]}])
    row['top_pcs'][0]['steps'] = 33
    reply['bounded_pc_time_windows']['state_probes'] = [probe]
    assert validate_pc_state_probes(reply, req, 1024, [probe])['windows'][0][
        'state_probes'][0]['truncated'] is True
    invalid = deepcopy(reply)
    invalid['bounded_pc_time_windows']['windows'][0]['state_probes'][0]['truncated'] = False
    with pytest.raises(SimulIDEError):
        validate_pc_state_probes(invalid, req, 1024, [probe])
    invalid = deepcopy(reply)
    invalid['bounded_pc_time_windows']['windows'][0]['state_probes'][0]['events'].append({
        'time_ps': 100000000032, 'r_hex': '00' * 32,
        'virtual_sr': 0, 'physical_sreg': 0, 'vsp': 0})
    with pytest.raises(SimulIDEError):
        validate_pc_state_probes(invalid, req, 1024, [probe])


def test_sparse_pc_histogram_contract():
    req = [{'start_s': .1, 'end_s': .2}]
    assert validate_pc_time_windows(_reply(), req, 1024)['windows'][0]['total_steps'] == 10
    mutations = (
        lambda x: x['bounded_pc_time_windows']['windows'][0].update(other_steps=1),
        lambda x: x['bounded_pc_time_windows']['windows'][0].update(distinct_pcs=3),
        lambda x: x['bounded_pc_time_windows']['windows'][0]['top_pcs'][0].update(pc_word=1024),
        lambda x: x['bounded_pc_time_windows']['windows'][0]['top_pcs'][1].update(steps=9),
        lambda x: x['bounded_pc_time_windows'].update(requested=[{'start_s': 0, 'end_s': .2}]),
    )
    for mutation in mutations:
        value = deepcopy(_reply())
        mutation(value)
        with pytest.raises(SimulIDEError):
            validate_pc_time_windows(value, req, 1024)


def test_explicit_top512_requires_complete_and_self_declared_runner_histogram():
    req = [{'start_s': .1, 'end_s': .2}]
    entry = {'index': 0, 'total_steps': 512, 'distinct_pcs': 512,
             'other_steps': 0,
             'top_pcs': [{'pc_word': i, 'steps': 1} for i in range(512)]}
    reply = {'bounded_pc_time_windows': {'requested': req, 'top_limit': 512,
                                        'windows': [entry]}}
    assert len(validate_pc_time_windows(reply, req, 1024, top_limit=512)['windows'][0]['top_pcs']) == 512
    with pytest.raises(SimulIDEError):
        validate_pc_time_windows(reply, req, 1024)  # no silent change to old top-128 mode
    for mutation in (
        lambda x: x['bounded_pc_time_windows'].pop('top_limit'),
        lambda x: x['bounded_pc_time_windows']['windows'][0].update(other_steps=1),
        lambda x: x['bounded_pc_time_windows']['windows'][0]['top_pcs'].pop(),
    ):
        changed = deepcopy(reply)
        mutation(changed)
        with pytest.raises(SimulIDEError):
            validate_pc_time_windows(changed, req, 1024, top_limit=512)



def test_explicit_top2048_is_attested_and_cannot_be_confused_with_top512():
    req = [{'start_s': .1, 'end_s': .2}]
    row = {'index': 0, 'total_steps': 2049, 'distinct_pcs': 2049,
           'other_steps': 1,
           'top_pcs': [{'pc_word': i, 'steps': 1} for i in range(2048)]}
    reply = {'bounded_pc_time_windows': {'requested': req, 'top_limit': 2048,
                                        'windows': [row]}}
    assert validate_pc_time_windows(reply, req, 4096, top_limit=2048)['windows'][0]['other_steps'] == 1
    with pytest.raises(SimulIDEError):
        validate_pc_time_windows(reply, req, 4096, top_limit=512)
    for mutate in (
        lambda x: x['bounded_pc_time_windows'].pop('top_limit'),
        lambda x: x['bounded_pc_time_windows']['windows'][0].update(other_steps=0),
        lambda x: x['bounded_pc_time_windows']['windows'][0]['top_pcs'].pop(),
    ):
        changed = deepcopy(reply)
        mutate(changed)
        with pytest.raises(SimulIDEError):
            validate_pc_time_windows(changed, req, 4096, top_limit=2048)


def test_explicit_top16384_can_prove_complete_small_window_but_limits_window_count():
    req = [{'start_s': .1, 'end_s': .2}]
    row = {'index': 0, 'total_steps': 3, 'total_scheduled_cycles': 5,
           'other_steps': 0, 'other_scheduled_cycles': 0, 'distinct_pcs': 2,
           'top_pcs': [{'pc_word': 10, 'steps': 2}, {'pc_word': 11, 'steps': 1}],
           'top_pc_scheduled_cycles': [3, 2]}
    reply = {'bounded_pc_time_windows': {'requested': req, 'top_limit': 16384,
                                        'windows': [row]}}
    assert validate_pc_scheduled_cycles(reply, req, 1024, top_limit=16384)['windows'][0]['other_steps'] == 0
    with pytest.raises(SimulIDEError):
        validate_pc_scheduled_cycles(reply, req, 1024, top_limit=2048)
    with pytest.raises(SimulIDEError):
        validate_pc_time_windows(reply, req * 5, 1024, top_limit=16384)


def test_scenario_windows_are_optional_and_fail_closed():
    base = {'duration_s': .4, 'channels': {'pin': 'pin'}, 'inputs': []}
    inventory = {'mcus': [{'CircId': 'mcu'}], 'nets': []}
    good = validate_scenario({**base, 'pc_time_windows': [{'start_s': .1, 'end_s': .2}]},
                             inventory, 'mcu')
    assert good['pc_time_windows'] == [{'start_s': .1, 'end_s': .2}]
    extended = validate_scenario({**base, 'pc_time_windows': [{'start_s': .1, 'end_s': .2}],
                                  'pc_time_top_limit': 512}, inventory, 'mcu')
    assert extended['pc_time_top_limit'] == 512
    branch = validate_scenario({**base, 'pc_time_windows': [{'start_s': .1, 'end_s': .2}],
                                'pc_time_irq_partition': True, 'pc_time_branch_words': [4]}, inventory, 'mcu')
    assert branch['pc_time_branch_words'] == [4]
    probe = {'pc_word': 4, 'ram_start': 0x100, 'data_end': 0x200,
             'stack_start': 0x300, 'stack_end': 0x500}
    attested = validate_scenario({**base, 'pc_time_windows': [{'start_s': .1, 'end_s': .2}],
                                  'pc_time_irq_partition': True,
                                  'pc_entry_address_probes': [probe]}, inventory, 'mcu')
    assert attested['pc_entry_address_probes'] == [probe]
    state = {'pc_word': 4, 'register_base': 0x100,
             'flags_low_address': 0x120, 'stack_pointer_address': 0x122}
    state_plan = validate_scenario({**base, 'pc_time_windows': [{'start_s': .1, 'end_s': .2}],
                                    'pc_time_irq_partition': True, 'pc_state_probes': [state]},
                                   inventory, 'mcu')
    assert state_plan['pc_state_probes'] == [state]
    for invalid in ([], [state, state], [{**state, 'pc_word': True}],
                    [{**state, 'register_base': 65505}],
                    [{**state, 'flags_low_address': 65536}],
                    [{**state, 'stack_pointer_address': 65535}]):
        with pytest.raises(SimulIDEError, match='pc_state_probes'):
            validate_scenario({**base, 'pc_time_windows': [{'start_s': .1, 'end_s': .2}],
                               'pc_time_irq_partition': True, 'pc_state_probes': invalid},
                              inventory, 'mcu')
    with pytest.raises(SimulIDEError, match='pc_state_probes'):
        validate_scenario({**base, 'pc_time_windows': [{'start_s': .1, 'end_s': .2}],
                           'pc_state_probes': [state]}, inventory, 'mcu')
    for invalid in ([], [probe, probe], [{**probe, 'stack_end': 0x10000 + 1}],
                    [{**probe, 'data_end': 0x301}], [{**probe, 'pc_word': True}]):
        with pytest.raises(SimulIDEError, match='pc_entry_address_probes'):
            validate_scenario({**base, 'pc_time_windows': [{'start_s': .1, 'end_s': .2}],
                               'pc_time_irq_partition': True,
                               'pc_entry_address_probes': invalid}, inventory, 'mcu')
    for values in ([], [True], [4, 4], ['4'], list(range(65))):
        with pytest.raises(SimulIDEError, match='pc_time_branch_words'):
            validate_scenario({**base, 'pc_time_windows': [{'start_s': .1, 'end_s': .2}],
                               'pc_time_irq_partition': True, 'pc_time_branch_words': values}, inventory, 'mcu')
    assert validate_scenario({**base, 'pc_time_windows': [{'start_s': .1, 'end_s': .2}],
                              'pc_time_irq_partition': True}, inventory, 'mcu')['pc_time_irq_partition'] is True
    for invalid in (False, 1, 'true'):
        with pytest.raises(SimulIDEError, match='pc_time_irq_partition'):
            validate_scenario({**base, 'pc_time_windows': [{'start_s': .1, 'end_s': .2}],
                               'pc_time_irq_partition': invalid}, inventory, 'mcu')
    with pytest.raises(SimulIDEError, match='pc_time_irq_partition'):
        validate_scenario({**base, 'pc_time_irq_partition': True}, inventory, 'mcu')
    with pytest.raises(SimulIDEError, match='pc_time_irq_partition'):
        validate_scenario({**base, 'pc_time_windows': [{'start_s': .1, 'end_s': .2}] * 5,
                           'pc_time_irq_partition': True}, inventory, 'mcu')
    assert validate_scenario({**base, 'pc_time_windows': [{'start_s': .1, 'end_s': .2}],
                              'pc_time_top_limit': 2048}, inventory, 'mcu')['pc_time_top_limit'] == 2048
    assert validate_scenario({**base, 'pc_time_windows': [{'start_s': .1, 'end_s': .2}],
                              'pc_time_top_limit': 16384}, inventory, 'mcu')['pc_time_top_limit'] == 16384
    with pytest.raises(SimulIDEError, match='pc_time_top_limit'):
        validate_scenario({**base, 'pc_time_windows': [{'start_s': .1, 'end_s': .2}] * 5,
                           'pc_time_top_limit': 16384}, inventory, 'mcu')
    for top in (128, 0, True, '512', 513, 16385):
        with pytest.raises(SimulIDEError, match='pc_time_top_limit'):
            validate_scenario({**base, 'pc_time_windows': [{'start_s': .1, 'end_s': .2}],
                               'pc_time_top_limit': top}, inventory, 'mcu')
    with pytest.raises(SimulIDEError, match='pc_time_top_limit'):
        validate_scenario({**base, 'pc_time_top_limit': 512}, inventory, 'mcu')
    for windows in ([], [{}], [{'start_s': .2, 'end_s': .1}],
                    [{'start_s': .1, 'end_s': .5}],
                    [{'start_s': True, 'end_s': .2}],
                    [{'start_s': .1, 'end_s': .2}] * 9):
        with pytest.raises(SimulIDEError, match='pc_time_windows'):
            validate_scenario({**base, 'pc_time_windows': windows}, inventory, 'mcu')
