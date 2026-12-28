"""No source label is a function-cost or equivalence proof."""
from copy import deepcopy
from types import SimpleNamespace

from tools.audit_avr_nonhelper_pc_regions import audit


def _inputs(tmp_path, monkeypatch, symbols=None):
    elf = tmp_path / 'debug.elf'
    elf.write_bytes(b'ELF fixture')
    monkeypatch.setattr('tools.audit_avr_nonhelper_pc_regions.subprocess.run',
                        lambda *args, **kwargs: SimpleNamespace(stdout=symbols or
                            '00000020 00000004 T fw::push8(unsigned char)\n'
                            '00000040 00000004 T fw::worker()\n'
                            '00000060 00000004 T other()\n'
                            '00000060 00000004 T alias()\n'))
    sha = 'a' * 64
    sample = {'firmware': 'reconstructed', 'command': '0', 'total_steps': 4,
              'total_scheduled_cycles': 13, 'other_steps': 0, 'other_scheduled_cycles': 0,
              'top_pcs': [{'pc_word': p, 'steps': 1} for p in (16, 32, 48, 80)],
              'top_pc_scheduled_cycles': [2, 3, 4, 4]}
    whole = {'status': 'diagnostic_only', 'candidate_sha256': sha,
             'rows': [dict(sample, firmware='original')] * 2 + [sample, dict(sample, command='1')]}
    buckets = {h: {'steps': 1 if h == 'push8' else 0,
                   'scheduled_cycles': 2 if h == 'push8' else 0}
               for h in ('push8', 'pop8', 'mem_read', 'mem_write')}
    buckets['outside_selected_helpers'] = {'steps': 3, 'scheduled_cycles': 11}
    budget = {'status': 'diagnostic_only', 'candidate_sha256': sha,
              'symbol_pc_intervals': {'push8': [16, 18], 'pop8': [22, 24],
                                      'mem_read': [26, 28], 'mem_write': [30, 32]},
              'rows': [{'command': str(i), 'total_steps': 4, 'total_scheduled_cycles': 13,
                        'buckets': buckets} for i in range(2)]}
    mapping = {'status': 'diagnostic_only', 'candidate_sha256': sha,
               'debug_flash_identical': True}
    return elf, mapping, whole, budget


def test_nonhelper_named_ambiguous_and_unmapped_cycles_are_balanced(tmp_path, monkeypatch):
    inputs = _inputs(tmp_path, monkeypatch)
    result = audit(*inputs)
    assert result['status'] == 'diagnostic_only'
    row = result['rows'][0]
    assert row['groups']['named_other']['scheduled_cycles'] == 3
    assert row['groups']['overlapping_symbols']['scheduled_cycles'] == 4
    assert row['groups']['no_sized_symbol']['scheduled_cycles'] == 4
    assert row['top_named_other_pc_locations'][0]['symbol'] == 'fw::worker()'
    assert sum(x['scheduled_cycles'] for x in row['groups'].values()) == 11
    for mutate in (
        lambda x: x[1].update(debug_flash_identical=False),
        lambda x: x[2]['rows'][2].update(other_scheduled_cycles=1),
        lambda x: x[3]['rows'][0]['buckets']['outside_selected_helpers'].update(scheduled_cycles=10),
    ):
        broken = deepcopy(inputs)
        mutate(broken)
        assert audit(*broken)['status'] == 'not_verified'
