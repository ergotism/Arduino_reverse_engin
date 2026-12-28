"""No exact Flash ELF means no helper interval timing assertion."""
from copy import deepcopy
from types import SimpleNamespace

from tools.audit_avr_helper_pc_intervals import audit

SHA = 'a' * 64
SYMBOLS = ('00000020 00000004 T fw::push8(unsigned char)\n'
           '00000030 00000004 T fw::pop8()\n'
           '00000040 00000004 T fw::mem_read(unsigned int)\n'
           '00000050 00000004 T fw::mem_write(unsigned int, unsigned char)\n')


def _fixture(tmp_path, monkeypatch, symbols=SYMBOLS):
    elf = tmp_path / 'debug.elf'
    elf.write_bytes(b'fixture only')
    monkeypatch.setattr('tools.audit_avr_helper_pc_intervals.subprocess.run',
                        lambda *a, **k: SimpleNamespace(stdout=symbols))
    mapping = {'status': 'diagnostic_only', 'candidate_sha256': SHA, 'debug_flash_identical': True}
    pcs = [{'pc_word': p, 'steps': 1} for p in (16, 24, 32, 40, 48)]
    row = {'firmware': 'reconstructed', 'command': 'I6', 'total_steps': 5,
           'total_scheduled_cycles': 21, 'other_steps': 0, 'other_scheduled_cycles': 0,
           'top_pcs': pcs, 'top_pc_scheduled_cycles': [2, 3, 4, 5, 7]}
    windows = {'status': 'diagnostic_only', 'candidate_sha256': SHA,
               'rows': [dict(row, firmware='original')] * 2 + [row, dict(row, command='G5')]}
    summary = {'status': 'diagnostic_only', 'candidate_sha256': SHA,
               'candidate_pc_coverage_complete': True,
               'rows': [{'firmware': r['firmware'], 'command': r['command'],
                         'total_steps': r['total_steps'],
                         'total_scheduled_cycles': r['total_scheduled_cycles']} for r in windows['rows']]}
    return {'debug_elf': elf, 'mapping': mapping, 'windows': windows, 'summary': summary}


def test_partition_entire_pc_window_but_no_exclusive_cost_claim(tmp_path, monkeypatch):
    kwargs = _fixture(tmp_path, monkeypatch)
    result = audit(**kwargs)
    assert result['status'] == 'diagnostic_only'
    assert result['equivalence_proven'] is False
    assert result['symbol_pc_intervals']['mem_read'] == [32, 34]
    for row in result['rows']:
        assert row['buckets']['mem_read'] == {'steps': 1, 'scheduled_cycles': 4}
        assert row['buckets']['outside_selected_helpers']['scheduled_cycles'] == 7
        assert sum(b['scheduled_cycles'] for b in row['buckets'].values()) == 21


def test_refuses_unattested_overlapping_or_incomplete_pc_budget(tmp_path, monkeypatch):
    kwargs = _fixture(tmp_path, monkeypatch)
    for mutate in (
        lambda v: v['mapping'].update(debug_flash_identical=False),
        lambda v: v['summary'].update(candidate_pc_coverage_complete=False),
        lambda v: v['windows']['rows'][2].update(other_scheduled_cycles=1),
        lambda v: v['windows']['rows'][2]['top_pcs'].append({'pc_word': 40, 'steps': 1}),
        lambda v: v['windows']['rows'][2]['top_pc_scheduled_cycles'].__setitem__(0, 99),
        lambda v: v['windows'].update(candidate_sha256='b' * 64),
    ):
        copy = deepcopy(kwargs)
        mutate(copy)
        assert audit(**copy)['status'] == 'not_verified'
    # Overlap with mem_read: mem_write begins inside its interval.
    overlapping = SYMBOLS.replace('00000040 00000004', '00000040 00000014').replace(
        '00000050 00000004', '00000050 00000004')
    kwargs = _fixture(tmp_path, monkeypatch, overlapping)
    assert audit(**kwargs)['status'] == 'not_verified'
