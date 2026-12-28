from copy import deepcopy
from hashlib import sha256
from pathlib import Path
from subprocess import CompletedProcess

from tools.profile_g26_hot_function import audit


def test_hot_generated_function_requires_exact_source_and_balanced_pc(tmp_path, monkeypatch):
    elf = tmp_path / 'debug.elf'
    source = tmp_path / 'generated.cpp'
    elf.write_bytes(b'elf')
    source.write_text('first line\nL_1068: r[24] = r[25]; // 1068: mov r24, r25\n')
    digest = sha256(source.read_bytes()).hexdigest()
    sha = 'b' * 64
    mapping = {'status': 'diagnostic_only', 'candidate_sha256': sha,
               'source_sha256': digest, 'debug_flash_identical': True}
    windows = {'status': 'diagnostic_only', 'candidate_sha256': sha,
               'rows': [{}, {}, *[{'firmware': 'reconstructed', 'command': str(i),
                                   'top_pcs': [{'pc_word': 0x100, 'steps': 3}],
                                   'top_pc_scheduled_cycles': [4], 'total_scheduled_cycles': 4,
                                   'other_steps': 0, 'other_scheduled_cycles': 0}
                                  for i in range(2)]]}
    budget = {'status': 'diagnostic_only', 'candidate_sha256': sha,
              'symbol_pc_intervals': {'push8': [0x200, 0x220]},
              'rows': [{'command': str(i), 'total_scheduled_cycles': 4} for i in range(2)]}
    nonhelper = {'status': 'diagnostic_only', 'candidate_sha256': sha,
                 'rows': [{'command': str(i), 'top_named_other_pc_locations': [
                     {'symbol': 'fw::fn_sub_1068()', 'steps': 3, 'scheduled_cycles': 4}]}
                          for i in range(2)]}

    def fake_run(args, **kwargs):
        if args[0] == 'avr-nm':
            return CompletedProcess(args, 0, '00000200 00000002 T fw::fn_sub_1068()\n')
        assert args[0] == 'avr-addr2line' and args[-1] == '0x200'
        return CompletedProcess(args, 0, 'fw::fn_sub_1068()\n/tmp/generated.cpp:2\n')

    monkeypatch.setattr('tools.profile_g26_hot_function.subprocess.run', fake_run)
    def check(m=mapping, w=windows, b=budget, n=nonhelper):
        return audit(elf=elf, generated=source, mapping=m, windows=w,
                     budget=b, nonhelper=n)
    result = check()
    assert result['status'] == 'diagnostic_only'
    assert result['equivalence_proven'] is False
    assert result['rows'][0]['mapped_scheduled_cycles'] == 4
    assert 'mov r24' in result['rows'][0]['top_cpp_line_locations'][0]['text']
    changed = deepcopy(nonhelper)
    changed['rows'][0]['top_named_other_pc_locations'][0]['scheduled_cycles'] = 3
    assert check(n=changed)['status'] == 'not_verified'
    source.write_text('changed')
    assert check()['status'] == 'not_verified'
