"""Exact-Flash and SRAM guards for selected candidate state checkpoint."""
import hashlib
from types import SimpleNamespace

import pytest

from tools.probe_g26_virtual_state import select, selected_windows


def test_reference_and_candidate_use_separate_own_time_window_pairs():
    rows = [{'window': index} for index in range(4)]
    assert selected_windows(rows, 0) == list(enumerate(rows[:2]))
    assert selected_windows(rows, 1) == list(enumerate(rows[2:], 2))
    for side in (-1, 2):
        with pytest.raises(ValueError):
            selected_windows(rows, side)
    with pytest.raises(ValueError):
        selected_windows(rows[:2], 1)


@pytest.mark.parametrize('mutate', [
    lambda x: x.replace('0080160a 00000020 b fw::r', '0080160a 0000001f b fw::r'),
    lambda x: x.replace('0080160a 00000020 b fw::r', '0081160a 00000020 b fw::r'),
    lambda x: x.replace('00001068 00000100 t fw::fn_sub_1068()',
                        '00001069 00000100 t fw::fn_sub_1068()'),
    lambda x: x + '\n0080160a 00000020 b fw::r',
])
def test_symbol_selection_requires_exact_elf_sizes_and_unique_entry(tmp_path, monkeypatch, mutate):
    candidate = tmp_path / 'candidate.hex'
    candidate.write_bytes(b':00000001FF\n')
    elf = tmp_path / 'debug.elf'
    elf.write_bytes(b'ELF fixture for symbol parsing only')
    text = '\n'.join(('00001068 00000100 t fw::fn_sub_1068()',
                      '0080160a 00000020 b fw::r', '00801609 00000001 b fw::sr',
                      '00801607 00000002 b fw::vsp'))
    attribution = {'debug_flash_identical': True,
                   'candidate_sha256': hashlib.sha256(candidate.read_bytes()).hexdigest()}
    monkeypatch.setattr('subprocess.run', lambda *args, **kwargs: SimpleNamespace(stdout=text))
    assert select(elf, candidate, attribution) == {
        'pc_word': 0x834, 'register_base': 0x160a,
        'flags_low_address': 0x1609, 'stack_pointer_address': 0x1607}
    monkeypatch.setattr('subprocess.run', lambda *args, **kwargs: SimpleNamespace(stdout=mutate(text)))
    with pytest.raises(ValueError):
        select(elf, candidate, attribution)
    with pytest.raises(ValueError):
        select(elf, candidate, {**attribution, 'candidate_sha256': 'wrong'})
