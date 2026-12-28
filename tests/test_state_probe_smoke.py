"""Fail-closed exact-ELF address decoding for the independent AVR state control."""
from pathlib import Path
from types import SimpleNamespace

import pytest

from integrations.simulide_sr2.state_probe_smoke import symbol_addresses


def test_fixture_symbols_are_sram_relative_and_checkpoint_is_word_pc(monkeypatch):
    text = '\n'.join(('00000104 T state_checkpoint', '00800160 B virtual_r',
                      '00800180 B virtual_sr', '00800181 B virtual_sp'))
    monkeypatch.setattr('subprocess.run', lambda *args, **kwargs: SimpleNamespace(stdout=text))
    assert symbol_addresses(Path('control.elf')) == {
        'state_checkpoint': 0x82, 'virtual_r': 0x160,
        'virtual_sr': 0x180, 'virtual_sp': 0x181}


@pytest.mark.parametrize('bad', [
    '00000105 T state_checkpoint',
    '00810160 B virtual_r',
    '00800160 B virtual_r\n00800161 B virtual_r',
])
def test_fixture_refuses_unaligned_out_of_sram_or_duplicated_symbols(monkeypatch, bad):
    good = '\n'.join(('00000104 T state_checkpoint', '00800160 B virtual_r',
                      '00800180 B virtual_sr', '00800181 B virtual_sp'))
    replacement = bad.splitlines()[0].split()[-1]
    text = '\n'.join(line for line in good.splitlines() if not line.endswith(' ' + replacement))
    text += '\n' + bad
    monkeypatch.setattr('subprocess.run', lambda *args, **kwargs: SimpleNamespace(stdout=text))
    with pytest.raises(ValueError):
        symbol_addresses(Path('control.elf'))
