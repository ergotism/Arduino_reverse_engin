import json
from copy import deepcopy

import pytest

from tools.summarize_avr_entry_address_evidence import NAMES, summarize


SHA = 'a' * 64
FIXTURE = 'b' * 64
PROBES = {'mem_read': {'pc_word': 12}, 'mem_write': {'pc_word': 25}}


def make_artifact(tmp_path):
    base = tmp_path / 'uart-command-pc/full'
    fixture = tmp_path / 'abi-entry-fixture/replay'
    build = tmp_path / 'current-candidate'
    base.mkdir(parents=True)
    fixture.mkdir(parents=True)
    build.mkdir(parents=True)
    rows = [{'command': command, 'probes': [
        {'pc_word': 12, 'entries': 8.0, 'regions': [1, 2, 3, 0, 2, 0]},
        {'pc_word': 25, 'entries': 4, 'regions': [0, 0, 4, 0, 0, 0]}]}
        for command in ('I6', 'G5 S1000')]
    artifacts = {
        base / 'helper-entry-address-selection.json': {
            'status': 'diagnostic_only', 'source_sha256': 'c' * 64,
            'candidate_sha256': SHA, 'probes': PROBES},
        base / 'entry-address-replay/summary.json': {
            'status': 'diagnostic_only', 'candidate_sha256': SHA,
            'same_hex_exact_repeat': True, 'independent_328p_fixture_sha256': FIXTURE,
            'regions': list(NAMES), 'rows': rows},
        base / 'helper-entry-pcs.json': {
            'status': 'diagnostic_only', 'candidate_sha256': SHA,
            'rows': [{'command': command, 'helper_entry_pc_visits': {
                'mem_read': {'pc_word': 12, 'entry_pc_steps': 8},
                'mem_write': {'pc_word': 25, 'entry_pc_steps': 4}}}
                for command in ('I6', 'G5 S1000')]},
        fixture / 'entry-address-smoke.json': {
            'status': 'diagnostic_only', 'firmware_sha256': FIXTURE,
            'same_hex_repeat': True, 'observation': {'counts': [5, 5, 5, 0, 5, 0]}},
        build / 'attestation.json': {
            'status': 'candidate_unverified', 'source_sha256': 'c' * 64,
            'candidate_sha256': SHA},
    }
    for path, obj in artifacts.items():
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(obj))
    return artifacts


def test_saved_artifact_summary_balances_and_rejects_tampering(tmp_path):
    artifacts = make_artifact(tmp_path)
    summary = summarize(tmp_path)
    assert summary['observations'][0]['helpers']['mem_read']['argument_bins']['virtual_data'] == 3
    assert summary['equivalence_proven'] is False
    replay = next(p for p in artifacts if p.name == 'summary.json')
    original = deepcopy(artifacts[replay])
    for mutate in (
        lambda data: data['rows'][0]['probes'][0]['regions'].__setitem__(2, 4),
        lambda data: data['rows'][0]['probes'][1].update(pc_word=12),
        lambda data: data.update(independent_328p_fixture_sha256=SHA),
        lambda data: data.update(same_hex_exact_repeat=False),
    ):
        copy = deepcopy(original)
        mutate(copy)
        replay.write_text(json.dumps(copy))
        with pytest.raises(ValueError):
            summarize(tmp_path)
    replay.write_text(json.dumps(original))
    assert summarize(tmp_path)['status'] == 'diagnostic_only'
