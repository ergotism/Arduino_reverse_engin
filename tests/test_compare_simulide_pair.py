import json

import pytest

from tools.compare_simulide_pair import compare
from core.emulator.simulide_vcd import compare_vcd


@pytest.mark.parametrize('report,expected', [
    ({'matched_observations': True, 'inconclusive': False, 'mismatch_count': 0},
     'observations_match'),
    ({'matched_observations': False, 'inconclusive': False, 'mismatch_count': 1},
     'mismatch'),
    ({'matched_observations': False, 'inconclusive': True, 'mismatch_count': 0,
      'inconclusive_channels': ['dut.output']}, 'not_verified'),
    ({'matched_observations': False, 'inconclusive': True, 'mismatch_count': 1},
     'mismatch'),
])
def test_pair_manifest_does_not_label_unobserved_channel_as_mismatch(
        tmp_path, monkeypatch, report, expected):
    a, b = tmp_path / 'a.hex', tmp_path / 'b.hex'
    a.write_text(':0100000000FF\n:00000001FF\n')
    b.write_text(':0100000001FE\n:00000001FF\n')
    scenario = tmp_path / 'scenario.json'
    scenario.write_text(json.dumps({'duration_s': 1}))

    class Runner:
        def __init__(self, *args, **kwargs):
            pass

        def verify(self, *args):
            return {'report': report, 'report_path': str(tmp_path / 'report.json')}

    monkeypatch.setattr('tools.compare_simulide_pair.SimulIDEAutomation', Runner)
    result = compare(tmp_path / 'runner', tmp_path / 'circuit', 'MCU', 'atmega2560',
                     a, b, scenario, tmp_path / 'out')
    assert result['status'] == expected
    assert result['mismatch_count'] == report['mismatch_count']
    assert result['equivalence_proven'] is False


@pytest.mark.parametrize('events', [
    '#0\n0!\n#1000\n',
    '#0\n0!\n#5\n1!\n0!\n#10\n1!\n#1000\n',
])
def test_quiet_or_zero_duration_vcd_round_trip_is_not_a_measured_difference(tmp_path, monkeypatch, events):
    quiet = ('$timescale 1 ms $end\n$scope module dut $end\n'
             '$var wire 1 ! output $end\n$upscope $end\n'
             '$enddefinitions $end\n' + events)
    first, second = tmp_path / 'first.vcd', tmp_path / 'second.vcd'
    first.write_text(quiet)
    second.write_text(quiet)
    observed = compare_vcd(first, second, tolerance_s=0,
                           signal_map={'dut.output': 'dut.output'})
    assert observed['inconclusive'] and not observed['mismatch_count']

    class Runner:
        def __init__(self, *args, **kwargs):
            pass

        def verify(self, *args):
            return {'report': observed, 'report_path': str(tmp_path / 'report.json')}

    monkeypatch.setattr('tools.compare_simulide_pair.SimulIDEAutomation', Runner)
    a, b = tmp_path / 'a.hex', tmp_path / 'b.hex'
    a.write_text(':0100000000FF\n:00000001FF\n')
    b.write_text(':0100000001FE\n:00000001FF\n')
    scenario = tmp_path / 'scenario.json'
    scenario.write_text('{}')
    result = compare(tmp_path / 'runner', tmp_path / 'circuit', 'MCU', 'atmega2560',
                     a, b, scenario, tmp_path / 'out')
    assert result['status'] == 'not_verified'
    assert result['mismatch_count'] == 0
    assert result['inconclusive_channels'] == ['dut.output']


@pytest.mark.parametrize('report', [
    {'matched_observations': True, 'inconclusive': True, 'mismatch_count': 0},
    {'matched_observations': True, 'inconclusive': False, 'mismatch_count': 1},
    {'matched_observations': False, 'inconclusive': False, 'mismatch_count': 0},
    {'matched_observations': False, 'inconclusive': False, 'mismatch_count': True},
])
def test_inconsistent_report_fails_closed(tmp_path, monkeypatch, report):
    class Runner:
        def __init__(self, *args, **kwargs):
            pass

        def verify(self, *args):
            return {'report': report, 'report_path': str(tmp_path / 'report.json')}

    monkeypatch.setattr('tools.compare_simulide_pair.SimulIDEAutomation', Runner)
    a, b = tmp_path / 'a.hex', tmp_path / 'b.hex'
    a.write_text(':0100000000FF\n:00000001FF\n')
    b.write_text(':0100000001FE\n:00000001FF\n')
    scenario = tmp_path / 'scenario.json'
    scenario.write_text('{}')
    result = compare(tmp_path / 'runner', tmp_path / 'circuit', 'MCU', 'atmega2560',
                     a, b, scenario, tmp_path / 'out')
    assert result['status'] == 'not_verified'
    assert 'Inconsistent' in result['error']


def test_different_hex_serializations_of_same_loaded_flash_are_not_independent(tmp_path):
    original, reserialized = tmp_path / 'first.hex', tmp_path / 'other.hex'
    original.write_text(':0100000000FF\n:00000001FF\n')
    # One additional explicit erased byte changes the file SHA, not Flash.
    reserialized.write_text(':0200000000FFFF\n:00000001FF\n')
    result = compare(tmp_path / 'no-runner', tmp_path / 'no-circuit', 'MCU', 'atmega2560',
                     original, reserialized, tmp_path / 'no-scenario', tmp_path / 'out')
    assert result['original_sha256'] != result['candidate_sha256']
    assert result['status'] == 'not_verified'
    assert 'identical loaded' in result['error']


def test_hex_and_bin_same_loaded_bytes_are_not_distinct_images(tmp_path):
    firmware, binary = tmp_path / 'source.hex', tmp_path / 'copy.bin'
    firmware.write_text(':0100000000FF\n:00000001FF\n')
    binary.write_bytes(b'\x00\xff')
    result = compare(tmp_path / 'no-runner', tmp_path / 'no-circuit', 'MCU', 'atmega2560',
                     firmware, binary, tmp_path / 'no-scenario', tmp_path / 'out')
    assert result['status'] == 'not_verified'
    assert result['original_loaded_flash_fingerprint'] == result['candidate_loaded_flash_fingerprint']


def test_invalid_hex_cannot_be_treated_as_distinct_verified_firmware(tmp_path):
    invalid, valid = tmp_path / 'invalid.hex', tmp_path / 'valid.hex'
    invalid.write_text(':0100000000FE\n:00000001FF\n')  # bad checksum
    valid.write_text(':0100000001FE\n:00000001FF\n')
    result = compare(tmp_path / 'no-runner', tmp_path / 'no-circuit', 'MCU', 'atmega2560',
                     invalid, valid, tmp_path / 'no-scenario', tmp_path / 'out')
    assert result['status'] == 'not_verified'
    assert result['equivalence_proven'] is False


def test_identical_images_are_not_reported_as_a_two_firmware_comparison(tmp_path):
    a, b = tmp_path / 'a.hex', tmp_path / 'b.hex'
    a.write_text(':00000001FF\n')
    b.write_bytes(a.read_bytes())
    result = compare(tmp_path / 'no-runner', tmp_path / 'no-circuit', 'MCU', 'atmega2560',
                     a, b, tmp_path / 'no-scenario', tmp_path / 'out')
    assert result['status'] == 'not_verified'
    assert result['original_sha256'] == result['candidate_sha256']
    assert result['equivalence_proven'] is False
    assert 'identical' in result['error']
    assert (tmp_path / 'out/comparison.json').is_file()
