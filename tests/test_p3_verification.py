"""P3: наблюдаемые I/O-каналы, расширенный DREAD-2 (нелистовые функции,
стимулы из мест вызовов, детерминизм, пробы в отдельных процессах) и
карта адресов в конвейере.

Без g++ хост-пробы деградируют в skip; ложного PASS не производится.
"""
import json
import shutil
from pathlib import Path
from types import SimpleNamespace

import pytest

from core.address_map import build_address_map
from core.analysis.ir_program import build_ir_program
from core.verification.dread import _callsite_tuples, dread2_function_differential
from core.verification.io_observables import (
    compare_event_sequences, io_write_events,
)

FIXTURE = Path(__file__).parent / "fixtures" / "ir_timer_table.asm"
F_CPU = 16_000_000
_HAVE_GPP = shutil.which("g++") is not None


def _prog():
    return build_ir_program(FIXTURE.read_text(encoding="utf-8"),
                            mcu_type="atmega328p", f_cpu=F_CPU)


def _rec(addr, mnemonic, operands, successors=(), target=None, writes=()):
    return {"address": f"0x{addr:04X}", "mnemonic": mnemonic,
            "operands": list(operands), "size_bytes": 2,
            "successors": list(successors), "target": target,
            "register_writes": list(writes), "register_reads": []}


def _fn(entry, name, addresses, callees=(), callers=()):
    return SimpleNamespace(entry=entry, name=name, addresses=list(addresses),
                           callees=set(callees), callers=set(callers),
                           is_isr=False, is_reset=False, indirect={}, tail_calls={})


def _call_succ(to_hex, ret_hex):
    return [{"to": to_hex, "kind": "call"}, {"to": ret_hex, "kind": "return-site"}]


# --- объёмлющий пример: leaf + wrapper + caller -----------------------------------
# leaf    0x0040: andi r24, 0x0F; ret
# wrapper 0x0050: rcall leaf; inc r24; ret
# caller  0x0060: ldi r24, 7; rcall wrapper; ret

def _wrapper_program():
    records = {
        0x0040: _rec(0x0040, "andi", ["r24", "0x0F"], writes=["r24"]),
        0x0042: _rec(0x0042, "ret", []),
        0x0050: _rec(0x0050, "rcall", ["leaf"], _call_succ("0x0040", "0x0052"),
                     target="0x0040"),
        0x0052: _rec(0x0052, "inc", ["r24"], writes=["r24"]),
        0x0054: _rec(0x0054, "ret", []),
        0x0060: _rec(0x0060, "ldi", ["r24", "0x07"], writes=["r24"]),
        0x0062: _rec(0x0062, "rcall", ["wrapper"], _call_succ("0x0050", "0x0064"),
                     target="0x0050"),
        0x0064: _rec(0x0064, "ret", []),
    }
    functions = {
        0x0040: _fn(0x0040, "leaf", [0x0040, 0x0042], callers=[0x0050]),
        0x0050: _fn(0x0050, "wrapper", [0x0050, 0x0052, 0x0054],
                    callees=[0x0040], callers=[0x0060]),
        0x0060: _fn(0x0060, "caller", [0x0060, 0x0062, 0x0064], callees=[0x0050]),
    }
    return SimpleNamespace(records=records, functions=functions, flash={},
                           mcu_type="atmega328p", f_cpu=F_CPU)


_WRAPPER_CODE = (
    "#include <stdint.h>\n"
    "// fn_0x0040 (leaf)\n"
    "static uint8_t fn_0x0040(uint8_t in_r24) { return in_r24 & 0x0F; }\n"
    "// fn_0x0050 (wrapper)\n"
    "static uint8_t fn_0x0050(uint8_t in_r24) { return (uint8_t)(fn_0x0040(in_r24) + 1); }\n"
    "// fn_0x0060 (caller)\n"
    "static uint8_t fn_0x0060(uint8_t in_r24) { (void)in_r24; return fn_0x0050(7); }\n"
)


def test_callsite_tuples_from_ldi_before_call():
    prog = _wrapper_program()
    assert _callsite_tuples(prog, 0x0050, [24]) == [(7,)]
    # leaf вызывается из wrapper: аргумент приходит не константой -> пусто
    assert _callsite_tuples(prog, 0x0040, [24]) == []


def test_callsite_tuples_mov_kills_known_constant():
    """Фикстура: перед вызовом pick стоит mov r24, r28 — более ранний
    ldi r24, 4 (0x00D8) значение в месте вызова не определяет."""
    prog = _prog()
    assert _callsite_tuples(prog, 0x00B6, [24]) == []


@pytest.mark.skipif(not _HAVE_GPP, reason="хост-g++ не найден")
def test_dread2_nonleaf_wrapper_compared_and_passes():
    prog = _wrapper_program()
    report = dread2_function_differential(
        prog, _WRAPPER_CODE, [],
        width_by_entry={0x0040: 1, 0x0050: 1, 0x0060: 1})
    assert report["candidate_compiled"] is True, report.get("reason")
    wrapper = report["functions"]["0x0050"]
    assert wrapper["non_leaf"] is True
    assert wrapper["verdict"] == "PASS", wrapper
    assert wrapper["compared"] >= 10
    assert wrapper["stimuli"]["callsite"] == 1
    assert report["determinism"]["status"] == "PASS"
    assert report["probes_evaluated"] >= wrapper["compared"]


@pytest.mark.skipif(not _HAVE_GPP, reason="хост-g++ не найден")
def test_dread2_nonleaf_wrong_candidate_fails():
    prog = _wrapper_program()
    broken = _WRAPPER_CODE.replace("fn_0x0040(in_r24) + 1", "fn_0x0040(in_r24) + 2")
    assert broken != _WRAPPER_CODE
    report = dread2_function_differential(
        prog, broken, [], width_by_entry={0x0040: 1, 0x0050: 1, 0x0060: 1})
    assert report["functions"]["0x0050"]["verdict"] == "FAIL"
    assert any(m["entry"] == "0x0050" for m in report["mismatches"])


# --- I/O-события --------------------------------------------------------------------

def test_io_write_events_from_fixture_main():
    """Оригинал main пишет DDRB=0x0F и PORTB=pick(0)=1 (таблица по байтам дампа)."""
    from core.analysis.avr_executor import AVRExecutionState

    prog = _prog()
    main_entry = next(e for e, f in prog.functions.items() if f.name == "sub_00c4")
    state = AVRExecutionState(pc=main_entry, flash=prog.flash, trace_enabled=True)
    state.run_until(prog.records, stop_pcs=[], max_steps=400)
    events = io_write_events(state.trace, "atmega328p")
    by_name = {}
    for ev in events:
        by_name.setdefault(ev["name"], []).append(ev["value"])
    assert by_name.get("DDRB") == [0x0F] or 0x0F in by_name.get("DDRB", [])
    assert by_name.get("PORTB", [])[:1] == [1]
    assert all(ev["address"] not in ("0x005D", "0x005E", "0x005F") for ev in events)


def test_compare_event_sequences_verdicts():
    a = [{"address": "0x0025", "name": "PORTB", "value": 3}]
    same = [{"address": "0x0025", "value": 3}]
    diff = [{"address": "0x0025", "value": 4}]
    assert compare_event_sequences(a, same)["verdict"] == "PASS"
    div = compare_event_sequences(a, diff)
    assert div["verdict"] == "FAIL" and div["first_divergence"]["index"] == 0
    assert compare_event_sequences(a, [])["verdict"] == "FAIL"
    assert compare_event_sequences([], [])["verdict"] == "PASS"
    assert compare_event_sequences(a, None)["verdict"] == "UNKNOWN"


def _io_program():
    records = {
        0x0040: _rec(0x0040, "out", ["0x05", "r24"]),
        0x0042: _rec(0x0042, "ret", []),
    }
    functions = {0x0040: _fn(0x0040, "io_fn", [0x0040, 0x0042])}
    return SimpleNamespace(records=records, functions=functions, flash={},
                           mcu_type="atmega328p", f_cpu=F_CPU)


_IO_CODE_OK = (
    "#include <stdint.h>\n"
    "#include <avr/io.h>\n"
    "// fn_0x0040 (io_fn)\n"
    "static uint8_t fn_0x0040(uint8_t in_r24) { PORTB = in_r24; return in_r24; }\n"
)


@pytest.mark.skipif(not _HAVE_GPP, reason="хост-g++ не найден")
def test_dread2_io_events_match_and_mismatch():
    prog = _io_program()
    ok = dread2_function_differential(prog, _IO_CODE_OK, [],
                                      width_by_entry={0x0040: 1})
    assert ok["io_mode"] == "logged", ok.get("reason")
    fn = ok["functions"]["0x0040"]
    assert fn["io_verdict"] == "PASS", fn
    assert fn["io_compared"] >= 10
    assert fn["verdict"] == "PASS"

    broken = _IO_CODE_OK.replace("PORTB = in_r24;", "PORTB = in_r24 + 1;")
    bad = dread2_function_differential(prog, broken, [],
                                       width_by_entry={0x0040: 1})
    bad_fn = bad["functions"]["0x0040"]
    assert bad_fn["io_verdict"] == "FAIL", bad_fn
    assert bad_fn["verdict"] == "FAIL"
    div = bad_fn["io_first_divergence"]
    assert div is not None and div["first_divergence"]["expected"]["name"] == "PORTB"


# --- карта адресов -------------------------------------------------------------------

def test_address_map_rows_and_rollup():
    from core.analysis.ir_native_cpp import lift_program

    prog = _prog()
    lift = lift_program(prog)
    smt_blocks = [{"entry": "0x00B6", "status": "PROVEN"},
                  {"entry": "0x00B6", "status": "PROVEN"}]
    dread = {
        "dread2": {
            "functions": {"0x00B6": {"verdict": "PASS", "compared": 14,
                                     "io_verdict": "PASS"}},
            "coverage": {"0x00B6": {"visited": 6, "total": 7, "ratio": 0.857}},
            "skipped": {},
        },
        "provenance": {"0x00B6": "strict_lift", "0x00C4": "sem_transliteration"},
    }
    sketch = {"reset": "0x006C", "main": "0x00C4", "isrs": ["0x0094"]}
    amap = build_address_map(prog, strict_statuses=lift.statuses,
                             smt_blocks=smt_blocks, dread=dread, sketch=sketch)
    rows = {r["entry"]: r for r in amap["functions"]}
    assert set(rows) == {"0x006C", "0x0094", "0x00B6", "0x00C4"}
    pick = rows["0x00B6"]
    assert pick["verdict"] == "PASS", pick
    assert pick["smt"]["verdict"] == "PROVEN"
    assert pick["provenance"] == "strict_lift"
    main = rows["0x00C4"]
    assert main["callees"] == ["0x00B6"]
    assert main["sketch_role"] == "loop"
    assert main["verdict"] == "NOT_VERIFIED"
    assert amap["summary"]["functions"] == 4
    assert amap["summary"]["PASS"] == 1
    json.dumps(amap, ensure_ascii=False)  # сериализуемо в реестр как есть

    refuted = build_address_map(
        prog, strict_statuses=lift.statuses,
        smt_blocks=[{"entry": "0x00B6", "status": "REFUTED"}],
        dread=dread, sketch=sketch)
    pick2 = {r["entry"]: r for r in refuted["functions"]}["0x00B6"]
    assert pick2["verdict"] == "FAIL"
    assert any("SMT" in reason for reason in pick2["reasons"])


def test_pipeline_address_map_stage(tmp_path):
    try:
        import z3  # noqa: F401
    except Exception:
        pytest.skip("z3 не установлен")
    if not _HAVE_GPP:
        pytest.skip("хост-g++ не найден")
    from core.artifacts import KIND_ADDRESS_MAP
    from core.pipeline import PipelineOptions, ReconstructionPipeline

    options = PipelineOptions(project_name="demo", board_id="uno_r3",
                              wrap_sketch_without_core=True)
    pipeline = ReconstructionPipeline(
        FIXTURE.read_text(encoding="utf-8"), mcu_type="atmega328p", f_cpu=F_CPU,
        project_dir=tmp_path, options=options)
    report = pipeline.run()
    stages = {s.stage: s for s in report.stages}
    assert stages["address_map"].status == "ok", stages["address_map"]
    assert report.address_map["functions"] == 4
    sketch_dir = tmp_path / "reconstructed_src" / "sketch" / "demo"
    amap_path = sketch_dir / "address_map.json"
    assert amap_path.is_file()
    amap = json.loads(amap_path.read_text(encoding="utf-8"))
    assert amap["summary"]["functions"] == 4
    data = json.loads((tmp_path / "artifacts.json").read_text(encoding="utf-8"))
    items = data.get("artifacts", data) if isinstance(data, dict) else data
    assert KIND_ADDRESS_MAP in {item.get("kind") for item in items}


def test_pipeline_address_map_can_be_disabled(tmp_path):
    from core.pipeline import PipelineOptions, ReconstructionPipeline

    options = PipelineOptions(project_name="demo", board_id="uno_r3",
                              wrap_sketch_without_core=True,
                              run_address_map=False, run_dread=False,
                              run_smt_blocks=False)
    pipeline = ReconstructionPipeline(
        FIXTURE.read_text(encoding="utf-8"), mcu_type="atmega328p", f_cpu=F_CPU,
        project_dir=tmp_path, options=options)
    report = pipeline.run()
    stages = {s.stage: s for s in report.stages}
    assert stages["address_map"].status == "skipped"
    assert report.address_map == {}
