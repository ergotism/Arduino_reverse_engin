"""Читаемая презентация C++ (readable_cpp) + готовый C-скелет.

Движки (strict/heuristic/merged) остаются сырыми для SMT/DREAD; в файлы
проекта и редакторы пишется readable-версия: SSA-имена свёрнуты в обычные
переменные, флаги — словами, прототипы/вызовы и include выровнены, слой
идемпотентен. C-скелет — вся программа одним читаемым C-файлом.
"""
import re
import shutil
from pathlib import Path

import pytest

from core.analysis.c_skeleton import C_SKELETON_MARKER, build_c_skeleton
from core.analysis.heuristic_cpp import build_heuristic_cpp
from core.analysis.ir_native_cpp import lift_program
from core.analysis.ir_program import build_ir_program
from core.analysis.readable_cpp import readable_cpp_code
from core.artifacts import KIND_C_SKELETON, stage_relpath
from core.pipeline import PipelineOptions, ReconstructionPipeline
from core.verification.dread import host_syntax_check, run_dread
from core.verification.sketch_ready import LABEL_READY, build_ready_sketch

FIX_TIMER = Path(__file__).parent / "fixtures" / "ir_timer_table.asm"
FIX_MEGA = Path(__file__).parent / "fixtures" / "ir_mega_switch.asm"
_HAVE_GPP = shutil.which("g++") is not None
needs_gpp = pytest.mark.skipif(not _HAVE_GPP, reason="нужен хост-g++")


def _prog(path: Path, mcu: str):
    return build_ir_program(path.read_text(encoding="utf-8"),
                            mcu_type=mcu, f_cpu=16_000_000)


def _assert_readable(text: str) -> None:
    assert "v_0x" not in text
    assert "j_0x" not in text
    assert not re.search(r"\b_C\b", text)
    assert not re.search(r"\b_t\b", text)


@needs_gpp
def test_readable_strict_fixture_timer():
    prog = _prog(FIX_TIMER, "atmega328p")
    code = readable_cpp_code(lift_program(prog).code)
    _assert_readable(code)
    # SSA-версии одного регистра свёрнуты в одну переменную на регистр
    assert code.count("uint8_t arg = 0;") == 1
    ok, err = host_syntax_check(code)
    assert ok, err
    # слой идемпотентен: повторный проход ничего не меняет
    assert readable_cpp_code(code) == code


@needs_gpp
def test_readable_heuristic_fixture_mega():
    prog = _prog(FIX_MEGA, "atmega2560")
    code = readable_cpp_code(build_heuristic_cpp(prog, f_cpu=16_000_000).code)
    _assert_readable(code)
    ok, err = host_syntax_check(code)
    assert ok, err
    assert readable_cpp_code(code) == code


@needs_gpp
def test_readable_sketch_setup_loop_split():
    prog = _prog(FIX_TIMER, "atmega328p")
    lift = lift_program(prog, semantic=False)
    heur = build_heuristic_cpp(prog, f_cpu=16_000_000)
    dread = run_dread(prog, lift, heur, max_mutants=0)
    sk = build_ready_sketch(prog, dread["merged_code"], dread["provenance"],
                            dread_report=dread, smt_blocks=[],
                            check_host=False,
                            classification=heur.classification)
    assert sk["label"] == LABEL_READY
    code = sk["code"]
    _assert_readable(code)
    assert "void setup(void)" in code
    assert "void loop(void)" in code
    assert "ISR(TIMER2_COMPA_vect)" in code
    # init-часть main — в setup(), бесконечная часть — в loop(); общие
    # локалы main не задваиваются объявлениями в обеих функциях
    assert "r24 = arg;" not in code
    ok, err = host_syntax_check(code)
    assert ok, err


@needs_gpp
def test_c_skeleton_timer():
    prog = _prog(FIX_TIMER, "atmega328p")
    heur = build_heuristic_cpp(prog, f_cpu=16_000_000)
    code = build_c_skeleton(prog, heur, f_cpu=16_000_000)
    assert code.splitlines()[0] == C_SKELETON_MARKER
    _assert_readable(code)
    # тела функций и таблица на месте, setup()/loop() в скелете нет
    assert "fn_0x00B6" in code
    assert "table[]" in code and "PROGMEM" in code
    assert "void setup(void)" not in code
    ok, err = host_syntax_check(code)
    assert ok, err


def test_c_skeleton_stage_path_and_kind():
    assert KIND_C_SKELETON == "c_skeleton"
    rel = stage_relpath("c_skeleton", "demo")
    assert rel is not None and rel.endswith("c_skeleton.c")


def test_pipeline_writes_readable_c_skeleton(tmp_path):
    options = PipelineOptions(project_name="demo", dread_max_mutants=0)
    pipeline = ReconstructionPipeline(
        FIX_TIMER.read_text(encoding="utf-8"), mcu_type="atmega328p",
        f_cpu=16_000_000, project_dir=tmp_path, options=options)
    pipeline.run()
    kinds = {a.kind for a in pipeline.registry.artifacts.values()}
    assert KIND_C_SKELETON in kinds
    skel = tmp_path / "reconstructed_src" / "sketch" / "demo" / "c_skeleton.c"
    assert skel.is_file()
    text = skel.read_text(encoding="utf-8")
    assert text.splitlines()[0] == C_SKELETON_MARKER
    _assert_readable(text)
    # strict.cpp/heuristic.cpp/merged.cpp в проекте — тоже readable
    for name in ("strict.cpp", "heuristic.cpp", "merged.cpp"):
        written = (tmp_path / "reconstructed_src" / "sketch" / "demo" / name)
        assert written.is_file(), name
        _assert_readable(written.read_text(encoding="utf-8"))
