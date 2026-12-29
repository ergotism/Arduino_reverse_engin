"""Читаемая презентация C++ (readable_cpp) + представления проекта.

Внутренние движки (strict/heuristic/DREAD) остаются сырыми для SMT/DREAD;
в файлы представлений (pseudo-C, native, готовый скетч) пишется
readable-версия: SSA-имена свёрнуты в обычные переменные, флаги — словами,
прототипы/вызовы и include выровнены, слой идемпотентен.
"""
import re
import shutil
from pathlib import Path

import pytest

from core.analysis.heuristic_cpp import build_heuristic_cpp
from core.analysis.ir_native_cpp import lift_program
from core.analysis.ir_program import build_ir_program
from core.analysis.readable_cpp import readable_cpp_code
from core.artifacts import KIND_PSEUDO_C, KIND_SKETCH_NATIVE, stage_relpath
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


def test_native_stage_path_and_kind():
    # представление native: канонический файл native.cpp (стадия native)
    rel = stage_relpath("native", "demo")
    assert rel is not None and rel.endswith("native.cpp")
    assert stage_relpath("c_skeleton", "demo") is None


@needs_gpp
def test_readable_pipeline_writes_representations(tmp_path):
    options = PipelineOptions(project_name="demo", dread_max_mutants=0,
                              wrap_sketch_without_core=True)
    pipeline = ReconstructionPipeline(
        FIX_TIMER.read_text(encoding="utf-8"), mcu_type="atmega328p",
        f_cpu=16_000_000, project_dir=tmp_path, options=options)
    pipeline.run()
    kinds = {a.kind for a in pipeline.registry.artifacts.values()}
    # представления новой архитектуры зарегистрированы; треков нет
    assert KIND_PSEUDO_C in kinds and KIND_SKETCH_NATIVE in kinds
    src = tmp_path / "reconstructed_src"
    for name in ("strict.cpp", "heuristic.cpp", "merged.cpp", "c_skeleton.c",
                 "ready_sketch.cpp"):
        assert not (src / name).exists(), name
    # файлы представлений — readable
    for name in ("pseudo.c", "native.cpp", "demo.ino"):
        written = src / name
        assert written.is_file(), name
        _assert_readable(written.read_text(encoding="utf-8"))
