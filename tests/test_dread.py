"""S3 CBMC-харнессы + S4 DREAD (лестница, хост-дифференциал, мутации).

Без cbmc/g++ тесты деградируют в честные skip/UNKNOWN-проверки, никогда
в ложный PASS.
"""
import json
import shutil
from pathlib import Path

import pytest

try:
    import z3  # noqa: F401
    _HAVE_Z3 = True
except Exception:
    _HAVE_Z3 = False

from core.analysis.heuristic_cpp import build_heuristic_cpp
from core.analysis.ir_native_cpp import lift_program
from core.analysis.ir_program import build_ir_program
from core.artifacts import KIND_DREAD_REPORT, KIND_SKETCH_READY
from core.pipeline import PipelineOptions, ReconstructionPipeline
from core.verification.block_smt import (
    _segment_blocks, check_blocks, generate_cbmc_harness, run_cbmc_blocks,
)
from core.verification.dread import (
    build_merged, dread2_function_differential, dread3_mutation_check, run_dread,
)

FIXTURE = Path(__file__).parent / "fixtures" / "ir_timer_table.asm"
F_CPU = 16_000_000
_HAVE_GPP = shutil.which("g++") is not None
_HAVE_CBMC = shutil.which("cbmc") is not None


def _prog():
    return build_ir_program(FIXTURE.read_text(encoding="utf-8"),
                            mcu_type="atmega328p", f_cpu=F_CPU)


# --- CBMC --------------------------------------------------------------------------

def test_cbmc_harness_generation():
    prog = _prog()
    lift = lift_program(prog)
    blocks = _segment_blocks(lift.sidecar, prog)
    assert blocks
    entry, records = blocks[0]
    harness = generate_cbmc_harness(entry, records)
    assert "__CPROVER_assert" in harness
    assert "nondet_u8" in harness
    # Кандидатные строки сайдкара присутствуют дословно.
    for rec in records:
        for line in rec["cpp"]:
            if line.strip() and not line.strip().startswith("/*"):
                assert line.strip() in harness


def test_cbmc_absent_is_unknown_with_harnesses():
    prog = _prog()
    lift = lift_program(prog)
    result = run_cbmc_blocks(lift.sidecar, prog)
    if not _HAVE_CBMC:
        assert result["available"] is False
        assert result["status"] == "UNKNOWN"
        assert result["harnesses"] >= 5
        assert all(b["status"] == "UNKNOWN" for b in result["blocks"])
    else:
        assert result["status"] in ("CBMC_PROVEN", "CBMC_FAILED", "UNKNOWN")


@pytest.mark.skipif(not _HAVE_CBMC, reason="cbmc не установлен")
def test_cbmc_verifies_fixture_blocks():
    prog = _prog()
    lift = lift_program(prog)
    result = run_cbmc_blocks(lift.sidecar, prog, timeout_s=60)
    assert result["status"] == "CBMC_PROVEN", result


# --- DREAD-3 ------------------------------------------------------------------------

@pytest.mark.skipif(not _HAVE_Z3, reason="z3 не установлен")
def test_dread3_mutation_kills_nonequivalent():
    prog = _prog()
    lift = lift_program(prog)
    report = dread3_mutation_check(lift.sidecar, prog)
    assert report["evaluated"] > 0
    assert report["unknown"] == 0
    assert report["killed"] >= 8
    # Выжившие — только SMT-эквивалентные мутанты (доказуемо не меняют блок).
    for survivor in report["survivors"]:
        assert "0x98" in survivor["original"] or "0x99" in survivor["mutated"] \
            or survivor["entry"] == "0x00B6"


# --- DREAD-2 -------------------------------------------------------------------------

@pytest.mark.skipif(not _HAVE_GPP, reason="хост-g++ не найден")
def test_dread2_pick_matches_executor():
    prog = _prog()
    lift = lift_program(prog)
    heur = build_heuristic_cpp(prog, f_cpu=F_CPU)
    report = dread2_function_differential(prog, heur.code, lift.statuses)
    assert report["candidate_compiled"] is True, report.get("reason")
    assert report["functions"]["0x00B6"]["verdict"] == "PASS"
    assert report["compared"] >= 10
    assert report["mismatches"] == []
    coverage = report["coverage"]["0x00B6"]
    assert coverage["visited"] >= 6


@pytest.mark.skipif(not _HAVE_GPP, reason="хост-g++ не найден")
def test_dread2_detects_wrong_candidate():
    prog = _prog()
    lift = lift_program(prog)
    heur = build_heuristic_cpp(prog, f_cpu=F_CPU)
    broken = heur.code.replace("return pgm_read_byte(&table[arg & 0x03]);",
                                "return pgm_read_byte(&table[(arg + 1) & 0x03]);")
    assert broken != heur.code
    report = dread2_function_differential(prog, broken, lift.statuses)
    assert report["functions"]["0x00B6"]["verdict"] == "FAIL"
    assert report["mismatches"]


# --- DREAD-1 + оркестрация --------------------------------------------------------------

def test_dread1_merged_keeps_provenance_and_compiles():
    prog = _prog()
    lift = lift_program(prog)
    heur = build_heuristic_cpp(prog, f_cpu=F_CPU)
    merged = build_merged(prog, heur, lift)
    assert merged["provenance"][0x00B6] == "strict_lift"
    assert merged["provenance"][0x0094] == "sem_transliteration"
    actions = {i["entry"]: i["action"] for i in merged["log"]}
    assert actions["0x00B6"] == "already_strict"
    # merged собирается хост-g++ со стабами (если компилятор есть)
    if _HAVE_GPP:
        from core.verification.dread import host_syntax_check
        ok, note = host_syntax_check(merged["code"])
        assert ok is True, note


@pytest.mark.skipif(not (_HAVE_Z3 and _HAVE_GPP), reason="нужны z3 и g++")
def test_run_dread_fixture_pass():
    prog = _prog()
    lift = lift_program(prog)
    heur = build_heuristic_cpp(prog, f_cpu=F_CPU)
    report = run_dread(prog, lift, heur)
    assert report["verdict"] == "PASS", report["dread2"]
    assert report["dread2"]["functions"]["0x00B6"]["verdict"] == "PASS"
    assert report["coverage_ratio"] >= 0.8
    assert report["dread3"]["unknown"] == 0


# --- Пайплайн: этап dread --------------------------------------------------------------

@pytest.mark.skipif(not (_HAVE_Z3 and _HAVE_GPP), reason="нужны z3 и g++")
def test_pipeline_dread_stage_and_artifacts(tmp_path):
    options = PipelineOptions(project_name="demo", board_id="uno_r3",
                              wrap_sketch_without_core=True)
    pipeline = ReconstructionPipeline(
        FIXTURE.read_text(encoding="utf-8"), mcu_type="atmega328p", f_cpu=F_CPU,
        project_dir=tmp_path, options=options)
    report = pipeline.run()
    stages = {s.stage: s for s in report.stages}
    assert stages["dread"].status == "ok"
    assert stages["dread"].verdict == "PASS"
    sketch_dir = tmp_path / "reconstructed_src"
    # внутренние тела DREAD файлом не пишутся; представление — готовый скетч
    assert not (sketch_dir / "merged.cpp").exists()
    assert (sketch_dir / "demo.ino").is_file()
    assert (sketch_dir / "dread_report.json").is_file()
    dread_json = json.loads((sketch_dir / "dread_report.json").read_text(encoding="utf-8"))
    assert dread_json["verdict"] == "PASS"
    assert report.dread["verdict"] == "PASS"
    data = json.loads((tmp_path / "artifacts.json").read_text(encoding="utf-8"))
    items = data.get("artifacts", data) if isinstance(data, dict) else data
    kinds = {item.get("kind") for item in items}
    assert KIND_DREAD_REPORT in kinds and KIND_SKETCH_READY in kinds
    assert "merged_cpp" not in kinds


def test_pipeline_dread_can_be_disabled(tmp_path):
    options = PipelineOptions(project_name="demo", board_id="uno_r3",
                              wrap_sketch_without_core=True, run_dread=False,
                              run_smt_blocks=False)
    pipeline = ReconstructionPipeline(
        FIXTURE.read_text(encoding="utf-8"), mcu_type="atmega328p", f_cpu=F_CPU,
        project_dir=tmp_path, options=options)
    report = pipeline.run()
    stages = {s.stage: s for s in report.stages}
    assert stages["dread"].status == "skipped"
    assert not (tmp_path / "reconstructed_src" / "merged.cpp").exists()
