"""Готовый скетч из merged-тел + метки SKETCH_READY/VERIFIED/NOT_READY."""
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
from core.artifacts import KIND_SKETCH_READY
from core.pipeline import PipelineOptions, ReconstructionPipeline
from core.verification.block_smt import check_blocks
from core.verification.dread import run_dread
from core.verification.sketch_ready import (
    LABEL_NOT_READY, LABEL_READY, _dread_block_reasons, _ensure_labels,
    _fmt_addr_list, _split_main, build_ready_sketch,
)

FIXTURE = Path(__file__).parent / "fixtures" / "ir_timer_table.asm"
F_CPU = 16_000_000


def test_dread_block_reasons_detail_gates():
    # шапка скетча называет конкретные блокирующие гейты, а не общую фразу
    assert _dread_block_reasons(None) == ["DREAD не запускался — VERIFIED недоступен"]
    rep = {
        "verdict": "NOT_VERIFIED",
        "coverage_ratio": 0.62,
        "thresholds": {"coverage": 0.8},
        "dread2": {"functions": {"0x1000": {"verdict": "PASS"},
                                 "0x2000": {"verdict": "UNKNOWN"}},
                   "skipped": {"0x3000": "вызывает другие функции (не листовая)",
                               "0x4000": "ширина возврата 4 вне пилота DREAD-2 (1/2)"}},
        "dread3": {"killed": 40, "evaluated": 55, "unknown": 7},
    }
    text = " ".join(_dread_block_reasons(rep))
    assert "DREAD=NOT_VERIFIED" in text
    assert "PASS=1" in text and "UNKNOWN=1" in text
    assert "мутанты убито 40/55" in text and "unknown 7" in text
    assert "coverage 0.62 < порога 0.8" in text
    assert "не листовые" in text and "ширина возврата" in text


def test_split_main_keeps_leading_label():
    # Метка сразу после объявлений — цель goto из того же тела; сплит не
    # должен её терять («label used but not defined» в setup()).
    decls, pre, loop = _split_main(
        "  uint8_t r24 = 0;\n"
        "  L_0x1818:\n"
        "  r24 = 1;\n"
        "  if (r24 == 0) goto L_0x1818;\n")
    assert "r24" in decls
    # Метка — якорь цикла (на неё есть goto), поэтому она уходит в
    # loop-часть, но не теряется, как раньше при пропуске ':'-строк.
    assert "L_0x1818:" in loop
    assert "goto L_0x1818;" in loop


def test_ensure_labels_stubs_missing_targets():
    out = _ensure_labels("  if (r24 == 0) goto L_0x9999;\n")
    assert "goto L_0x9999;" in out
    assert "L_0x9999: ;" in out
    # Уже определённая метка не дублируется.
    body = "  L_0x9999:\n  if (r24 == 0) goto L_0x9999;\n"
    assert _ensure_labels(body) == body


def test_fmt_addr_list_truncates_long_lists():
    # шапка скетча не должна перечислять все 90 непроверенных функций
    text = _fmt_addr_list([0x1000 + i * 4 for i in range(90)])
    assert "0x1000" in text
    assert "и ещё 82" in text
    assert text.count("0x") == 8
    assert _fmt_addr_list([0x006C, 0x0094]) == "0x006C, 0x0094"
_HAVE_GPP = shutil.which("g++") is not None
needs_z3_gpp = pytest.mark.skipif(not (_HAVE_Z3 and _HAVE_GPP),
                                  reason="нужны z3 и хост-g++")


def _prog():
    return build_ir_program(FIXTURE.read_text(encoding="utf-8"),
                            mcu_type="atmega328p", f_cpu=F_CPU)


def _fixture_sketch():
    prog = _prog()
    lift = lift_program(prog, semantic=False)
    heur = build_heuristic_cpp(prog, f_cpu=F_CPU)
    dread = run_dread(prog, lift, heur)
    smt = check_blocks(lift.sidecar, program=prog, timeout_ms=2000, run_cbmc=False)
    return prog, build_ready_sketch(prog, dread["merged_code"], dread["provenance"],
                                    dread, smt.as_dict()["blocks"],
                                    classification=heur.classification)


@needs_z3_gpp
def test_ready_sketch_from_merged_bodies():
    _prog_obj, sk = _fixture_sketch()
    assert sk["label"] == LABEL_READY
    assert sk["host_syntax"] is True
    code = sk["code"]
    # метка — первой значимой строкой шапки
    assert code.splitlines()[0].startswith(f"// {LABEL_READY}:")
    # setup = reset + pre-loop init main (SFR + sei), loop = бесконечный цикл main
    assert "void setup(void)" in code
    assert "void loop(void)" in code
    assert "OCR2A" in code.split("void setup(void)")[1].split("void loop(void)")[0]
    assert "for (;;)" in code.split("void loop(void)")[1]
    assert "PORTB" in code.split("void loop(void)")[1]
    # seed-строки setup()/loop() (r24 = arg; из merged-трека) срезаны:
    # void setup/loop не имеют параметров — с сидами не компилируются («222»)
    _setup_seg = code.split("void setup(void)")[1].split("void loop(void)")[0]
    _loop_seg = code.split("void loop(void)")[1]
    assert "r24 = arg;" not in _setup_seg and "r24 = arg;" not in _loop_seg
    # ISR завёрнут в ISR(...) по вектору IR, тело без seed-строк in_r*
    assert "ISR(TIMER2_COMPA_vect)" in code
    assert "r24 = in_r24;" not in code.split("ISR(TIMER2_COMPA_vect)")[1]
    # хвостовой вызов main из reset не должен жить внутри setup
    assert "(void)fn_0x00C4();" not in code.split("void setup(void)")[1]
    # честная неполнота: ISR транслитерации не закрыт SMT/DREAD-2;
    # reset в пользовательский код не входит (CRT) и в списке отсутствует
    assert sk["verified_functions"] == ["0x00B6", "0x00C4"]
    assert sk["unverified_functions"] == ["0x0094"]
    assert sk["user_code"]["user_functions"] == 3
    assert any("бюджет flash/SRAM" in n for n in sk["notes"])


@needs_z3_gpp
def test_ready_sketch_not_ready_on_todo():
    prog = _prog()
    lift = lift_program(prog, semantic=False)
    heur = build_heuristic_cpp(prog, f_cpu=F_CPU)
    dread = run_dread(prog, lift, heur)
    broken = dread["merged_code"].replace("return pgm_read_byte",
                                          "/* TODO(native) */ return pgm_read_byte")
    sk = build_ready_sketch(prog, broken, dread["provenance"], dread,
                            check_host=False, classification=heur.classification)
    assert sk["label"] == LABEL_NOT_READY
    assert any("TODO(native)" in r for r in sk["reasons"])
    # NOT_READY не опустошает скетч: код собран best-effort, метка честная
    assert "void setup(void)" in sk["code"]
    assert "void loop(void)" in sk["code"]


@needs_z3_gpp
def test_ready_sketch_not_ready_on_syntax_error():
    prog = _prog()
    lift = lift_program(prog, semantic=False)
    heur = build_heuristic_cpp(prog, f_cpu=F_CPU)
    dread = run_dread(prog, lift, heur)
    broken = dread["merged_code"].replace(
        "return pgm_read_byte(&table[arg & 0x03]);",
        "return pgm_read_byte(&table[arg & 0x03])")
    assert broken != dread["merged_code"]
    sk = build_ready_sketch(prog, broken, dread["provenance"], dread,
                            classification=heur.classification)
    assert sk["label"] == LABEL_NOT_READY
    assert any("хост-сборка" in r for r in sk["reasons"])


@needs_z3_gpp
def test_pipeline_sketch_ready_stage_and_artifact(tmp_path):
    options = PipelineOptions(project_name="demo", board_id="uno_r3",
                              wrap_sketch_without_core=True)
    pipeline = ReconstructionPipeline(
        FIXTURE.read_text(encoding="utf-8"), mcu_type="atmega328p", f_cpu=F_CPU,
        project_dir=tmp_path, options=options)
    report = pipeline.run()
    assert report.sketch["label"] == LABEL_READY
    stages = {s.stage: s for s in report.stages}
    assert stages["sketch_ready"].status == "ok"
    kinds = {a.kind for a in pipeline.registry.artifacts.values()}
    assert KIND_SKETCH_READY in kinds
    sketch_file = tmp_path / "reconstructed_src" / "ready_sketch.cpp"
    assert sketch_file.is_file()
    assert sketch_file.read_text(encoding="utf-8").splitlines()[0].startswith(
        f"// {LABEL_READY}:")
    # главный .ino каталога — готовый скетч, а не evidence-заглушка
    ino_file = tmp_path / "reconstructed_src" / "demo.ino"
    assert ino_file.is_file()
    ino_text = ino_file.read_text(encoding="utf-8")
    assert ino_text.splitlines()[0].startswith(f"// {LABEL_READY}:")
    assert "void loop(void)" in ino_text
    assert "PARTIAL_SKETCH" not in ino_text


@needs_z3_gpp
def test_pipeline_ready_sketch_can_be_disabled(tmp_path):
    options = PipelineOptions(project_name="demo", board_id="uno_r3",
                              wrap_sketch_without_core=True, make_ready_sketch=False)
    pipeline = ReconstructionPipeline(
        FIXTURE.read_text(encoding="utf-8"), mcu_type="atmega328p", f_cpu=F_CPU,
        project_dir=tmp_path, options=options)
    report = pipeline.run()
    stages = {s.stage: s.status for s in report.stages}
    assert stages["sketch_ready"] == "skipped"
    kinds = {a.kind for a in pipeline.registry.artifacts.values()}
    assert KIND_SKETCH_READY not in kinds
