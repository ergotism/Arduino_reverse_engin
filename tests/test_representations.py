# tests/test_representations.py
"""Архитектура представлений объекта (docs/POLICY.md, ревизия 3).

Проверяется: ровно три представления с каноническими файлами; варианты
A (детерминированный) и B (недетерминированный кандидат стороннего
инструмента/LLM) именуются и нормализуются; legacy-имена прежних треков
читаются в ближайшее представление, но сборка/генерация их не порождает;
GUI и конвейер не содержат страниц, кнопок и записей файлов треков.
"""
from pathlib import Path

from core.artifacts import STAGES, stage_relpath
from core.representations import (
    MODE_A,
    MODE_B,
    REP_NATIVE,
    REP_PSEUDO_C,
    REP_SKETCH,
    REPRESENTATIONS,
    candidate_variant_name,
    compilable_representations,
    is_compilable_representation,
    normalize_representation,
    parse_candidate_variant,
    representation_filename,
)
from core.variant_build import discover_variants

ROOT = Path(__file__).resolve().parent.parent


def test_exactly_three_representations_with_canonical_files():
    assert REPRESENTATIONS == ("pseudo_c", "sketch", "native")
    assert representation_filename(REP_PSEUDO_C, "demo") == "pseudo.c"
    assert representation_filename(REP_SKETCH, "demo") == "demo.ino"
    assert representation_filename(REP_NATIVE, "demo") == "native.cpp"
    # pseudo-C не собирается; sketch и native обязаны собираться в HEX
    assert not is_compilable_representation(REP_PSEUDO_C)
    assert compilable_representations() == (REP_SKETCH, REP_NATIVE)


def test_stages_are_representations_only():
    assert "pseudo_c" in STAGES and "native" in STAGES and "sketch" in STAGES
    for old in ("cpp_strict", "cpp_heuristic", "merged_cpp", "c_skeleton"):
        assert old not in STAGES
        assert stage_relpath(old, "demo") is None


def test_candidate_variant_names_and_normalization():
    assert candidate_variant_name(REP_NATIVE, MODE_B, "rizin") == "native_b_rizin"
    assert candidate_variant_name(REP_SKETCH, MODE_B, "LLM ") == "sketch_b_llm"
    assert candidate_variant_name(REP_PSEUDO_C, MODE_A) == "pseudo_c_a"
    assert parse_candidate_variant("native_b_rizin") == (REP_NATIVE, MODE_B, "rizin")
    assert parse_candidate_variant("sketch_b_llm") == (REP_SKETCH, MODE_B, "llm")
    for name in ("native_b_rizin", "sketch_b_llm", "pseudo_c_b_ghidra"):
        rep, mode, _src = parse_candidate_variant(name)
        assert mode == MODE_B
        assert normalize_representation(name) == rep


def test_legacy_variant_names_normalize_to_representations():
    # старые проекты/диагностики читаются, но новых имён не порождают
    assert normalize_representation("strict") == REP_NATIVE
    assert normalize_representation("cpp_heuristic") == REP_NATIVE
    assert normalize_representation("merged") == REP_SKETCH
    assert normalize_representation("merged_cpp") == REP_SKETCH
    assert normalize_representation("c_skeleton") == REP_NATIVE
    assert normalize_representation("pseudo") == REP_PSEUDO_C
    assert normalize_representation("cpp") == REP_NATIVE
    assert normalize_representation("no-such-variant") is None
    assert normalize_representation("") is None


def test_discover_variants_only_representations(tmp_path):
    sketch = tmp_path / "reconstructed_src"
    sketch.mkdir()
    (sketch / "demo.ino").write_text("void setup() {}\n", encoding="utf-8")
    (sketch / "native.cpp").write_text("int main() {}\n", encoding="utf-8")
    (sketch / "pseudo.c").write_text("// pseudo\n", encoding="utf-8")
    # legacy-файлы старого проекта присутствуют, но представлениями не являются
    (sketch / "strict.cpp").write_text("// legacy\n", encoding="utf-8")
    (sketch / "merged.cpp").write_text("// legacy\n", encoding="utf-8")
    names = {v.name for v in discover_variants(sketch)}
    assert names == {REP_SKETCH, REP_NATIVE}


def test_gui_and_pipeline_have_no_track_representations():
    ir_tabs = (ROOT / "gui" / "ir_tabs_mixin.py").read_text(encoding="utf-8")
    main_window = (ROOT / "gui" / "main_window.py").read_text(encoding="utf-8")
    worker_results = (ROOT / "gui" / "worker_results.py").read_text(encoding="utf-8")
    pipeline = (ROOT / "core" / "pipeline.py").read_text(encoding="utf-8")
    for text in (ir_tabs, main_window, worker_results):
        for gone in ("cpp_strict_editor", "cpp_heuristic_editor",
                     "merged_cpp_editor", "c_skeleton_editor",
                     "action_show_strict_track", "action_show_heuristic_track",
                     "action_show_merged_track", "action_show_c_skeleton_track"):
            assert gone not in text, gone
    # три представления как пользовательские действия на месте
    assert "action_show_sketch_representation" in ir_tabs
    assert "action_show_native_representation" in ir_tabs
    assert "action_show_pseudo_c_track" in ir_tabs
    assert "act_t_sketch_rep" in main_window and "act_t_native_rep" in main_window
    # конвейер не пишет файлы прежних треков
    for gone in ('/ "strict.cpp"', '/ "heuristic.cpp"', '/ "merged.cpp"',
                 '/ "c_skeleton.c"', '/ "ready_sketch.cpp"'):
        assert gone not in pipeline, gone
