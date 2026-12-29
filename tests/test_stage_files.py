# tests/test_stage_files.py
"""Каноническая карта «стадия конвейера → файл в папке проекта».

Эти пути используют кнопки перегенерации стадий в GUI; имена внутри
каталога скетча обязаны совпадать с файлами ReconstructionPipeline,
иначе ручная перегенерация плодила бы дубли под другими именами.
"""
from core.artifacts import STAGES, stage_relpath


def test_stage_paths_match_pipeline_filenames():
    sketch = "reconstructed_src"
    assert stage_relpath("asm", "demo") == "disasm/firmware.asm"
    assert stage_relpath("asm_skeleton", "demo") == f"{sketch}/asm_skeleton.asm"
    assert stage_relpath("ir_skeleton", "demo") == f"{sketch}/ir_skeleton.txt"
    assert stage_relpath("sketch", "demo") == f"{sketch}/demo.ino"
    assert stage_relpath("pseudo_c", "demo") == f"{sketch}/pseudo.c"
    assert stage_relpath("native", "demo") == f"{sketch}/native.cpp"
    # прежние стадии треков отменены вместе с представлениями-ими же именами
    for old in ("cpp_strict", "cpp_heuristic", "merged_cpp", "c_skeleton"):
        assert stage_relpath(old, "demo") is None


def test_all_stages_have_paths_and_unknown_is_none():
    for stage in STAGES:
        path = stage_relpath(stage, "demo")
        assert path and "\\" not in path, stage
    assert stage_relpath("nope", "demo") is None


def test_default_project_name_is_sketch():
    assert stage_relpath("native") == "reconstructed_src/native.cpp"
    assert stage_relpath("sketch") == "reconstructed_src/sketch.ino"
