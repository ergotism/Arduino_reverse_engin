"""Режимы конвейера (strict/heuristic/parallel), эвристический трек,
SMT-эквивалентность блоков + регрессии флага C в строгом лифтере.

SMT-тесты пропускаются без z3 (опциональная зависимость): статус обязан
быть UNKNOWN, никогда ложный PASS.
"""
from pathlib import Path
from types import SimpleNamespace

import pytest

try:
    import z3  # noqa: F401
    _HAVE_Z3 = True
except Exception:
    _HAVE_Z3 = False

from core.analysis.avr_semantics import execute_alu
from core.analysis.heuristic_cpp import build_heuristic_cpp
from core.analysis.ir_native_cpp import STATUS_OK, lift_program
from core.analysis.ir_program import build_ir_program
from core.analysis.pseudo_c import PSEUDO_MARKER, build_pseudo_c
from core.artifacts import (
    KIND_PSEUDO_C, KIND_SKETCH_NATIVE, KIND_SMT_REPORT,
)
from core.pipeline import PipelineOptions, ReconstructionPipeline
from core.verification.block_smt import _asm_step, check_blocks, smt_available

FIXTURE = Path(__file__).parent / "fixtures" / "ir_timer_table.asm"
F_CPU = 16_000_000


def _prog():
    return build_ir_program(FIXTURE.read_text(encoding="utf-8"),
                            mcu_type="atmega328p", f_cpu=F_CPU)


def _stub(specs, mcu="atmega328p"):
    records, functions = {}, {}
    for entry, seq in specs:
        addresses = []
        for i, (mnemonic, operands) in enumerate(seq):
            addr = entry + 2 * i
            addresses.append(addr)
            records[addr] = {"address": f"0x{addr:04X}", "mnemonic": mnemonic,
                             "operands": operands, "size_bytes": 2, "successors": []}
        functions[entry] = SimpleNamespace(
            entry=entry, name=f"sub_{entry:04X}", addresses=addresses,
            is_reset=False, is_isr=False, callees=set(), callers=set(),
            indirect={}, tail_calls={})
    return SimpleNamespace(mcu_type=mcu, f_cpu=F_CPU, reset_address=0,
                           functions=functions, vectors=[], records=records,
                           flash={}, problems=[], indirect_targets={})


# --- S3 сайдкар и регрессия C --------------------------------------------------

def test_sidecar_captured_from_lifter():
    lift = lift_program(_prog())
    assert lift.sidecar, "сайдкар пуст: SMT проверять нечего"
    pick = lift.sidecar[0x00B6]
    mnemonics = [r["mnemonic"] for r in pick]
    assert "lpm" in mnemonics  # таблица через pgm_read_byte
    assert "pgm_read_byte" in lift.code
    addresses = [r["address"] for r in pick]
    assert addresses == sorted(addresses)


def test_lifter_logic_ops_do_not_clobber_carry():
    # Регрессия: andi писал _C = 0 (неверно по ISA) и ломал цепочку adc.
    prog = _stub([(0x0100, [
        ("ldi", ["r24", "0xFF"]), ("ldi", ["r22", "0x01"]), ("add", ["r24", "r22"]),
        ("andi", ["r24", "0x0F"]), ("adc", ["r25", "r1"]), ("ret", []),
    ])])
    result = lift_program(prog)
    status = {s["entry"]: s for s in result.statuses}["0x0100"]
    assert status["status"] == STATUS_OK
    assert "_C = 0x00;" not in result.code
    assert "v_0x0108_r25 = (uint8_t)(in_r25 + in_r1 + v_0x0104_C);" in result.code


def test_lifter_com_sets_carry():
    prog = _stub([(0x0100, [
        ("ldi", ["r24", "0x55"]), ("com", ["r24"]),
        ("adc", ["r25", "r1"]), ("ret", []),
    ])])
    result = lift_program(prog)
    status = {s["entry"]: s for s in result.statuses}["0x0100"]
    assert status["status"] == STATUS_OK
    assert "_C = 1;" in result.code


# --- S2 эвристика / псевдо-C ----------------------------------------------------

def test_heuristic_track_complete_with_guesses():
    prog = _prog()
    heur = build_heuristic_cpp(prog, f_cpu=F_CPU)
    assert not heur.has_todo(), "TODO(native) остались в эвристическом треке"
    assert heur.provenance[0x00B6] == "strict_lift"   # pick доказан строго
    assert heur.provenance[0x00C4] == "strict_lift"   # main доказан строго
    assert heur.provenance[0x0094] == "sem_transliteration"  # ISR — догадка
    techniques = {g.technique for g in heur.guesses}
    assert "sem_transliteration" in techniques
    assert "sem_isr_plain" in techniques
    for guess in heur.guesses:
        data = guess.as_dict()
        assert data["address"].startswith("0x")
        assert data["confidence"] in ("high", "medium", "low")
        assert 0.0 <= data["score"] <= 1.0


def test_pseudo_c_marks_statuses():
    prog = _prog()
    lift = lift_program(prog)
    pseudo = build_pseudo_c(prog, lift)
    assert PSEUDO_MARKER in pseudo
    assert "strict_lift ✓" in pseudo
    assert "sem_transliteration ?" in pseudo
    # тела — читаемый C-подобный псевдокод, а не листинг ассемблера
    assert "ISR(TIMER2_COMPA_vect)" in pseudo
    assert "ticks" in pseudo
    assert "pgm_read_byte(&table[arg & 0x03])" in pseudo
    assert "push r1" not in pseudo
    # флаговой бухгалтерии транслитерации в читаемом виде не остаётся
    assert "_C =" not in pseudo
    assert "_Z =" not in pseudo
    assert "__sem_stack" not in pseudo


# --- S3 SMT ----------------------------------------------------------------------

@pytest.mark.skipif(not _HAVE_Z3, reason="z3 не установлен: SMT обязан быть UNKNOWN")
def test_smt_fixture_blocks_proven_no_refuted():
    prog = _prog()
    lift = lift_program(prog)
    report = check_blocks(lift.sidecar, program=prog)
    assert report.z3_available
    assert report.counts["SMT_REFUTED"] == 0, report.as_dict()
    assert report.counts["SMT_PROVEN"] >= 5
    proven = [b for b in report.blocks if b.instructions[:1] == ["andi r24 0x03"]]
    assert proven and proven[0].outputs_checked


def _rec(address, mnemonic, operands, cpp):
    return {"address": address, "mnemonic": mnemonic, "operands": operands, "cpp": cpp}


@pytest.mark.skipif(not _HAVE_Z3, reason="z3 не установлен")
def test_smt_refutes_wrong_candidate_with_counterexample():
    sidecar = {0x0100: [_rec(0x0100, "add", ["r24", "r22"],
                             ["v_0x0100_r24 = (uint8_t)(in_r24 + in_r22 + 1);"])]}
    report = check_blocks(sidecar)
    assert len(report.blocks) == 1
    block = report.blocks[0]
    assert block.status == "SMT_REFUTED"
    assert set(block.counterexample) == {"r22", "r24"}
    # Контрпример конкретен: кандидат = ASM+1 по модулю 256 всегда.
    r24, r22 = block.counterexample["r24"], block.counterexample["r22"]
    assert ((r24 + r22 + 1) & 0xFF) != ((r24 + r22) & 0xFF)


@pytest.mark.skipif(not _HAVE_Z3, reason="z3 не установлен")
def test_smt_proves_correct_candidate_including_carry():
    sidecar = {0x0100: [_rec(0x0100, "add", ["r24", "r22"], [
        "v_0x0100_r24 = (uint8_t)(in_r24 + in_r22);",
        "v_0x0100_C = (uint8_t)(((uint16_t)in_r24 + in_r22) > 0xFF);",
    ])]}
    block = check_blocks(sidecar).blocks[0]
    assert block.status == "SMT_PROVEN"
    assert block.outputs_checked == ["r24", "C"]


@pytest.mark.skipif(not _HAVE_Z3, reason="z3 не установлен")
def test_smt_refutes_clobbered_carry_after_logic():
    # Кандидат «and сбрасывает C» неверен ISA: adc обязан видеть входной C.
    sidecar = {0x0100: [
        _rec(0x0100, "and", ["r24", "r22"], [
            "v_0x0100_r24 = (uint8_t)(in_r24 & in_r22);",
            "v_0x0100_C = 0x00;",
        ]),
        _rec(0x0102, "adc", ["r25", "r23"], [
            "v_0x0102_r25 = (uint8_t)(in_r25 + in_r23 + v_0x0100_C);",
            "v_0x0102_C = (uint8_t)(((uint16_t)in_r25 + in_r23 + v_0x0100_C) > 0xFF);",
        ]),
    ]}
    block = check_blocks(sidecar).blocks[0]
    assert block.status == "SMT_REFUTED"
    assert block.counterexample.get("C") == 1


@pytest.mark.skipif(not _HAVE_Z3, reason="z3 не установлен")
def test_smt_asm_encoding_matches_avr_semantics():
    # Антициркулярность: Z3-сторона верификатора обязана совпадать с
    # независимым исполнителем avr_semantics на конкретныx входах.
    cases = [(0x00, 0x00), (0xFF, 0x01), (0x7F, 0x01), (0x80, 0xFF), (0x35, 0xC9)]
    for mn in ("add", "adc", "sub", "sbc", "and", "or", "eor"):
        for rd, rr in cases:
            for cin in (0, 1):
                regs = {24: z3.BitVecVal(rd, 8), 22: z3.BitVecVal(rr, 8)}
                updates, carry = _asm_step(mn, ["r24", "r22"], regs,
                                           z3.BitVecVal(cin, 8), z3)
                got = z3.simplify(updates[24]).as_long()
                got_c = z3.simplify(carry).as_long()
                ref = execute_alu(mn, rd, rr, carry_in=cin)
                assert got == ref.value & 0xFF, (mn, rd, rr, cin)
                if "C" in ref.flags_written:
                    assert got_c == ref.flags["C"], (mn, rd, rr, cin)
    for mn in ("inc", "dec", "com"):
        for rd in (0x00, 0x7F, 0x80, 0xFF):
            regs = {24: z3.BitVecVal(rd, 8)}
            updates, _carry = _asm_step(mn, ["r24"], regs, z3.BitVecVal(1, 8), z3)
            got = z3.simplify(updates[24]).as_long()
            ref = execute_alu(mn, rd)
            assert got == ref.value & 0xFF, (mn, rd)


def test_smt_unavailable_is_unknown_never_pass():
    # Без z3-solи проверки обязаны деградировать в UNKNOWN.
    report = check_blocks({0x0100: [_rec(0x0100, "add", ["r24", "r22"],
                                         ["v_0x0100_r24 = (uint8_t)(in_r24 + in_r22);"])]})
    if not report.cbmc.get("available"):
        assert report.cbmc["status"] == "UNKNOWN"
        assert report.cbmc["harnesses"] >= 1  # харнесс сгенерирован офлайн
    if not smt_available():
        assert report.blocks and all(b.status == "UNKNOWN" for b in report.blocks)


def test_heuristic_s2_named_objects_and_isr_fold():
    heur = build_heuristic_cpp(_prog(), f_cpu=F_CPU)
    code = heur.code
    # SRAM-счётчик ISR назван ticks и coalesced в uint16_t.
    assert "static uint16_t ticks;" in code
    assert "__sram_0x0100" not in code
    assert "0x0100" not in code  # сырые указатели транслитерации тоже заменены
    assert "(uint8_t)ticks" in code
    # PROGMEM-таблица pick свёрнута в именованный массив.
    assert "static const uint8_t table[] PROGMEM = {0x01, 0x02, 0x04, 0x08};" in code
    assert "pgm_read_byte(&table[arg & 0x03])" in code
    # декомпиляторная чистка: load/modify/store счётчика свёрнут в инкремент
    assert "++ticks;" in code
    # ISR-кадр транслитерации свёрнут, sem-стек не используется.
    assert "__sem_stack[__sem_sp++]" not in code
    assert "__sem_stack[--__sem_sp]" not in code
    assert "isr_frame_fold" in code
    techniques = {g.technique for g in heur.guesses}
    assert {"progmem_table", "sram_counter", "isr_frame_fold"} <= techniques
    refs = heur.sram_refs
    assert refs[0x0100]["name"] == "ticks" and refs[0x0101]["part"] == "high"


def test_heuristic_no_duplicate_prototypes():
    code = build_heuristic_cpp(_prog(), f_cpu=F_CPU).code
    proto = [ln for ln in code.splitlines() if "fn_0x0094" in ln and ln.rstrip().endswith(";")]
    assert len(proto) == 1, proto


# --- S1-rev пайплайн-режимы -------------------------------------------------------

def _run_pipeline(tmp_path, **kwargs):
    options = PipelineOptions(project_name="demo", board_id="uno_r3",
                              wrap_sketch_without_core=True, **kwargs)
    pipeline = ReconstructionPipeline(
        FIXTURE.read_text(encoding="utf-8"), mcu_type="atmega328p", f_cpu=F_CPU,
        project_dir=tmp_path, options=options)
    return pipeline.run()


def _sketch_dir(tmp_path):
    return tmp_path / "reconstructed_src"


def test_pipeline_mode_strict_only(tmp_path):
    report = _run_pipeline(tmp_path, mode="strict", run_smt_blocks=False)
    sketch_dir = _sketch_dir(tmp_path)
    # представления новой архитектуры: pseudo-C и native; файлов треков нет
    assert (sketch_dir / "pseudo.c").is_file()
    assert (sketch_dir / "native.cpp").is_file()
    assert not (sketch_dir / "strict.cpp").exists()
    assert not (sketch_dir / "heuristic.cpp").exists()
    assert report.mode == "strict"
    assert report.dual_track["strict_statuses"].get("fallback_ir", 0) >= 2
    stages = {s.stage: s for s in report.stages}
    assert stages["representations"].status == "ok"
    assert stages["smt_blocks"].status == "skipped"
    kinds = {a.kind for a in pipeline_registry_kinds(tmp_path)}
    assert KIND_PSEUDO_C in kinds and KIND_SKETCH_NATIVE in kinds


def test_pipeline_mode_heuristic_only(tmp_path):
    report = _run_pipeline(tmp_path, mode="heuristic", run_smt_blocks=False)
    sketch_dir = _sketch_dir(tmp_path)
    # внутренний движок B-источника файлом больше не пишется
    assert not (sketch_dir / "heuristic.cpp").exists()
    assert not (sketch_dir / "strict.cpp").exists()
    heur = report.dual_track["heuristic"]
    assert heur["guesses"] and heur["todo_free"] is True
    kinds = {a.kind for a in pipeline_registry_kinds(tmp_path)}
    assert KIND_PSEUDO_C not in kinds  # без строгого движка pseudo-C не строится


def test_pipeline_mode_parallel_default(tmp_path):
    report = _run_pipeline(tmp_path, run_smt_blocks=False)
    sketch_dir = _sketch_dir(tmp_path)
    for name in ("pseudo.c", "native.cpp", "demo.ino"):
        assert (sketch_dir / name).is_file(), name
    for name in ("strict.cpp", "heuristic.cpp", "merged.cpp", "c_skeleton.c",
                 "ready_sketch.cpp"):
        assert not (sketch_dir / name).exists(), name
    assert report.mode == "parallel"


@pytest.mark.skipif(not _HAVE_Z3, reason="z3 не установлен")
def test_pipeline_smt_report_file(tmp_path):
    report = _run_pipeline(tmp_path, mode="parallel")
    sketch_dir = _sketch_dir(tmp_path)
    assert (sketch_dir / "smt_report.json").is_file()
    assert report.smt["counts"]["SMT_REFUTED"] == 0
    assert report.smt["counts"]["SMT_PROVEN"] >= 5
    kinds = {a.kind for a in pipeline_registry_kinds(tmp_path)}
    assert KIND_SMT_REPORT in kinds


def pipeline_registry_kinds(tmp_path):
    import json
    data = json.loads((tmp_path / "artifacts.json").read_text(encoding="utf-8"))
    items = data.get("artifacts", data) if isinstance(data, dict) else data
    return [SimpleNamespace(kind=item.get("kind", "")) for item in items]
