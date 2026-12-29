# core/pipeline.py
"""Последовательный конвейер реконструкции.

Один вызов проходит этапы в фиксированном порядке и пишет отчёт, где у
каждого этапа свой вердикт, а не один общий «успех»:

    ir_build → pin_analysis → evidence → generate → build_sketch → verify

Fail-closed дисциплина:
- ошибка разбора IR останавливает конвейер (дальше честно нечего делать);
- отсутствие arduino-cli/ядра — `NOT_VERIFIED` с подсказкой доктора, а не
  выдуманный HEX;
- без явного SimulIDE-верификатора этап `verify` — `NOT_VERIFIED`:
  совпадение выбранных каналов не доказывается тем, что файлы существуют;
- каждый артефакт этапа регистрируется в `ArtifactRegistry`, поэтому
  правка ASM/скетча позже сделает зависимые вердикты `STALE`.

Qt-независимый: один и тот же конвейер гоняют GUI и headless
`tools/reconstruct.py`.
"""
from __future__ import annotations

import json
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Mapping, Optional

from core.analysis.arduino_emitter import emit_sketch
from core.analysis.arduino_evidence import EvidenceBundle, build_evidence
from core.analysis.c_skeleton import build_c_skeleton
from core.analysis.heuristic_cpp import build_heuristic_cpp
from core.analysis.ir_listing import render_ir_listing
from core.analysis.ir_native_cpp import lift_program
from core.analysis.ir_program import IRProgram, build_ir_program
from core.analysis.pin_usage import PinReport, analyze_pins
from core.analysis.pseudo_c import build_pseudo_c
from core.analysis.readable_cpp import readable_cpp_code
from core.analysis.user_code import classify_program, filter_lifted_code
from core.address_map import build_address_map
from core.artifacts import (
    ArtifactRegistry, KIND_ADDRESS_MAP, KIND_C_SKELETON, KIND_CODE_MAP,
    KIND_CPP_HEURISTIC, KIND_CPP_STRICT,
    KIND_DREAD_REPORT, KIND_EVIDENCE, KIND_IR, KIND_MERGED_CPP,
    KIND_PSEUDO_C, KIND_SKETCH, KIND_SKETCH_READY, KIND_SMT_REPORT,
    KIND_SKETCH_NATIVE, KIND_REPORT, KIND_ARDUINO_HEX,
    VERDICT_BUILD_OK, VERDICT_FAIL, VERDICT_NOT_VERIFIED, VERDICT_PASS,
    sha256_file, sha256_text,
)
from core.project_manager import migrate_legacy_sketch_dirs
from core.verification.block_smt import check_blocks
from core.verification.dread import run_dread
from core.verification.sketch_ready import LABEL_NOT_READY, LABEL_VERIFIED, build_ready_sketch

PIPELINE_GENERATOR = "reconstruction_pipeline"
PIPELINE_GENERATOR_VERSION = "1"


def _readable(text: str) -> str:
    """Читаемая презентация C++-текста на границе записи файла.

    Движки (strict/heuristic/merged) остаются сырыми для SMT/DREAD;
    в файлы проекта пишется readable-версия (SSA свёрнуты, флаги —
    словами, прототипы/вызовы и include выровнены). Слой идемпотентен
    и при ошибке возвращает исходник: презентация не ломает конвейер.
    """
    try:
        return readable_cpp_code(text)
    except Exception:
        return text

STAGE_OK = "ok"
STAGE_FAILED = "failed"
STAGE_NOT_VERIFIED = "not_verified"
STAGE_SKIPPED = "skipped"


@dataclass
class StageResult:
    stage: str
    status: str
    verdict: str = VERDICT_NOT_VERIFIED
    detail: str = ""
    artifact_id: str = ""
    duration_s: float = 0.0

    def to_dict(self) -> dict[str, Any]:
        return {"stage": self.stage, "status": self.status, "verdict": self.verdict,
                "detail": self.detail, "artifact_id": self.artifact_id,
                "duration_s": round(self.duration_s, 4)}


@dataclass
class PipelineOptions:
    project_name: str = "sketch"
    board_id: str = ""
    fqbn: str = ""
    # Один продуктовый путь (аудит docs/AUDIT_RECONSTRUCTION.md, шаг S1):
    # единственный C++ — native.cpp рядом со скетчем (arduino_emitter +
    # ir_native_cpp) плюс двухтрековый parallel-вывод плана v2.
    generate_sketch: bool = True
    # Режимы двух треков — strict | heuristic | parallel
    # (по умолчанию parallel).
    # strict — только доказанный лифтинг; heuristic — только полная
    # эвристическая программа; parallel — оба артефакта рядом.
    mode: str = "parallel"
    generate_pseudo_c: bool = True
    run_smt_blocks: bool = True
    smt_timeout_ms: int = 5000
    # DREAD (лестница замен + хост-дифференциал + мутации SMT).
    run_dread: bool = True
    dread_coverage_threshold: float = 0.8
    dread_max_mutants: int = 200
    # Готовый скетч из merged-тел с меткой SKETCH_READY/VERIFIED.
    make_ready_sketch: bool = True
    # Карта адресов: функция оригинала -> треки/вердикты слоёв (address_map.json).
    run_address_map: bool = True
    # Только пользовательский скетч: тела ядра Arduino/библиотек/загрузчика
    # исключаются из C++-треков и скетча (остаются в ASM/IR и в code_map).
    user_only: bool = True
    wrap_sketch_without_core: bool = False
    build_sketch: bool = False
    original_sha256: str = ""
    signature_matches: list[Any] = field(default_factory=list)
    trusted_function_names: Mapping[int, str] | None = None
    # Callable(original_hex, candidate_hex, evidence) -> dict с verdict/detail.
    simulide_verifier: Optional[Callable[..., dict[str, Any]]] = None
    original_hex: str | Path | None = None


@dataclass
class PipelineReport:
    stages: list[StageResult] = field(default_factory=list)
    verdict: str = VERDICT_NOT_VERIFIED
    evidence: Optional[dict[str, Any]] = None
    sketch_status: str = ""
    mode: str = ""
    dual_track: dict[str, Any] = field(default_factory=dict)
    smt: dict[str, Any] = field(default_factory=dict)
    dread: dict[str, Any] = field(default_factory=dict)
    sketch: dict[str, Any] = field(default_factory=dict)
    address_map: dict[str, Any] = field(default_factory=dict)
    sketch_dir: str = ""
    hex_path: str = ""
    summary: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "generator": PIPELINE_GENERATOR,
            "generator_version": PIPELINE_GENERATOR_VERSION,
            "verdict": self.verdict,
            "stages": [stage.to_dict() for stage in self.stages],
            "evidence": self.evidence,
            "sketch_status": self.sketch_status,
            "mode": self.mode,
            "dual_track": self.dual_track,
            "smt": self.smt,
            "dread": self.dread,
            "sketch": self.sketch,
            "address_map": self.address_map,
            "sketch_dir": self.sketch_dir,
            "hex_path": self.hex_path,
        }

    def render_text(self) -> str:
        lines = [f"Конвейер реконструкции: общий вердикт {self.verdict}"]
        for stage in self.stages:
            lines.append(f"  [{stage.status}] {stage.stage}: {stage.verdict} — {stage.detail}".rstrip(" —"))
        if self.summary:
            lines.append(self.summary)
        return "\n".join(lines) + "\n"


class ReconstructionPipeline:
    """Последовательные этапы от ASM до проверяемого кандидата."""

    def __init__(
        self,
        raw_asm: str,
        *,
        mcu_type: str,
        f_cpu: int,
        project_dir: str | Path | None = None,
        registry: ArtifactRegistry | None = None,
        arduino_compiler: Any = None,
        options: PipelineOptions | None = None,
        progress_cb: Optional[Callable[[str], None]] = None,
    ):
        self.raw_asm = raw_asm or ""
        self.mcu_type = mcu_type
        self.f_cpu = int(f_cpu)
        self.project_dir = Path(project_dir).resolve() if project_dir else None
        self.registry = registry or (
            ArtifactRegistry.load(self.project_dir) if self.project_dir else ArtifactRegistry())
        self.arduino_compiler = arduino_compiler
        self.options = options or PipelineOptions()
        self.progress_cb = progress_cb or (lambda _msg: None)
        self.program: Optional[IRProgram] = None
        self.pin_report: Optional[PinReport] = None
        self.evidence: Optional[EvidenceBundle] = None
        self.report = PipelineReport()

    # -- инфраструктура ---------------------------------------------------------
    def _stage(self, stage: str, status: str, verdict: str, detail: str = "",
               artifact_id: str = "", started: float = 0.0) -> StageResult:
        result = StageResult(stage=stage, status=status, verdict=verdict, detail=detail,
                             artifact_id=artifact_id,
                             duration_s=round(time.monotonic() - started, 4) if started else 0.0)
        self.report.stages.append(result)
        self.progress_cb(f"{stage}: {detail or status}")
        return result

    def _inputs(self) -> dict[str, str]:
        inputs = {"asm": sha256_text(self.raw_asm), "mcu": self.mcu_type,
                  "f_cpu": str(self.f_cpu)}
        if self.options.board_id:
            inputs["board"] = self.options.board_id
        return inputs

    def _overall(self) -> str:
        verdicts = [s.verdict for s in self.report.stages if s.status != STAGE_SKIPPED]
        if VERDICT_FAIL in verdicts:
            return VERDICT_FAIL
        if not verdicts or VERDICT_NOT_VERIFIED in verdicts:
            return VERDICT_NOT_VERIFIED
        return VERDICT_PASS

    # -- запуск ---------------------------------------------------------------------
    def run(self) -> PipelineReport:
        opts = self.options
        if self.project_dir is not None:
            migrate_legacy_sketch_dirs(self.project_dir / "reconstructed_src")
        inputs = self._inputs()
        original_sha = opts.original_sha256 or (
            sha256_file(opts.original_hex) if opts.original_hex and Path(opts.original_hex).is_file() else "")

        # 1) IR ------------------------------------------------------------------
        started = time.monotonic()
        try:
            self.program = build_ir_program(
                self.raw_asm, mcu_type=self.mcu_type, f_cpu=self.f_cpu,
                function_names=dict(opts.trusted_function_names or {}))
        except ValueError as exc:
            self._stage("ir_build", STAGE_FAILED, VERDICT_FAIL, str(exc), started=started)
            self.report.verdict = VERDICT_FAIL
            self.report.summary = "Конвейер остановлен: IR не построен, дальнейшие этапы бессмысленны."
            self._finish();
            return self.report
        if self.program is None or not self.program.functions or not self.program.records:
            self._stage("ir_build", STAGE_FAILED, VERDICT_FAIL,
                        "ASM не дал ни одной инструкции/функции IR — конвейер остановлен fail-closed.",
                        started=started)
            self.report.verdict = VERDICT_FAIL
            self.report.summary = "Конвейер остановлен: IR пуст, дальнейшие этапы бессмысленны."
            self._finish()
            return self.report
        ir_artifact = self.registry.register_text(
            KIND_IR, render_ir_listing(self.program, {}),
            inputs=inputs, generator=PIPELINE_GENERATOR,
            mcu=self.mcu_type, f_cpu=self.f_cpu, board_id=opts.board_id)
        self._stage("ir_build", STAGE_OK, VERDICT_BUILD_OK,
                    f"функций: {len(self.program.functions)}, проблем: {len(self.program.problems)}",
                    ir_artifact.id, started)

        # 2) Пины ------------------------------------------------------------------
        started = time.monotonic()
        try:
            self.pin_report = analyze_pins(self.program, self.raw_asm, opts.board_id)
            pin_detail = (f"пинов: {len(self.pin_report.pins)}, неразрешённых: "
                          f"{len(self.pin_report.unresolved)}, поддерживается: {self.pin_report.supported}")
            self._stage("pin_analysis", STAGE_OK,
                        VERDICT_BUILD_OK if self.pin_report.supported else VERDICT_NOT_VERIFIED,
                        pin_detail, started=started)
        except Exception as exc:  # pin-анализ обособлен: его отказ не должен хоронить IR
            self.pin_report = None
            self._stage("pin_analysis", STAGE_NOT_VERIFIED, VERDICT_NOT_VERIFIED, str(exc), started=started)

        # 3) Evidence ---------------------------------------------------------------
        started = time.monotonic()
        if not opts.signature_matches and self.program is not None:
            # Раньше signature_matches никто не заполнял в проде: детектор
            # arduino_init никогда не срабатывал (arduino_core.present=false
            # на настоящем скетче). Считаем сигнатуры тут, по IR-трек.
            try:
                from types import SimpleNamespace

                from core.analysis.signatures import get_default_signature_db

                db = get_default_signature_db()
                for entry, function in sorted(self.program.functions.items()):
                    insns = [
                        SimpleNamespace(
                            mnemonic=str(record.get("mnemonic", "")),
                            operands=tuple(part.strip() for part in str(record.get("operands", "")).split(",") if part.strip()),
                        )
                        for addr in function.addresses
                        if (record := self.program.records.get(int(addr))) is not None
                    ]
                    match = db.match_function(str(entry), insns)
                    if match is not None:
                        opts.signature_matches.append(match)
            except Exception:
                pass
        self.evidence = build_evidence(
            self.program, self.raw_asm, mcu_type=self.mcu_type, f_cpu=self.f_cpu,
            board_id=opts.board_id, firmware_sha256=original_sha,
            pin_report=self.pin_report,
            signature_matches=opts.signature_matches,
            trusted_function_names=opts.trusted_function_names)
        evidence_text = self.evidence.render_text()
        evidence_artifact = evidence_id = ""
        if self.project_dir is not None:
            sketch_root = self.project_dir / "reconstructed_src"
            sketch_root.mkdir(parents=True, exist_ok=True)
            evidence_path = sketch_root / "evidence.json"
            evidence_path.write_text(
                json.dumps(self.evidence.to_dict(), ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
            evidence_artifact = self.registry.register_file(
                KIND_EVIDENCE, evidence_path, inputs=inputs, generator=PIPELINE_GENERATOR,
                mcu=self.mcu_type, f_cpu=self.f_cpu, board_id=opts.board_id)
            evidence_id = evidence_artifact.id
            self.report.sketch_dir = str(sketch_root)
        else:
            evidence_artifact_obj = self.registry.register_text(
                KIND_EVIDENCE, evidence_text, inputs=inputs, generator=PIPELINE_GENERATOR,
                mcu=self.mcu_type, f_cpu=self.f_cpu, board_id=opts.board_id)
            evidence_id = evidence_artifact_obj.id
        self.report.evidence = self.evidence.to_dict()
        self._stage("evidence", STAGE_OK, VERDICT_BUILD_OK,
                    f"API доказано: {len(self.evidence.generating_api_calls())}, "
                    f"неподдержанного: {len(self.evidence.unsupported)}, "
                    f"конфликтов: {len(self.evidence.conflicts)}", evidence_id, started)

        # 4) Генерация ----------------------------------------------------------------
        started = time.monotonic()
        generated_ids: list[str] = []

        sketch_hex: str | Path | None = None
        if opts.generate_sketch:
            sketch = emit_sketch(
                self.evidence, project_name=opts.project_name, board_id=opts.board_id,
                fqbn=opts.fqbn, wrap_without_core=opts.wrap_sketch_without_core,
                program=self.program)
            self.report.sketch_status = sketch.status
            if sketch.ino_code is None:
                self._stage("generate_sketch", STAGE_NOT_VERIFIED, VERDICT_NOT_VERIFIED,
                            "; ".join(sketch.problems[:2]) or "скетч не сгенерирован", started=started)
            else:
                sketch_id = ""
                if self.project_dir is not None:
                    # Хранение плоское (reconstructed_src); для сборки компилятор
                    # стейджит копию в .tmp/sketch-build/<имя> — arduino-cli требует,
                    # чтобы каталог назывался как главный .ino.
                    ino_dir = Path(self.report.sketch_dir)
                    ino_dir.mkdir(parents=True, exist_ok=True)
                    ino_path = ino_dir / f"{opts.project_name}.ino"
                    native_path = ino_dir / "native.cpp"
                    ino_path.write_text(sketch.ino_code, encoding="utf-8")
                    native_path.write_text(sketch.native_code, encoding="utf-8")
                    ino_artifact = self.registry.register_file(
                        KIND_SKETCH, ino_path, inputs={**inputs, "evidence": sha256_text(evidence_text)},
                        generator="arduino_emitter", mcu=self.mcu_type, f_cpu=self.f_cpu,
                        board_id=opts.board_id, status="partial" if sketch.status == "PARTIAL" else "candidate")
                    native_artifact = self.registry.register_file(
                        KIND_SKETCH_NATIVE, native_path, inputs=dict(ino_artifact.inputs),
                        generator="arduino_emitter", mcu=self.mcu_type, f_cpu=self.f_cpu,
                        board_id=opts.board_id, status=ino_artifact.status)
                    generated_ids += [ino_artifact.id, native_artifact.id]
                    sketch_id = ino_artifact.id
                    self.report.sketch_dir = str(ino_dir)
                else:
                    artifact = self.registry.register_text(
                        KIND_SKETCH, sketch.ino_code,
                        inputs={**inputs, "evidence": sha256_text(evidence_text)},
                        generator="arduino_emitter", mcu=self.mcu_type, f_cpu=self.f_cpu,
                        board_id=opts.board_id)
                    generated_ids.append(artifact.id)
                    sketch_id = artifact.id
                self._stage("generate_sketch", STAGE_OK, VERDICT_BUILD_OK,
                            f"статус {sketch.status}; API: {', '.join(sketch.used_api) or '—'}",
                            sketch_id, started)
        else:
            self._stage("generate_sketch", STAGE_SKIPPED, VERDICT_NOT_VERIFIED,
                        "генерация скетча отключена опцией", started=started)

        # 4c) План v2 S1-rev: два C++-трека + псевдо-C -------------------------------
        started = time.monotonic()
        self.report.mode = opts.mode
        dual_inputs = {**inputs, "evidence": sha256_text(evidence_text), "mode": opts.mode}
        strict_lift = None
        heuristic = None
        _classification = None

        def _filtered_smt(blocks):
            if _classification is None or not blocks:
                return blocks
            out = []
            for b in blocks:
                try:
                    e = int(str(b.get("entry")), 0)
                except Exception:
                    continue
                if e in _classification.user:
                    out.append(b)
            return out

        dual_detail: list[str] = []
        dual_ok = True
        if opts.mode not in ("strict", "heuristic", "parallel"):
            dual_ok = False
            dual_detail.append(f"неизвестный режим {opts.mode!r} (strict|heuristic|parallel)")
        else:
            try:
                if opts.user_only:
                    try:
                        _classification = classify_program(self.program)
                    except Exception as exc:
                        dual_detail.append(
                            f"классификация пользовательского кода не удалась: {exc}")
                if _classification is not None:
                    self.report.dual_track["user_code"] = _classification.to_dict()
                    _cm_text = json.dumps(_classification.to_dict(),
                                          ensure_ascii=False, indent=2) + "\n"
                    if self.report.sketch_dir:
                        _cm_path = Path(self.report.sketch_dir) / "code_map.json"
                        _cm_path.write_text(_cm_text, encoding="utf-8")
                        self.registry.register_file(
                            KIND_CODE_MAP, _cm_path, inputs=dual_inputs,
                            generator="user_code", mcu=self.mcu_type,
                            f_cpu=self.f_cpu, board_id=opts.board_id,
                            status="unverified")
                    else:
                        self.registry.register_text(
                            KIND_CODE_MAP, _cm_text, inputs=dual_inputs,
                            generator="user_code", mcu=self.mcu_type,
                            f_cpu=self.f_cpu, board_id=opts.board_id,
                            status="unverified")
                    dual_detail.append(
                        f"пользовательский код: {len(_classification.user)} функций; "
                        f"тел исключено {len(_classification.excluded_addrs)} (code_map.json)")
                if opts.mode in ("strict", "parallel"):
                    strict_lift = lift_program(self.program, semantic=False)
                    strict_counts: dict[str, int] = {}
                    for _st in strict_lift.statuses or []:
                        key = str(_st.get("status") or "?")
                        strict_counts[key] = strict_counts.get(key, 0) + 1
                    self.report.dual_track["strict_statuses"] = strict_counts
                    _strict_text = strict_lift.code
                    if _classification is not None:
                        _strict_text = filter_lifted_code(
                            _strict_text, _classification.excluded_addrs)
                        _strict_text = (
                            "// Только пользовательский код: тела ядра/библиотек/"
                            "загрузчика исключены\n"
                            "// (см. code_map.json); полный лифтинг — в ASM/IR-скелете.\n"
                            + _strict_text)
                    _strict_text = _readable(_strict_text)
                    if self.report.sketch_dir:
                        strict_path = Path(self.report.sketch_dir) / "strict.cpp"
                        strict_path.write_text(_strict_text, encoding="utf-8")
                        self.registry.register_file(
                            KIND_CPP_STRICT, strict_path, inputs=dual_inputs,
                            generator="ir_native_cpp", mcu=self.mcu_type, f_cpu=self.f_cpu,
                            board_id=opts.board_id)
                    else:
                        self.registry.register_text(
                            KIND_CPP_STRICT, _strict_text, inputs=dual_inputs,
                            generator="ir_native_cpp", mcu=self.mcu_type, f_cpu=self.f_cpu,
                            board_id=opts.board_id)
                    dual_detail.append(
                        f"strict: native_ok={strict_counts.get('native_ok', 0)} "
                        f"partial={strict_counts.get('native_partial', 0)} "
                        f"fallback={strict_counts.get('fallback_ir', 0)}")
                if opts.mode in ("heuristic", "parallel"):
                    heuristic = build_heuristic_cpp(
                        self.program, f_cpu=self.f_cpu, user_only=opts.user_only,
                        classification=_classification)
                    # Эвристика могла доопределить классификацию по телам —
                    # принимаем её для strict/code_map/sketch стадий.
                    if (_classification is None or not _classification.user) \
                            and getattr(heuristic, "classification", None) is not None \
                            and heuristic.classification.user:
                        _classification = heuristic.classification
                        self.report.dual_track["user_code"] = _classification.to_dict()
                        if self.report.sketch_dir:
                            _cm_path = Path(self.report.sketch_dir) / "code_map.json"
                            _cm_path.write_text(
                                json.dumps(_classification.to_dict(),
                                           ensure_ascii=False, indent=2) + "\n",
                                encoding="utf-8")
                        dual_detail.append(
                            "классификация уточнена эвристикой по телам: "
                            f"{len(_classification.user)} функций")
                    for _p in heuristic.problems:
                        if "классифик" in _p:
                            dual_detail.append(_p[:300])
                    self.report.dual_track["heuristic"] = heuristic.as_dict()
                    _heur_text = _readable(heuristic.code)
                    if self.report.sketch_dir:
                        heur_path = Path(self.report.sketch_dir) / "heuristic.cpp"
                        heur_path.write_text(_heur_text, encoding="utf-8")
                        self.registry.register_file(
                            KIND_CPP_HEURISTIC, heur_path, inputs=dual_inputs,
                            generator="heuristic_cpp", mcu=self.mcu_type, f_cpu=self.f_cpu,
                            board_id=opts.board_id, status="unverified")
                    else:
                        self.registry.register_text(
                            KIND_CPP_HEURISTIC, _heur_text, inputs=dual_inputs,
                            generator="heuristic_cpp", mcu=self.mcu_type, f_cpu=self.f_cpu,
                            board_id=opts.board_id, status="unverified")
                    # C-скелет: вся программа одним читаемым C-файлом
                    # (третий скелет после asm/ir; без setup()/loop()).
                    try:
                        _cskel_text = build_c_skeleton(
                            self.program, heuristic, f_cpu=self.f_cpu)
                    except Exception:
                        _cskel_text = ""
                    if _cskel_text:
                        if self.report.sketch_dir:
                            _cskel_path = Path(self.report.sketch_dir) / "c_skeleton.c"
                            _cskel_path.write_text(_cskel_text, encoding="utf-8")
                            self.registry.register_file(
                                KIND_C_SKELETON, _cskel_path, inputs=dual_inputs,
                                generator="c_skeleton", mcu=self.mcu_type,
                                f_cpu=self.f_cpu, board_id=opts.board_id,
                                status="unverified")
                        else:
                            self.registry.register_text(
                                KIND_C_SKELETON, _cskel_text, inputs=dual_inputs,
                                generator="c_skeleton", mcu=self.mcu_type,
                                f_cpu=self.f_cpu, board_id=opts.board_id,
                                status="unverified")
                        dual_detail.append("c_skeleton.c: есть")
                    dual_detail.append(
                        f"heuristic: догадок {len(heuristic.guesses)}, "
                        f"TODO(native) {'остались' if heuristic.has_todo() else 'отсутствуют'}")
                if opts.generate_pseudo_c and strict_lift is not None:
                    pseudo_code = build_pseudo_c(self.program, strict_lift, heuristic)
                    if self.report.sketch_dir:
                        pseudo_path = Path(self.report.sketch_dir) / "pseudo.c"
                        pseudo_path.write_text(pseudo_code, encoding="utf-8")
                        self.registry.register_file(
                            KIND_PSEUDO_C, pseudo_path, inputs=dual_inputs,
                            generator="pseudo_c", mcu=self.mcu_type, f_cpu=self.f_cpu,
                            board_id=opts.board_id, status="unverified")
                    else:
                        self.registry.register_text(
                            KIND_PSEUDO_C, pseudo_code, inputs=dual_inputs,
                            generator="pseudo_c", mcu=self.mcu_type, f_cpu=self.f_cpu,
                            board_id=opts.board_id, status="unverified")
                    dual_detail.append("pseudo-C: есть")
            except Exception as exc:  # треки не должны хоронить остальные этапы
                dual_ok = False
                dual_detail.append(f"исключение треков: {exc}")
        self._stage("dual_track_cpp", STAGE_OK if dual_ok else STAGE_NOT_VERIFIED,
                    VERDICT_BUILD_OK if dual_ok else VERDICT_NOT_VERIFIED,
                    "; ".join(dual_detail), started=started)

        # 4d) SMT-эквивалентность блоков строгого трека --------------------------
        started = time.monotonic()
        if strict_lift is None or not opts.run_smt_blocks:
            self._stage("smt_blocks", STAGE_SKIPPED, VERDICT_NOT_VERIFIED,
                        "SMT не запускался (нет строгого трека или отключён опцией)",
                        started=started)
        else:
            try:
                smt_report = check_blocks(strict_lift.sidecar,
                                          timeout_ms=opts.smt_timeout_ms,
                                          program=self.program)
                self.report.smt = smt_report.as_dict()
                smt_text = json.dumps(self.report.smt, ensure_ascii=False, indent=2) + "\n"
                if self.report.sketch_dir:
                    smt_path = Path(self.report.sketch_dir) / "smt_report.json"
                    smt_path.write_text(smt_text, encoding="utf-8")
                    smt_id = self.registry.register_file(
                        KIND_SMT_REPORT, smt_path, inputs=dual_inputs,
                        generator="block_smt", mcu=self.mcu_type, f_cpu=self.f_cpu,
                        board_id=opts.board_id, status="unverified").id
                else:
                    smt_id = self.registry.register_text(
                        KIND_SMT_REPORT, smt_text, inputs=dual_inputs,
                        generator="block_smt", mcu=self.mcu_type, f_cpu=self.f_cpu,
                        board_id=opts.board_id, status="unverified").id
                _c = smt_report.counts
                _summary = (f"блоков proven={_c.get('SMT_PROVEN', 0)} "
                            f"refuted={_c.get('SMT_REFUTED', 0)} unknown={_c.get('UNKNOWN', 0)}")
                if _c.get("SMT_REFUTED"):
                    self._stage("smt_blocks", STAGE_FAILED, VERDICT_FAIL,
                                _summary + " — контрпримеры в smt_report", smt_id, started)
                elif smt_report.z3_available:
                    self._stage("smt_blocks", STAGE_OK, VERDICT_BUILD_OK, _summary, smt_id, started)
                else:
                    self._stage("smt_blocks", STAGE_NOT_VERIFIED, VERDICT_NOT_VERIFIED,
                                _summary + "; z3 недоступен — SMT UNKNOWN", smt_id, started)
            except Exception as exc:
                self._stage("smt_blocks", STAGE_NOT_VERIFIED, VERDICT_NOT_VERIFIED,
                            f"SMT не выполнился: {exc}", started=started)

        # 4e) DREAD — лестница замен, эмуляция+сравнение, мутации ----------------
        _merged_code: str | None = None
        _merged_prov: dict = {}
        started = time.monotonic()
        if not opts.run_dread:
            self._stage("dread", STAGE_SKIPPED, VERDICT_NOT_VERIFIED,
                        "DREAD отключён опцией", started=started)
        else:
            try:
                _strict = strict_lift if strict_lift is not None else lift_program(
                    self.program, semantic=False)
                _heur = build_heuristic_cpp(
                    self.program, f_cpu=self.f_cpu, user_only=opts.user_only,
                    classification=_classification)
                _dread = run_dread(
                    self.program, _strict, _heur,
                    smt_blocks=_filtered_smt((self.report.smt or {}).get("blocks")),
                    smt_timeout_ms=opts.smt_timeout_ms,
                    coverage_threshold=opts.dread_coverage_threshold,
                    max_mutants=opts.dread_max_mutants)
                _merged_text = _readable(_dread["merged_code"])
                _merged_code = _merged_text
                _merged_prov = dict(_dread.get("provenance") or {})
                self.report.dread = {k: v for k, v in _dread.items() if k != "merged_code"}
                self.report.dread["merged_code_sha256"] = sha256_text(_merged_text)
                dread_id = ""
                if self.report.sketch_dir:
                    merged_path = Path(self.report.sketch_dir) / "merged.cpp"
                    merged_path.write_text(_merged_text, encoding="utf-8")
                    self.registry.register_file(
                        KIND_MERGED_CPP, merged_path, inputs=dual_inputs,
                        generator="dread_merged", mcu=self.mcu_type, f_cpu=self.f_cpu,
                        board_id=opts.board_id, status="unverified")
                    dread_path = Path(self.report.sketch_dir) / "dread_report.json"
                    dread_path.write_text(
                        json.dumps(self.report.dread, ensure_ascii=False, indent=2) + "\n",
                        encoding="utf-8")
                    dread_id = self.registry.register_file(
                        KIND_DREAD_REPORT, dread_path, inputs=dual_inputs,
                        generator="dread", mcu=self.mcu_type, f_cpu=self.f_cpu,
                        board_id=opts.board_id, status="unverified").id
                else:
                    self.registry.register_text(
                        KIND_MERGED_CPP, _merged_text, inputs=dual_inputs,
                        generator="dread_merged", mcu=self.mcu_type, f_cpu=self.f_cpu,
                        board_id=opts.board_id, status="unverified")
                    dread_id = self.registry.register_text(
                        KIND_DREAD_REPORT,
                        json.dumps(self.report.dread, ensure_ascii=False, indent=2) + "\n",
                        inputs=dual_inputs, generator="dread", mcu=self.mcu_type,
                        f_cpu=self.f_cpu, board_id=opts.board_id, status="unverified").id
                _d2 = _dread.get("dread2") or {}
                _d3 = _dread.get("dread3") or {}
                _detail = (
                    f"DREAD {_dread['verdict']}: функций сравнено "
                    f"{_d2.get('compared', 0)}, покрытие "
                    f"{(_dread.get('coverage_ratio') or 0):.2f}, мутантов убито "
                    f"{_d3.get('killed', 0)}/{_d3.get('evaluated', 0)} "
                    f"(kill-rate {_d3.get('kill_rate')})")
                if _dread["problems"]:
                    _detail += "; " + "; ".join(_dread["problems"][:2])
                if _dread["verdict"] == "PASS":
                    self._stage("dread", STAGE_OK, VERDICT_PASS, _detail, dread_id, started)
                elif _dread["verdict"] == "FAIL":
                    self._stage("dread", STAGE_FAILED, VERDICT_FAIL, _detail, dread_id, started)
                else:
                    self._stage("dread", STAGE_NOT_VERIFIED, VERDICT_NOT_VERIFIED,
                                _detail, dread_id, started)
            except Exception as exc:
                self._stage("dread", STAGE_NOT_VERIFIED, VERDICT_NOT_VERIFIED,
                            f"DREAD не выполнился: {exc}", started=started)

        # 4f) Готовый скетч из merged-тел с меткой готовности -------------------
        started = time.monotonic()
        if not opts.make_ready_sketch:
            self._stage("sketch_ready", STAGE_SKIPPED, VERDICT_NOT_VERIFIED,
                        "готовый скетч отключён опцией", started=started)
        elif opts.mode == "strict":
            self._stage("sketch_ready", STAGE_SKIPPED, VERDICT_NOT_VERIFIED,
                        "режим strict: merged-тел нет, скетч не собирается", started=started)
        else:
            try:
                if _merged_code is None:
                    _heur2 = build_heuristic_cpp(
                        self.program, f_cpu=self.f_cpu, user_only=opts.user_only,
                        classification=_classification)
                    _src_code, _src_prov = _heur2.code, dict(_heur2.provenance)
                else:
                    _src_code, _src_prov = _merged_code, _merged_prov
                _sketch = build_ready_sketch(
                    self.program, _src_code, _src_prov,
                    dread_report=(self.report.dread or None),
                    smt_blocks=_filtered_smt((self.report.smt or {}).get("blocks")),
                    classification=_classification)
                self.report.sketch = {k: v for k, v in _sketch.items() if k != "code"}
                self.report.sketch["code_sha256"] = sha256_text(_sketch["code"])
                sketch_id = ""
                if _sketch["code"]:
                    if self.report.sketch_dir:
                        sketch_path = Path(self.report.sketch_dir) / "ready_sketch.cpp"
                        sketch_path.write_text(_sketch["code"], encoding="utf-8")
                        sketch_id = self.registry.register_file(
                            KIND_SKETCH_READY, sketch_path, inputs=dual_inputs,
                            generator="sketch_ready", mcu=self.mcu_type, f_cpu=self.f_cpu,
                            board_id=opts.board_id,
                            status=("verified" if _sketch["label"] == LABEL_VERIFIED
                                    else "unverified")).id
                        # Главный .ino каталога скетча — готовый скетч из тел
                        # треков, а не evidence-заглушка стадии generate_sketch:
                        # именно его открывает пользователь и собирает
                        # arduino-cli. Заглушка остаётся только когда готовый
                        # скетч не собран (нет кода).
                        ino_path = Path(self.report.sketch_dir) / f"{opts.project_name}.ino"
                        ino_path.write_text(_sketch["code"], encoding="utf-8")
                        self.registry.register_file(
                            KIND_SKETCH_READY, ino_path, inputs=dual_inputs,
                            generator="sketch_ready", mcu=self.mcu_type, f_cpu=self.f_cpu,
                            board_id=opts.board_id,
                            status=("verified" if _sketch["label"] == LABEL_VERIFIED
                                    else "unverified"),
                            meta={"also_sketch_ino": True})
                    else:
                        sketch_id = self.registry.register_text(
                            KIND_SKETCH_READY, _sketch["code"], inputs=dual_inputs,
                            generator="sketch_ready", mcu=self.mcu_type, f_cpu=self.f_cpu,
                            board_id=opts.board_id,
                            status=("verified" if _sketch["label"] == LABEL_VERIFIED
                                    else "unverified")).id
                _sdetail = (f"{_sketch['label']}: setup={_sketch['reset']} "
                            f"loop={_sketch['main']} ISR={','.join(_sketch['isrs']) or '—'}; "
                            + "; ".join(_sketch["reasons"][:2]))
                if _sketch["label"] == LABEL_VERIFIED:
                    self._stage("sketch_ready", STAGE_OK, VERDICT_PASS, _sdetail, sketch_id, started)
                elif _sketch["label"] == LABEL_NOT_READY:
                    self._stage("sketch_ready", STAGE_FAILED, VERDICT_FAIL, _sdetail, sketch_id, started)
                else:
                    self._stage("sketch_ready", STAGE_OK, VERDICT_BUILD_OK, _sdetail, sketch_id, started)
            except Exception as exc:
                self._stage("sketch_ready", STAGE_NOT_VERIFIED, VERDICT_NOT_VERIFIED,
                            f"готовый скетч не собрался: {exc}", started=started)

        # 4g) Карта адресов: адреса оригинала -> треки и вердикты слоёв --------------
        started = time.monotonic()
        if not opts.run_address_map:
            self._stage("address_map", STAGE_SKIPPED, VERDICT_NOT_VERIFIED,
                        "карта адресов отключена опцией", started=started)
        else:
            try:
                _amap = build_address_map(
                    self.program,
                    strict_statuses=(getattr(strict_lift, "statuses", None)
                                     if strict_lift is not None else None),
                    smt_blocks=_filtered_smt((self.report.smt or {}).get("blocks")),
                    dread=(self.report.dread or None),
                    sketch=(self.report.sketch or None))
                self.report.address_map = dict(_amap.get("summary") or {})
                amap_id = ""
                if self.report.sketch_dir:
                    amap_path = Path(self.report.sketch_dir) / "address_map.json"
                    amap_path.write_text(
                        json.dumps(_amap, ensure_ascii=False, indent=2) + "\n",
                        encoding="utf-8")
                    amap_id = self.registry.register_file(
                        KIND_ADDRESS_MAP, amap_path, inputs=dual_inputs,
                        generator="address_map", mcu=self.mcu_type, f_cpu=self.f_cpu,
                        board_id=opts.board_id, status="unverified").id
                else:
                    amap_id = self.registry.register_text(
                        KIND_ADDRESS_MAP,
                        json.dumps(_amap, ensure_ascii=False, indent=2) + "\n",
                        inputs=dual_inputs, generator="address_map",
                        mcu=self.mcu_type, f_cpu=self.f_cpu,
                        board_id=opts.board_id, status="unverified").id
                _sum = _amap.get("summary") or {}
                _adetail = (f"функций {_sum.get('functions', 0)}: "
                            f"PASS {_sum.get('PASS', 0)}, FAIL {_sum.get('FAIL', 0)}, "
                            f"NOT_VERIFIED {_sum.get('NOT_VERIFIED', 0)}")
                self._stage("address_map", STAGE_OK, VERDICT_BUILD_OK,
                            _adetail, amap_id, started)
            except Exception as exc:
                self._stage("address_map", STAGE_NOT_VERIFIED, VERDICT_NOT_VERIFIED,
                            f"карта адресов не собралась: {exc}", started=started)

        # 5) Сборка скетча ------------------------------------------------------------
        started = time.monotonic()
        if not opts.build_sketch:
            self._stage("build_sketch", STAGE_SKIPPED, VERDICT_NOT_VERIFIED,
                        "сборка не запрошена", started=started)
        elif not self.report.sketch_dir or not Path(self.report.sketch_dir).is_dir():
            self._stage("build_sketch", STAGE_NOT_VERIFIED, VERDICT_NOT_VERIFIED,
                        "нет каталога скетча для сборки", started=started)
        else:
            fqbn = opts.fqbn or ""
            if not fqbn and opts.board_id:
                from core.mcu_profiles import board_fqbn
                fqbn = board_fqbn(opts.board_id) or ""
            compiler = self.arduino_compiler
            if compiler is None:
                from core.arduino_compiler import ArduinoCliCompiler
                compiler = ArduinoCliCompiler.from_config()
                self.arduino_compiler = compiler
            if not fqbn:
                self._stage("build_sketch", STAGE_NOT_VERIFIED, VERDICT_NOT_VERIFIED,
                            "не выбран FQBN платы — сборка невозможна", started=started)
            elif not compiler.check_tools():
                self._stage("build_sketch", STAGE_NOT_VERIFIED, VERDICT_NOT_VERIFIED,
                            compiler.doctor_hint(fqbn), started=started)
            else:
                out_dir = (self.project_dir / "verification" / "arduino" / "output"
                           if self.project_dir else Path(self.report.sketch_dir).parent / ".tmp" / "arduino-output")
                result = compiler.compile_sketch(
                    self.report.sketch_dir, fqbn, out_dir,
                    original_sha256=original_sha or None, board_id=opts.board_id,
                    staging_parent=(self.project_dir / ".tmp" / "sketch-build"
                                      if self.project_dir else None))
                if result.get("success"):
                    sketch_hex = result.get("hex_path")
                    self.report.hex_path = str(sketch_hex or "")
                    artifact = self.registry.register_file(
                        KIND_ARDUINO_HEX, Path(sketch_hex),
                        inputs={**inputs, "evidence": sha256_text(evidence_text)},
                        generator="arduino_cli", mcu=self.mcu_type, f_cpu=self.f_cpu,
                        board_id=opts.board_id, fqbn=fqbn,
                        meta={"flash_used": result.get("flash_used")})
                    self._stage("build_sketch", STAGE_OK, VERDICT_BUILD_OK,
                                f"HEX собран: {Path(sketch_hex).name}", artifact.id, started)
                else:
                    self._stage("build_sketch", STAGE_FAILED, VERDICT_FAIL,
                                str(result.get("error") or "ошибка сборки")[:400], started=started)

        # 6) SimulIDE-верификация --------------------------------------------------------
        started = time.monotonic()
        verifier = opts.simulide_verifier
        if verifier is None:
            self._stage("verify_simulide", STAGE_NOT_VERIFIED, VERDICT_NOT_VERIFIED,
                        "верификатор не задан: эквивалентность не доказана", started=started)
        elif not sketch_hex:
            self._stage("verify_simulide", STAGE_NOT_VERIFIED, VERDICT_NOT_VERIFIED,
                        "нет HEX кандидата для сравнения", started=started)
        else:
            try:
                outcome = verifier(opts.original_hex, sketch_hex, self.evidence)
                verdict = str(outcome.get("verdict") or VERDICT_NOT_VERIFIED)
                status = STAGE_OK if verdict == VERDICT_PASS else (
                    STAGE_FAILED if verdict == VERDICT_FAIL else STAGE_NOT_VERIFIED)
                self._stage("verify_simulide", status, verdict,
                            str(outcome.get("detail") or "")[:400], started=started)
            except Exception as exc:
                self._stage("verify_simulide", STAGE_NOT_VERIFIED, VERDICT_NOT_VERIFIED,
                            f"верификатор отказал: {exc}", started=started)

        self.report.verdict = self._overall()
        self._finish()
        return self.report

    def _finish(self) -> None:
        if self.project_dir is not None:
            report_dir = self.project_dir / "verification"
            report_dir.mkdir(parents=True, exist_ok=True)
            report_path = report_dir / "reconstruction_report.json"
            try:
                report_path.write_text(
                    json.dumps(self.report.to_dict(), ensure_ascii=False, indent=2) + "\n",
                    encoding="utf-8")
                self.registry.register_file(
                    KIND_REPORT, report_path, inputs=self._inputs(),
                    generator=PIPELINE_GENERATOR, mcu=self.mcu_type,
                    f_cpu=self.f_cpu, board_id=self.options.board_id)
            except OSError:
                pass
            try:
                self.registry.save()
            except OSError:
                pass
        pass
