# core/artifacts.py
"""Реестр артефактов проекта: происхождение, SHA-связки и устаревание.

Исторический контекст: план реформы (REFORM_PLAN.md, не включён в репозиторий). Раньше результат каждой кнопки жил сам
по себе, а три генератора C++ писали в один редактор поверх друг друга.
Теперь каждый продукт — отдельный артефакт со своим файлом, SHA-256,
версией генератора и входными SHA. Любая правка входа делает зависимые
артефакты и их вердикты `STALE` до повторного запуска — прежний PASS не
переносится на новый код автоматически.

Qt-независимый модуль: работает и в GUI, и в headless-конвейере.
"""
from __future__ import annotations

import hashlib
import json
import os
import tempfile
import uuid
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Mapping

REGISTRY_FILENAME = "artifacts.json"
REGISTRY_SCHEMA = 1
GENERATOR_VERSION = "1"

# Вердикты проверок. Один зелёный слой не означает остальные.
VERDICT_PASS = "PASS"
VERDICT_FAIL = "FAIL"
VERDICT_NOT_VERIFIED = "NOT_VERIFIED"
VERDICT_STALE = "STALE"
VERDICT_BUILD_OK = "BUILD_OK"
VERDICT_EXACT_IMAGE = "EXACT_IMAGE"
VERDICT_OBSERVATIONS_MATCH = "OBSERVATIONS_MATCH"
VERDICT_DIAGNOSTIC_ONLY = "DIAGNOSTIC_ONLY"

ALL_VERDICTS = frozenset({
    VERDICT_PASS, VERDICT_FAIL, VERDICT_NOT_VERIFIED, VERDICT_STALE,
    VERDICT_BUILD_OK, VERDICT_EXACT_IMAGE, VERDICT_OBSERVATIONS_MATCH,
    VERDICT_DIAGNOSTIC_ONLY,
})

# Виды артефактов (гибкий словарь, не enum: новые генераторы не требуют правок реестра).
KIND_ORIGINAL = "original"
KIND_ASM = "asm"
KIND_IR = "ir"
KIND_EVIDENCE = "evidence"
KIND_CPP_IO = "cpp_io"
KIND_CPP_EXACT = "cpp_exact"
KIND_CPP_NATIVE = "cpp_native"
KIND_CPP_STRICT = "cpp_strict"
KIND_CPP_HEURISTIC = "cpp_heuristic"
KIND_PSEUDO_C = "pseudo_c"
KIND_C_SKELETON = "c_skeleton"
KIND_MERGED_CPP = "merged_cpp"
KIND_DREAD_REPORT = "dread_report"
KIND_ADDRESS_MAP = "address_map"
KIND_SMT_REPORT = "smt_report"
KIND_CODE_MAP = "code_map"
KIND_SKETCH = "sketch_ino"
KIND_SKETCH_READY = "sketch_ready"
KIND_SKETCH_NATIVE = "sketch_native_cpp"
KIND_HEX_BUILD = "hex_build"
KIND_ARDUINO_HEX = "arduino_hex"
KIND_REPORT = "report"
KIND_SIMULIDE_REPORT = "simulide_report"
KIND_TRACE = "trace"

# Стадии конвейера реконструкции (GUI-кнопки «перегенерировать»): каждая
# стадия имеет канонический файл в дереве проекта. Имена внутри каталога
# скетча повторяют файлы, которые пишет ReconstructionPipeline
# (strict.cpp/heuristic.cpp/pseudo.c/merged.cpp/<имя>.ino), чтобы ручная
# перегенерация из GUI ничего не дублировала и не расходилась с конвейером.
STAGE_ASM = "asm"
STAGE_ASM_SKELETON = "asm_skeleton"
STAGE_IR_SKELETON = "ir_skeleton"
STAGE_SKETCH = "sketch"
STAGE_CPP_STRICT = "cpp_strict"
STAGE_CPP_HEURISTIC = "cpp_heuristic"
STAGE_PSEUDO_C = "pseudo_c"
STAGE_C_SKELETON = "c_skeleton"
STAGE_MERGED_CPP = "merged_cpp"

STAGES = (
    STAGE_ASM, STAGE_ASM_SKELETON, STAGE_IR_SKELETON, STAGE_SKETCH,
    STAGE_CPP_STRICT, STAGE_CPP_HEURISTIC, STAGE_PSEUDO_C, STAGE_C_SKELETON,
    STAGE_MERGED_CPP,
)


def stage_relpath(stage: str, project_name: str = "sketch") -> str | None:
    """Относительный путь файла стадии в проекте (None — стадия неизвестна).

    Все стадии лежат плоско в reconstructed_src (без вложенных папок);
    `project_name` — только имя главного .ino, вызывающий обязан передать
    уже валидированное имя (см. ProjectManager.get_sketch_dir).
    """
    name = project_name or "sketch"
    sketch_dir = "reconstructed_src"
    paths = {
        STAGE_ASM: "disasm/firmware.asm",
        STAGE_ASM_SKELETON: f"{sketch_dir}/asm_skeleton.asm",
        STAGE_IR_SKELETON: f"{sketch_dir}/ir_skeleton.txt",
        STAGE_SKETCH: f"{sketch_dir}/{name}.ino",
        STAGE_CPP_STRICT: f"{sketch_dir}/strict.cpp",
        STAGE_CPP_HEURISTIC: f"{sketch_dir}/heuristic.cpp",
        STAGE_PSEUDO_C: f"{sketch_dir}/pseudo.c",
        STAGE_C_SKELETON: f"{sketch_dir}/c_skeleton.c",
        STAGE_MERGED_CPP: f"{sketch_dir}/merged.cpp",
    }
    return paths.get(stage)


def sha256_file(path: str | Path) -> str:
    """SHA-256 файла в нижнем регистре (правило проекта)."""
    digest = hashlib.sha256()
    with open(path, "rb") as stream:
        while chunk := stream.read(65536):
            digest.update(chunk)
    return digest.hexdigest()


def sha256_text(text: str) -> str:
    return hashlib.sha256(str(text).encode("utf-8")).hexdigest()


@dataclass
class Artifact:
    """Один проверяемый продукт с происхождением."""

    id: str
    kind: str
    path: str = ""                      # путь относительно каталога проекта, если задан
    sha256: str | None = None           # SHA содержимого файла (None — файла нет/текст не сохранён)
    inputs: dict[str, str] = field(default_factory=dict)  # метка входа -> SHA-256 входа
    generator: str = ""
    generator_version: str = GENERATOR_VERSION
    mcu: str = ""
    f_cpu: int | None = None
    board_id: str = ""
    fqbn: str = ""
    status: str = "ok"                  # ok | candidate | partial | failed
    created_at: str = ""
    meta: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> "Artifact":
        known = {name for name in cls.__dataclass_fields__}  # type: ignore[attr-defined]
        return cls(**{k: v for k, v in data.items() if k in known})

    def input_hashes(self) -> dict[str, str]:
        return dict(self.inputs)


@dataclass
class VerificationRecord:
    """Вердикт одной проверки над артефактом при зафиксированных входных SHA."""

    artifact_id: str
    check: str                          # напр. "asm_round_trip", "build", "simulide_io"
    verdict: str
    detail: str = ""
    inputs: dict[str, str] = field(default_factory=dict)
    created_at: str = ""


def combine_verdicts(verdicts: list[str], *, required: int | None = None) -> str:
    """Сводит вердикты слоёв в один без ложного оптимизма.

    `required` — сколько проверок обязано быть в списке (их имена на вход
    не нужны: отсутствие вердикта вызывающий уже выражает NOT_VERIFIED).
    FAIL любого слоя — FAIL; STALE любого — STALE; нехватка/неподтверждённость
    — NOT_VERIFIED; PASS — только когда все обязательные проверки есть и
    каждая из PASS/BUILD_OK/EXACT_IMAGE/OBSERVATIONS_MATCH.
    """
    present = set(verdicts)
    if VERDICT_FAIL in present:
        return VERDICT_FAIL
    if VERDICT_STALE in present:
        return VERDICT_STALE
    if required is not None and len(verdicts) < required:
        return VERDICT_NOT_VERIFIED
    if VERDICT_NOT_VERIFIED in present or VERDICT_DIAGNOSTIC_ONLY in present:
        return VERDICT_NOT_VERIFIED
    if present and present <= {VERDICT_PASS, VERDICT_BUILD_OK, VERDICT_EXACT_IMAGE,
                                VERDICT_OBSERVATIONS_MATCH}:
        return VERDICT_PASS
    return VERDICT_NOT_VERIFIED



class ArtifactRegistry:
    """`artifacts.json` проекта: артефакты + вердикты с входными SHA."""

    def __init__(self, project_dir: str | Path | None = None):
        self.project_dir = Path(project_dir).resolve() if project_dir else None
        self.artifacts: dict[str, Artifact] = {}
        self.verifications: list[VerificationRecord] = []

    # -- путь и сериализация -------------------------------------------------
    @property
    def registry_path(self) -> Path | None:
        return (self.project_dir / REGISTRY_FILENAME) if self.project_dir else None

    @classmethod
    def load(cls, project_dir: str | Path) -> "ArtifactRegistry":
        registry = cls(project_dir)
        path = registry.registry_path
        if path is not None and path.is_file():
            try:
                data = json.loads(path.read_text(encoding="utf-8"))
            except (OSError, ValueError):
                # Повреждённый реестр не должен ронять открытие проекта:
                # пользователь увидит пустой реестр, а не потерю оригинала.
                return registry
            if isinstance(data, dict):
                for item in data.get("artifacts", []) or []:
                    if isinstance(item, dict) and item.get("id"):
                        artifact = Artifact.from_dict(item)
                        registry.artifacts[artifact.id] = artifact
                for item in data.get("verifications", []) or []:
                    if isinstance(item, dict) and item.get("artifact_id"):
                        known = set(VerificationRecord.__dataclass_fields__)  # type: ignore[attr-defined]
                        registry.verifications.append(
                            VerificationRecord(**{k: v for k, v in item.items() if k in known}))
        return registry

    def save(self) -> Path | None:
        path = self.registry_path
        if path is None:
            return None
        data = {
            "schema": REGISTRY_SCHEMA,
            "generator_version": GENERATOR_VERSION,
            "artifacts": [a.to_dict() for a in self.artifacts.values()],
            "verifications": [asdict(v) for v in self.verifications],
        }
        path.parent.mkdir(parents=True, exist_ok=True)
        fd, raw_tmp = tempfile.mkstemp(prefix=f".{path.name}.", suffix=".tmp", dir=str(path.parent))
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as stream:
                json.dump(data, stream, ensure_ascii=False, indent=2)
                stream.write("\n")
            os.replace(raw_tmp, path)
        except Exception:
            try:
                os.unlink(raw_tmp)
            except OSError:
                pass
            raise
        return path

    # -- регистрация ---------------------------------------------------------
    def _relative(self, path: str | Path | None) -> str:
        if path is None:
            return ""
        candidate = Path(path)
        if self.project_dir is not None:
            try:
                return str(candidate.resolve().relative_to(self.project_dir))
            except ValueError:
                return str(candidate)
        return str(candidate)

    def register_file(
        self,
        kind: str,
        path: str | Path,
        *,
        inputs: Mapping[str, str] | None = None,
        generator: str = "",
        generator_version: str = GENERATOR_VERSION,
        mcu: str = "",
        f_cpu: int | None = None,
        board_id: str = "",
        fqbn: str = "",
        status: str = "ok",
        meta: Mapping[str, Any] | None = None,
        artifact_id: str | None = None,
    ) -> Artifact:
        """Регистрирует существующий файл; SHA считается сейчас, а не из памяти."""
        file_path = Path(path)
        artifact = Artifact(
            id=artifact_id or uuid.uuid4().hex[:16],
            kind=kind,
            path=self._relative(file_path),
            sha256=sha256_file(file_path) if file_path.is_file() else None,
            inputs=dict(inputs or {}),
            generator=generator,
            generator_version=generator_version,
            mcu=mcu,
            f_cpu=int(f_cpu) if f_cpu is not None else None,
            board_id=board_id,
            fqbn=fqbn,
            status=status,
            created_at=datetime.now(timezone.utc).isoformat(timespec="seconds"),
            meta=dict(meta or {}),
        )
        self.artifacts[artifact.id] = artifact
        return artifact

    def register_text(
        self,
        kind: str,
        text: str,
        *,
        path: str | Path | None = None,
        inputs: Mapping[str, str] | None = None,
        generator: str = "",
        generator_version: str = GENERATOR_VERSION,
        mcu: str = "",
        f_cpu: int | None = None,
        board_id: str = "",
        fqbn: str = "",
        status: str = "ok",
        meta: Mapping[str, Any] | None = None,
        artifact_id: str | None = None,
    ) -> Artifact:
        """Регистрирует текстовый артефакт (SHA текста; файл при необходимости пишет вызывающий)."""
        artifact = Artifact(
            id=artifact_id or uuid.uuid4().hex[:16],
            kind=kind,
            path=self._relative(path) if path else "",
            sha256=sha256_text(text),
            inputs=dict(inputs or {}),
            generator=generator,
            generator_version=generator_version,
            mcu=mcu,
            f_cpu=int(f_cpu) if f_cpu is not None else None,
            board_id=board_id,
            fqbn=fqbn,
            status=status,
            created_at=datetime.now(timezone.utc).isoformat(timespec="seconds"),
            meta=dict(meta or {}),
        )
        self.artifacts[artifact.id] = artifact
        return artifact

    # -- запросы и устаревание ----------------------------------------------
    def get(self, artifact_id: str) -> Artifact | None:
        return self.artifacts.get(artifact_id)

    def by_kind(self, kind: str) -> list[Artifact]:
        return [a for a in self.artifacts.values() if a.kind == kind]

    def latest(self, kind: str) -> Artifact | None:
        items = self.by_kind(kind)
        return items[-1] if items else None

    @staticmethod
    def _stale_detail(recorded: Mapping[str, str], current: Mapping[str, str]) -> str | None:
        for label, old_sha in recorded.items():
            if label not in current:
                return f"нет текущего входа {label!r}"
            if current[label] != old_sha:
                return f"вход {label!r} изменился"
        return None

    def stale_reason(self, artifact_id: str, current_inputs: Mapping[str, str]) -> str | None:
        """Причина устаревания артефакта при текущих SHA входов, иначе None."""
        artifact = self.artifacts.get(artifact_id)
        if artifact is None:
            return "артефакт не зарегистрирован"
        if artifact.path and self.project_dir is not None:
            file_path = self.project_dir / artifact.path
            if not file_path.is_file():
                return "файл артефакта отсутствует"
            if artifact.sha256 is not None and sha256_file(file_path) != artifact.sha256:
                return "файл артефакта изменился после регистрации"
        return self._stale_detail(artifact.inputs, current_inputs)

    def record_verification(
        self,
        artifact_id: str,
        check: str,
        verdict: str,
        *,
        detail: str = "",
        inputs: Mapping[str, str] | None = None,
    ) -> VerificationRecord:
        if verdict not in ALL_VERDICTS:
            raise ValueError(f"Неизвестный вердикт проверки: {verdict!r}")
        record = VerificationRecord(
            artifact_id=artifact_id,
            check=check,
            verdict=verdict,
            detail=detail,
            inputs=dict(inputs or {}),
            created_at=datetime.now(timezone.utc).isoformat(timespec="seconds"),
        )
        self.verifications.append(record)
        return record

    def verdict_for(self, artifact_id: str, check: str,
                    current_inputs: Mapping[str, str] | None = None) -> str:
        """Последний вердикт проверки; `STALE`, если входы изменились с тех пор."""
        for record in reversed(self.verifications):
            if record.artifact_id == artifact_id and record.check == check:
                if current_inputs is not None:
                    if self._stale_detail(record.inputs, current_inputs) is not None:
                        return VERDICT_STALE
                return record.verdict
        return VERDICT_NOT_VERIFIED

    def overall_verdict(self, artifact_id: str, checks: list[str],
                        current_inputs: Mapping[str, str] | None = None) -> str:
        verdicts = [self.verdict_for(artifact_id, check, current_inputs) for check in checks]
        return combine_verdicts(verdicts, required=len(checks))
