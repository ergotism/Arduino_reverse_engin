# tests/test_simulide_e2e.py
"""Настоящий (не фейковый) прогон SimulIDE-мастера — только локально у пользователя.

Контрактная логика мастера уже покрыта `tests/test_reform_r7_simulide.py`
с фейковым runner. Этот файл проверяет связку с **реальной managed-сборкой
SimulIDE** (протокол ``--mcu-ide-capabilities`` / ``--mcu-ide-run``; штатный
SimulIDE его не поддерживает) и схемой пользователя.

Без переменных окружения оба теста **пропускаются** (skip) с указанием,
чего не хватает. Когда пользователь задал env — тесты не пропускаются:
отказ раннера или вердикт ``NOT_VERIFIED`` это **fail** с причиной, а не
тихий PASS. Вердикты ``PASS``/``FAIL`` означают, что пара HEX реально
прогналась в SimulIDE и наблюдаемые каналы сравнены.

Обязательные переменные::

    SIMULIDE_RUNNER                 путь к исполняемому файлу managed-раннера
    SIMULIDE_TEST_CIRCUIT           .sim1/.simu схема пользователя
    SIMULIDE_TEST_ORIGINAL_HEX      HEX оригинальной прошивки
    SIMULIDE_TEST_CANDIDATE_HEX     HEX, собранный из сгенерированного скетча
    SIMULIDE_TEST_EVIDENCE          evidence.json (этап R2/R3)

Опциональные::

    SIMULIDE_TEST_CIRC_ID           CircId MCU в схеме; без него — единственный MCU схемы
    SIMULIDE_TEST_MCU               имя MCU для runner (по умолчанию atmega328p)
    SIMULIDE_TEST_CHANNELS          pinid наблюдаемых каналов через запятую (по умолчанию: доказанные OUTPUT из evidence, присутствующие в схеме)
    SIMULIDE_TEST_INPUTS_JSON       JSON-список цифровых событий (только через подключённые Voltage Source)
    SIMULIDE_TEST_SERIAL_INPUTS_JSON JSON-список строк UART-ввода (только при SerialTerm под baud из evidence)
    SIMULIDE_TEST_REQUIRED_OUTPUTS  обязательные выходные pinid через запятую
    SIMULIDE_TEST_OUTPUT_DIR        каталог отчёта (по умолчанию временный каталог pytest)
    SIMULIDE_TEST_PROJECT_DIR       проект: отчёт регистрируется в ArtifactRegistry
    SIMULIDE_TEST_DURATION_S        длительность сценария, секунд (по умолчанию 2.0)
    SIMULIDE_TEST_TOLERANCE_S       допуск сравнения каналов, секунд (по умолчанию 0.01)
    SIMULIDE_TEST_SKIP_SAME_HEX=1   пропустить same-HEX контроль (не рекомендуется)

Чек-лист минимальной схемы и примеры команд: ``docs/simulide_e2e_test.md``.
"""
from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Optional

import pytest

from core.analysis.arduino_evidence import EvidenceBundle
from core.artifacts import VERDICT_FAIL, VERDICT_PASS
from core.emulator.simulide_automation import SimulIDEAutomation
from core.emulator.simulide_controller import SimulIDEError
from core.emulator.simulide_inspector import inspect_circuit
from core.emulator.simulide_sketch_verify import (
    SketchVerifyError,
    build_scenario_from_evidence,
    register_sketch_verification,
    verify_sketch_pair,
)

REQUIRED_ENV = (
    "SIMULIDE_RUNNER",
    "SIMULIDE_TEST_CIRCUIT",
    "SIMULIDE_TEST_ORIGINAL_HEX",
    "SIMULIDE_TEST_CANDIDATE_HEX",
    "SIMULIDE_TEST_EVIDENCE",
)


def _env(name: str) -> Optional[str]:
    value = os.environ.get(name, "").strip()
    return value or None


def _missing_required() -> list[str]:
    return [name for name in REQUIRED_ENV if not _env(name)]


def _path_env(name: str) -> Path:
    return Path(_env(name)).expanduser()


def _float_env(name: str, default: float) -> float:
    raw = _env(name)
    if raw is None:
        return default
    try:
        return float(raw)
    except ValueError:
        pytest.fail(f"{name} должно быть числом, получено: {raw!r}")


def _load_json_list(path: Optional[Path], env_name: str) -> list[dict]:
    if path is None:
        return []
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        pytest.fail(f"{env_name}: файл не читается как JSON: {exc}")
    if not isinstance(data, list):
        pytest.fail(f"{env_name}: ожидается JSON-список событий")
    return data


def _split_env(name: str) -> Optional[list[str]]:
    raw = _env(name)
    if raw is None:
        return None
    items = [part.strip() for part in raw.split(",") if part.strip()]
    return items or None


def _detect_circ_id(inventory) -> str:
    """CircId единственного MCU схемы; неоднозначность — явный fail с подсказкой."""
    mcu_pins = inventory.get("mcu_pins") or {}
    circ_ids = sorted(str(k) for k in mcu_pins.keys())
    if len(circ_ids) == 1:
        return circ_ids[0]
    pytest.fail(
        "SIMULIDE_TEST_CIRC_ID не задан, и в схеме не ровно один MCU "
        f"(найдено: {circ_ids or 'ни одного'}). Задайте CircId MCU явно."
    )


def _automation_or_fail(runner: Path) -> SimulIDEAutomation:
    try:
        return SimulIDEAutomation(runner)
    except SimulIDEError as exc:
        pytest.fail(
            f"SIMULIDE_RUNNER не годится ({runner}): {exc}. "
            "Нужна managed-сборка SimulIDE с протоколом --mcu-ide-* "
            "(штатный SimulIDE его не поддерживает)."
        )


@pytest.mark.skipif(not _env("SIMULIDE_RUNNER"),
                    reason="не задан SIMULIDE_RUNNER (managed-сборка SimulIDE)")
def test_simulide_runner_capabilities():
    """Быстрый префлайт: раннер отвечает по протоколу и заявляет нужный MCU."""
    runner = _path_env("SIMULIDE_RUNNER")
    automation = _automation_or_fail(runner)
    try:
        caps = automation.capabilities()
    except SimulIDEError as exc:
        pytest.fail(
            f"Managed-раннер {runner} не прошёл capabilities: {exc}. "
            "Проверьте, что это именно managed-сборка с протоколом --mcu-ide-*."
        )
    mcu = _env("SIMULIDE_TEST_MCU") or "atmega328p"
    declared = [str(x) for x in caps.get("mcus", [])]
    assert mcu.lower() in [x.lower() for x in declared], (
        f"Runner не заявил поддержку MCU {mcu!r}; заявлено: {declared}. "
        "Задайте SIMULIDE_TEST_MCU именем из этого списка."
    )


@pytest.mark.skipif(bool(_missing_required()),
                    reason="не заданы обязательные env: " + ", ".join(REQUIRED_ENV))
def test_simulide_e2e_pair_real_run(tmp_path):
    """Полный прогон пары HEX на реальной схеме пользователя (тот же путь, что CLI)."""
    from core.artifacts import ArtifactRegistry

    runner = _path_env("SIMULIDE_RUNNER")
    circuit = _path_env("SIMULIDE_TEST_CIRCUIT")
    original_hex = _path_env("SIMULIDE_TEST_ORIGINAL_HEX")
    candidate_hex = _path_env("SIMULIDE_TEST_CANDIDATE_HEX")
    evidence_path = _path_env("SIMULIDE_TEST_EVIDENCE")
    for label, path in (("SIMULIDE_TEST_CIRCUIT", circuit),
                        ("SIMULIDE_TEST_ORIGINAL_HEX", original_hex),
                        ("SIMULIDE_TEST_CANDIDATE_HEX", candidate_hex),
                        ("SIMULIDE_TEST_EVIDENCE", evidence_path)):
        assert path.is_file(), f"{label}: файл не найден: {path}"

    _automation_or_fail(runner)  # файл раннера существует и вообще запускаем как процесс

    try:
        evidence = EvidenceBundle.from_dict(
            json.loads(evidence_path.read_text(encoding="utf-8")))
        inventory = inspect_circuit(circuit)
    except (OSError, ValueError) as exc:
        pytest.fail(f"evidence/схема не загрузились: {exc}")

    circ_id = _env("SIMULIDE_TEST_CIRC_ID") or _detect_circ_id(inventory)
    mcu = _env("SIMULIDE_TEST_MCU") or "atmega328p"
    try:
        scenario, proposal = build_scenario_from_evidence(
            evidence, inventory, circ_id,
            duration_s=_float_env("SIMULIDE_TEST_DURATION_S", 2.0),
            tolerance_s=_float_env("SIMULIDE_TEST_TOLERANCE_S", 0.01),
            channels=_split_env("SIMULIDE_TEST_CHANNELS"),
            input_events=_load_json_list(
                Path(_env("SIMULIDE_TEST_INPUTS_JSON")).expanduser()
                if _env("SIMULIDE_TEST_INPUTS_JSON") else None,
                "SIMULIDE_TEST_INPUTS_JSON"),
            serial_inputs=_load_json_list(
                Path(_env("SIMULIDE_TEST_SERIAL_INPUTS_JSON")).expanduser()
                if _env("SIMULIDE_TEST_SERIAL_INPUTS_JSON") else None,
                "SIMULIDE_TEST_SERIAL_INPUTS_JSON") or None,
            required_outputs=_split_env("SIMULIDE_TEST_REQUIRED_OUTPUTS"),
        )
    except (SketchVerifyError, ValueError, OSError) as exc:
        pytest.fail(
            f"Сценарий не собран из evidence+схемы: {exc}. "
            "Сверьте SIMULIDE_TEST_CIRC_ID/каналы и чек-лист в docs/simulide_e2e_test.md."
        )

    output_dir = (Path(_env("SIMULIDE_TEST_OUTPUT_DIR")).expanduser()
                  if _env("SIMULIDE_TEST_OUTPUT_DIR") else tmp_path / "simulide_e2e")
    try:
        report = verify_sketch_pair(
            runner, circuit, circ_id, mcu, original_hex, candidate_hex,
            scenario, output_dir,
            same_hex_control=_env("SIMULIDE_TEST_SKIP_SAME_HEX") != "1",
            proposal=proposal)
    except SimulIDEError as exc:
        pytest.fail(f"Managed-раннер отказал до прогона: {exc}")

    project_dir = _env("SIMULIDE_TEST_PROJECT_DIR")
    if project_dir:
        registry = ArtifactRegistry.load(Path(project_dir).expanduser())
        artifact_id = register_sketch_verification(registry, report)
        if artifact_id:
            registry.save()

    verdict = report.get("verdict")
    assert verdict in (VERDICT_PASS, VERDICT_FAIL), (
        f"Реальный прогон не состоялся (verdict={verdict}): {report.get('detail')}. "
        f"Отчёт: {report.get('report_path')}. "
        "NOT_VERIFIED здесь — это настоящая проблема связки "
        "(раннер/схема/сценарий), разберитесь по detail в отчёте."
    )
    assert Path(report["report_path"]).is_file(), report.get("report_path")
    if _env("SIMULIDE_TEST_SKIP_SAME_HEX") != "1":
        assert report.get("same_hex_control"), (
            "same-HEX контроль отсутствует в отчёте при включённом контроле"
        )
