# core/emulator/simulide_sketch_verify.py
"""SimulIDE-мастер для сгенерированного скетча (реформа R7, план §12).

Сценарий собирается из EvidenceBundle + инвентаризации конкретной схемы
пользователя, но мастер **не правит схему** и не выдумывает воздействия:

- VCD-каналы предлагаются только для доказанных OUTPUT-пинов, чей точный
  pinid MCU реально присутствует в схеме; отсутствующие пины перечислены
  в предложении как пропущенные (их канал останется `NOT_VERIFIED`).
- Цифровые входы разрешены только через уже подключённый `Voltage Source`
  на той же сети; события задаёт вызывающий (пользователь), не генератор.
- UART0-блок возможен только если evidence доказал `Serial.begin(baud)`,
  в схеме есть `SerialTerm` с тем же baudrate, и вызывающий явно дал
  строки ввода. Команды никогда не изобретаются из прошивки.
- Итоговый сценарий обязательно проходит существующий строгий
  `validate_scenario` (неизвестные pinid/baud/поля отклоняются до запуска).

Запуск пары HEX идёт через управляемый runner (`SimulIDEAutomation`),
плюс обязательный same-HEX контроль кандидата: два запуска одного HEX
обязаны совпасть, иначе вердикт — `NOT_VERIFIED` (прибор нестабилен),
а не PASS/FAIL поведения. Отчёт пишется в отдельный JSON и может быть
зарегистрирован в `ArtifactRegistry` с входными SHA пары HEX и схемы,
поэтому правка скетча/схемы сделает вердикт `STALE`.

Qt-независимый модуль: GUI-диалог только подтверждает предложение.
"""
from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Mapping, Optional

from core.analysis.arduino_evidence import EvidenceBundle
from core.artifacts import (
    KIND_SIMULIDE_REPORT, VERDICT_FAIL, VERDICT_NOT_VERIFIED, VERDICT_PASS,
    sha256_file, sha256_text,
)
from core.emulator.simulide_automation import SimulIDEAutomation, validate_scenario
from core.emulator.simulide_controller import SimulIDEError

SKETCH_VERIFY_GENERATOR = "simulide_sketch_verify"
SKETCH_VERIFY_GENERATOR_VERSION = "1"


class SketchVerifyError(ValueError):
    """Предложение сценария не может быть собрано надёжно (fail-closed)."""


def _as_bundle(evidence: EvidenceBundle | Mapping[str, Any]) -> EvidenceBundle:
    return evidence if isinstance(evidence, EvidenceBundle) else EvidenceBundle.from_dict(evidence)


def _mcu_pin_labels(inventory: Mapping[str, Any], circ_id: str) -> dict[str, str]:
    """метка пина (PORTB5/PB5) -> точный pinid этого MCU в схеме."""
    result: dict[str, str] = {}
    for entry in (inventory.get("mcu_pins") or {}).get(circ_id, []) or []:
        label = str(entry.get("pin") or "")
        pinid = str(entry.get("pinid") or "")
        if label and pinid:
            result[label.upper()] = pinid
    return result


def _pinid_for_port_bit(labels: Mapping[str, str], port: str, bit: int) -> Optional[str]:
    for candidate in (f"PORT{port}{bit}", f"P{port}{bit}"):
        if candidate.upper() in labels:
            return labels[candidate.upper()]
    return None


def _net_components(inventory: Mapping[str, Any], pinid: str) -> set[str]:
    for net in inventory.get("nets") or []:
        if pinid in (net.get("pins") or []):
            return set(net.get("components") or [])
    return set()


def _component_types(inventory: Mapping[str, Any]) -> dict[str, str]:
    return {str(c.get("id")): str(c.get("type")) for c in inventory.get("components") or []}


def voltage_source_pinids(inventory: Mapping[str, Any]) -> set[str]:
    """pinid-ы, чья сеть содержит подключённый Voltage Source (единственный разрешённый цифровой вход)."""
    types = _component_types(inventory)
    sources = {cid for cid, kind in types.items() if kind == "Voltage Source"}
    if not sources:
        return set()
    allowed: set[str] = set()
    for net in inventory.get("nets") or []:
        if sources & set(net.get("components") or []):
            allowed.update(net.get("pins") or [])
    return allowed


def find_serial_terminals(inventory: Mapping[str, Any], baud: int) -> list[dict[str, Any]]:
    """SerialTerm схемы с точно совпадающим baudrate (свойство — с единицей измерения)."""
    matches = []
    for component in inventory.get("components") or []:
        if component.get("type") != "SerialTerm":
            continue
        raw = str((component.get("properties") or {}).get("Baudrate", ""))
        if raw.split(" ", 1)[0] == str(int(baud)):
            matches.append(component)
    return matches


def build_scenario_from_evidence(
    evidence: EvidenceBundle | Mapping[str, Any],
    inventory: Mapping[str, Any],
    circ_id: str,
    *,
    duration_s: float = 2.0,
    tolerance_s: float = 0.01,
    timing_tolerance_s: Optional[float] = None,
    channels: Optional[list[str]] = None,
    input_events: Optional[list[dict[str, Any]]] = None,
    serial_inputs: Optional[list[dict[str, Any]]] = None,
    required_outputs: Optional[list[str]] = None,
    capture_from_s: float = 0.0,
) -> tuple[dict[str, Any], dict[str, Any]]:
    """Собирает и валидирует сценарий; возвращает (scenario, proposal_report).

    `channels=None` — все доказанные OUTPUT-пины, присутствующие в схеме.
    Явный список pinid обязан существовать в схеме, иначе отказ до запуска.
    """
    bundle = _as_bundle(evidence)
    if circ_id not in {str(m.get("CircId")) for m in inventory.get("mcus") or []}:
        raise SketchVerifyError(f"MCU {circ_id!r} отсутствует в схеме.")
    labels = _mcu_pin_labels(inventory, circ_id)
    proposal: dict[str, Any] = {
        "circ_id": circ_id,
        "channels": {},
        "skipped_pins": [],
        "notes": [],
        "serial": None,
    }

    if channels is not None:
        known_pinids = set(labels.values())
        for pinid in channels:
            if pinid not in known_pinids:
                raise SketchVerifyError(
                    f"Канал {pinid!r} не является пином выбранного MCU в этой схеме.")
        channel_map = {pinid: pinid for pinid in channels}
    else:
        channel_map = {}
        seen: set[str] = set()
        for call in bundle.generating_api_calls():
            if call.get("api") != "pinMode" or call.get("mode") != "OUTPUT":
                continue
            port, bit = call.get("port"), call.get("bit")
            label = call.get("pin_label") or "?"
            if not isinstance(port, str) or not isinstance(bit, int):
                proposal["skipped_pins"].append(
                    {"pin": label, "why": "нет доказанного порта/бита в evidence"})
                continue
            pinid = _pinid_for_port_bit(labels, port, bit)
            if pinid is None:
                proposal["skipped_pins"].append(
                    {"pin": label, "why": f"пин P{port}{bit} отсутствует в схеме {circ_id}"})
                continue
            if pinid not in seen:
                seen.add(pinid)
                channel_map[pinid] = pinid
    proposal["channels"] = dict(channel_map)
    if not channel_map:
        raise SketchVerifyError(
            "Нет ни одного наблюдаемого канала: ни один доказанный OUTPUT-пин "
            "не присутствует в схеме. Добавьте LED/Probe на доказанные пины "
            "или выберите каналы явно.")

    # Цифровые входы — только Voltage Source на той же сети, события от пользователя.
    events = list(input_events or [])
    if events:
        allowed = voltage_source_pinids(inventory)
        for event in events:
            pinid = str(event.get("pinid") or "")
            if pinid not in allowed:
                raise SketchVerifyError(
                    f"Вход {pinid!r} не подключён к Voltage Source в схеме: "
                    "мастер не правит схему пользователя.")
    proposal["input_events"] = events

    scenario: dict[str, Any] = {
        "duration_s": float(duration_s),
        "tolerance_s": float(tolerance_s),
        "inputs": events,
        "channels": dict(channel_map),
    }

    # UART0 — только при доказанном Serial.begin, совпадающем SerialTerm и явных строках.
    serial_begin = next(
        (c for c in bundle.generating_api_calls() if c.get("api") == "Serial.begin" and c.get("baud")),
        None)
    if serial_begin is not None:
        baud = int(serial_begin["baud"])
        terminals = find_serial_terminals(inventory, baud)
        if len(terminals) != 1:
            proposal["notes"].append(
                f"Serial.begin({baud}) доказан, но в схеме {len(terminals)} SerialTerm "
                f"с этим baudrate — UART-канал не включён (NOT_VERIFIED).")
        elif not serial_inputs:
            proposal["notes"].append(
                "SerialTerm найден, но строки ввода не заданы пользователем — "
                "UART-блок не включён, команды не выдумываются.")
        else:
            serial_block: dict[str, Any] = {
                "terminal_id": str(terminals[0]["id"]),
                "baudrate": baud,
                "capture_from_s": float(capture_from_s),
                "inputs": list(serial_inputs),
                "required_outputs": list(required_outputs or []),
            }
            if timing_tolerance_s is not None:
                serial_block["timing_tolerance_s"] = float(timing_tolerance_s)
            scenario["serial"] = serial_block
            proposal["serial"] = {"terminal_id": serial_block["terminal_id"], "baudrate": baud,
                                  "inputs": len(serial_inputs)}
    elif serial_inputs:
        proposal["notes"].append(
            "Строки UART заданы, но Serial.begin в доказательствах не доказан — UART-блок не включён.")

    # Финальный строгий валидатор существующего протокола (pinid/baud/проводка).
    try:
        validated = validate_scenario(scenario, dict(inventory), circ_id)
    except SimulIDEError as exc:
        raise SketchVerifyError(f"Сценарий отклонён валидатором SimulIDE: {exc}") from exc
    proposal["validated"] = True
    return validated, proposal


def interpret_automation_result(result: Mapping[str, Any]) -> str:
    """PASS выбранных каналов / FAIL / NOT_VERIFIED по отчёту automation.verify."""
    mismatches = result.get("mismatches") or result.get("mismatch_count")
    if result.get("matched_observations") is True and not mismatches:
        return VERDICT_PASS
    if mismatches or result.get("mismatch_count"):
        return VERDICT_FAIL
    if result.get("matched_observations") is False:
        return VERDICT_FAIL if result.get("mismatch_count") else VERDICT_NOT_VERIFIED
    return VERDICT_NOT_VERIFIED


def verify_sketch_pair(
    runner: str | Path,
    circuit: str | Path,
    circ_id: str,
    mcu: str,
    original_hex: str | Path,
    candidate_hex: str | Path,
    scenario: Mapping[str, Any],
    output_dir: str | Path,
    *,
    verify_fn: Optional[Callable[..., dict[str, Any]]] = None,
    same_hex_control: bool = True,
    candidate_stale_reason: str | None = None,
    proposal: Optional[Mapping[str, Any]] = None,
) -> dict[str, Any]:
    """Прогон пары + опциональный same-HEX контроль; всегда возвращает отчёт.

    `verify_fn(circuit, circ_id, mcu, first_hex, second_hex, scenario, out_dir)`
    инжектируется тестами; по умолчанию — `SimulIDEAutomation(runner).verify`.
    Отказ runner/валидатора превращается в `NOT_VERIFIED`, а не исключение.
    """
    report: dict[str, Any] = {
        "generator": SKETCH_VERIFY_GENERATOR,
        "generator_version": SKETCH_VERIFY_GENERATOR_VERSION,
        "created_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "circ_id": circ_id,
        "mcu": mcu,
        "scenario": dict(scenario),
        "proposal": dict(proposal or {}),
        "original_hex_sha256": sha256_file(original_hex) if Path(original_hex).is_file() else None,
        "candidate_hex_sha256": sha256_file(candidate_hex) if Path(candidate_hex).is_file() else None,
        "circuit_sha256": sha256_file(circuit) if Path(circuit).is_file() else None,
        "verdict": VERDICT_NOT_VERIFIED,
        "detail": "",
        "same_hex_control": None,
        "scope_note": "PASS означает совпадение только выбранных наблюдаемых каналов "
                      "(и UART, если задан) на этой схеме и сценарии; полная "
                      "эквивалентность прошивок не доказана.",
    }
    if candidate_stale_reason:
        report["detail"] = f"Кандидат устарел: {candidate_stale_reason} Пересоберите скетч."
        return _write_report(report, output_dir)
    if not Path(original_hex).is_file() or not Path(candidate_hex).is_file():
        report["detail"] = "Один из HEX пары отсутствует."
        return _write_report(report, output_dir)

    if verify_fn is None:
        automation = SimulIDEAutomation(runner)
        verify_fn = automation.verify

    out_root = Path(output_dir)
    try:
        pair = verify_fn(circuit, circ_id, mcu, original_hex, candidate_hex,
                         dict(scenario), out_root / "pair")
    except (SimulIDEError, OSError, ValueError) as exc:
        report["detail"] = f"Runner/валидатор отказал до вердикта: {exc}"
        return _write_report(report, output_dir)
    pair_report = pair.get("report") if isinstance(pair, Mapping) else None
    if not isinstance(pair_report, Mapping):
        report["detail"] = "Runner не вернул отчёт установленной формы."
        return _write_report(report, output_dir)
    report["pair_report_path"] = pair.get("report_path", "")
    report["pair"] = {
        "matched_observations": pair_report.get("matched_observations"),
        "mismatch_count": pair_report.get("mismatch_count"),
        "serial_matched": pair_report.get("serial_matched"),
    }
    verdict = interpret_automation_result(pair_report)

    if same_hex_control:
        try:
            same = verify_fn(circuit, circ_id, mcu, candidate_hex, candidate_hex,
                             dict(scenario), out_root / "same_hex")
            same_report = same.get("report") if isinstance(same, Mapping) else None
            same_ok = isinstance(same_report, Mapping) and interpret_automation_result(same_report) == VERDICT_PASS
            report["same_hex_control"] = {
                "matched_observations": (same_report or {}).get("matched_observations")
                if isinstance(same_report, Mapping) else None,
                "report_path": same.get("report_path", "") if isinstance(same, Mapping) else "",
                "stable": bool(same_ok),
            }
        except (SimulIDEError, OSError, ValueError) as exc:
            report["same_hex_control"] = {"stable": False, "detail": str(exc)}
            same_ok = False
        if not same_ok:
            report["verdict"] = VERDICT_NOT_VERIFIED
            report["detail"] = ("Same-HEX контроль нестабилен (два запуска одного HEX разошлись "
                                "или не завершились): вердикт пары не может быть PASS/FAIL поведения.")
            return _write_report(report, output_dir)

    report["verdict"] = verdict
    report["detail"] = {
        VERDICT_PASS: "Выбранные наблюдаемые каналы совпали в пределах допуска.",
        VERDICT_FAIL: "Наблюдаемые каналы разошлись (см. pair mismatches в отчёте runner).",
        VERDICT_NOT_VERIFIED: "Наблюдения неполны/неоднозначны (inconclusive) — совпадение не доказано.",
    }[verdict]
    return _write_report(report, output_dir)


def _write_report(report: dict[str, Any], output_dir: str | Path) -> dict[str, Any]:
    root = Path(output_dir)
    root.mkdir(parents=True, exist_ok=True)
    target = root / "sketch_verify_report.json"
    target.write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    report["report_path"] = str(target.resolve())
    return report


def register_sketch_verification(registry: Any, report: Mapping[str, Any]) -> Optional[str]:
    """Регистрирует отчёт и вердикт в реестре артефактов проекта.

    Входные SHA фиксируются сейчас: правка HEX пары или схемы сделает
    вердикт `STALE` через `ArtifactRegistry.verdict_for(...)`.
    """
    report_path = report.get("report_path")
    if not report_path or not Path(report_path).is_file():
        return None
    inputs = {
        "original_hex": str(report.get("original_hex_sha256") or ""),
        "candidate_hex": str(report.get("candidate_hex_sha256") or ""),
        "circuit": str(report.get("circuit_sha256") or ""),
        "scenario": sha256_text(json.dumps(report.get("scenario") or {}, sort_keys=True, ensure_ascii=False)),
    }
    artifact = registry.register_file(
        KIND_SIMULIDE_REPORT, Path(report_path), inputs=inputs,
        generator=SKETCH_VERIFY_GENERATOR,
        generator_version=SKETCH_VERIFY_GENERATOR_VERSION,
        mcu=str(report.get("mcu") or ""),
        status="ok" if report.get("verdict") == VERDICT_PASS else "candidate",
        meta={"circ_id": str(report.get("circ_id") or "")})
    registry.record_verification(
        artifact.id, "simulide_sketch_io", str(report.get("verdict") or VERDICT_NOT_VERIFIED),
        detail=str(report.get("detail") or ""), inputs=inputs)
    return artifact.id


def make_pipeline_verifier(
    runner: str | Path,
    circuit: str | Path,
    circ_id: str,
    mcu: str,
    inventory: Mapping[str, Any],
    output_dir: str | Path,
    *,
    duration_s: float = 2.0,
    tolerance_s: float = 0.01,
    timing_tolerance_s: Optional[float] = None,
    serial_inputs: Optional[list[dict[str, Any]]] = None,
    required_outputs: Optional[list[str]] = None,
    verify_fn: Optional[Callable[..., dict[str, Any]]] = None,
    registry: Any = None,
) -> Callable[..., dict[str, Any]]:
    """Адаптер под `PipelineOptions.simulide_verifier(original, candidate, evidence)`."""

    def _verify(original_hex: Any, candidate_hex: Any, evidence: Any) -> dict[str, Any]:
        try:
            scenario, proposal = build_scenario_from_evidence(
                evidence, inventory, circ_id, duration_s=duration_s,
                tolerance_s=tolerance_s, timing_tolerance_s=timing_tolerance_s,
                serial_inputs=serial_inputs, required_outputs=required_outputs)
        except SketchVerifyError as exc:
            return {"verdict": VERDICT_NOT_VERIFIED, "detail": str(exc)}
        report = verify_sketch_pair(
            runner, circuit, circ_id, mcu, original_hex, candidate_hex,
            scenario, output_dir, verify_fn=verify_fn, proposal=proposal)
        if registry is not None:
            try:
                register_sketch_verification(registry, report)
            except Exception:
                pass  # реестр — дополнение, вердикт уже в отчёте
        return {"verdict": report["verdict"], "detail": report["detail"], "report": report}

    return _verify
