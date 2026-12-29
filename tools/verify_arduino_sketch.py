#!/usr/bin/env python3
"""Верификация пары HEX в SimulIDE по evidence-сценарию (реформа R7).

Оборачивает `core.emulator.simulide_sketch_verify.verify_sketch_pair`:
сценарий строится только из evidence + конкретной схемы пользователя
(каналы — доказанные OUTPUT-пины, присутствующие в схеме; UART — только
при доказанном Serial.begin). Отчёт пишется в
`<output-dir>/sketch_verify_report.json`; при заданном `--project-dir`
вердикт регистрируется в `artifacts.json` проекта (повторная проверка
после правки HEX даст STALE через ArtifactRegistry).

Коды возврата: 0 — PASS; 1 — FAIL или NOT_VERIFIED (верификация
выполнена, пара не подтверждена); 2 — ошибка входа (нет файлов,
невалидный evidence, MCU отсутствует в схеме).
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from core.analysis.arduino_evidence import EvidenceBundle
from core.emulator.simulide_inspector import inspect_circuit
from core.emulator.simulide_sketch_verify import (
    build_scenario_from_evidence,
    register_sketch_verification,
    verify_sketch_pair,
)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Верификация пары HEX (оригинал/кандидат) в SimulIDE "
                    "по сценарию из evidence.")
    parser.add_argument("--circuit", required=True, help="файл схемы (.sim1)")
    parser.add_argument("--circ-id", required=True, help="CircId MCU в схеме")
    parser.add_argument("--mcu", required=True, help="тип MCU, напр. atmega328p")
    parser.add_argument("--original", required=True, help="исходный HEX")
    parser.add_argument("--candidate", required=True, help="HEX кандидата (скетч)")
    parser.add_argument("--evidence", required=True, help="evidence.json (EvidenceBundle)")
    parser.add_argument("--runner", required=True,
                        help="исполняемый runner SimulIDE (протокол mcu-ide-simulide-runner-v1)")
    parser.add_argument("--output-dir", required=True, help="каталог отчёта")
    parser.add_argument("--duration-s", type=float, default=None,
                        help="длительность сценария, с (по умолчанию 2.0)")
    parser.add_argument("--project-dir", default=None,
                        help="каталог проекта для регистрации вердикта в artifacts.json")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        evidence_data = json.loads(Path(args.evidence).read_text(encoding="utf-8"))
        bundle = EvidenceBundle.from_dict(evidence_data)
        inventory = inspect_circuit(args.circuit)
        scenario, proposal = build_scenario_from_evidence(
            bundle, inventory, args.circ_id,
            **({"duration_s": float(args.duration_s)}
               if args.duration_s is not None else {}))
    except Exception as exc:
        print(f"Ошибка входа: {exc}", file=sys.stderr)
        return 2

    report = verify_sketch_pair(
        args.runner, args.circuit, args.circ_id, args.mcu,
        args.original, args.candidate, scenario, args.output_dir,
        proposal=proposal)

    if args.project_dir:
        try:
            from core.artifacts import ArtifactRegistry

            registry = ArtifactRegistry.load(Path(args.project_dir))
            if register_sketch_verification(registry, report):
                registry.save()
        except Exception as exc:  # отчёт уже записан; реестр — дополнение
            print(f"Предупреждение: вердикт не зарегистрирован: {exc}", file=sys.stderr)

    verdict = str(report.get("verdict") or "")
    print(f"Verdict: {verdict}")
    if report.get("report_path"):
        print(f"Report: {report['report_path']}")
    return 0 if verdict == "PASS" else 1


if __name__ == "__main__":
    raise SystemExit(main())
