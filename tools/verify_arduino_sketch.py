#!/usr/bin/env python3
"""Headless SimulIDE-мастер для сгенерированного скетча (R7).

Примеры:
  python tools/verify_arduino_sketch.py \
      --circuit schema.sim1 --circ-id mega328-109 --mcu atmega328p \
      --original backup/original_firmware.hex \
      --candidate verification/arduino/output/demo.ino.hex \
      --evidence reconstructed_src/sketch/demo/evidence.json \
      --runner /path/to/managed-simulide --output-dir verification/simulide/sketch

Каналы предлагаются из evidence (доказанные OUTPUT-пины, присутствующие
в схеме); цифровые входы — только файлом событий через подключённые
Voltage Source; строки UART — только явным файлом. Схему пользователя
инструмент не правит. Коды выхода: 0 = PASS выбранных каналов,
1 = FAIL, 2 = NOT_VERIFIED.
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from core.analysis.arduino_evidence import EvidenceBundle
from core.artifacts import ArtifactRegistry
from core.emulator.simulide_inspector import inspect_circuit
from core.emulator.simulide_sketch_verify import (
    SketchVerifyError, build_scenario_from_evidence, register_sketch_verification,
    verify_sketch_pair,
)


def _load_json_list(path: Path | None, flag: str) -> list[dict]:
    if path is None:
        return []
    data = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(data, list):
        raise SystemExit(f"{flag}: ожидается JSON-список событий")
    return data


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--circuit", type=Path, required=True)
    parser.add_argument("--circ-id", required=True, help="CircId MCU в схеме, напр. mega328-109")
    parser.add_argument("--mcu", default="atmega328p", help="имя MCU для runner (capabilities), напр. atmega328p")
    parser.add_argument("--original", type=Path, required=True)
    parser.add_argument("--candidate", type=Path, required=True, help="HEX сгенерированного скетча")
    parser.add_argument("--evidence", type=Path, required=True, help="evidence.json из этапа R2/R3")
    parser.add_argument("--runner", type=Path, required=True, help="управляемая сборка SimulIDE (не штатная)")
    parser.add_argument("--output-dir", type=Path, required=True)
    parser.add_argument("--project-dir", type=Path, default=None,
                        help="если задан — отчёт регистрируется в artifacts.json проекта")
    parser.add_argument("--duration-s", type=float, default=2.0)
    parser.add_argument("--tolerance-s", type=float, default=0.01)
    parser.add_argument("--timing-tolerance-s", type=float, default=None,
                        help="явный допуск по времени TX-байтов UART (без него время не сравнивается)")
    parser.add_argument("--channels", default="",
                        help="каналы pinid через запятую (пусто — все доказанные OUTPUT из схемы)")
    parser.add_argument("--inputs-json", type=Path, default=None,
                        help="JSON-список {time_s,pinid,value} только для подключённых Voltage Source")
    parser.add_argument("--serial-inputs-json", type=Path, default=None,
                        help="JSON-список {time_s,text} для SerialTerm (команды не выдумываются)")
    parser.add_argument("--required-outputs", default="",
                        help="ожидаемые фрагменты UART через запятую")
    parser.add_argument("--skip-same-hex", action="store_true",
                        help="пропустить same-HEX контроль (не рекомендуется)")
    args = parser.parse_args(argv)

    try:
        evidence_data = json.loads(args.evidence.read_text(encoding="utf-8"))
        evidence = EvidenceBundle.from_dict(evidence_data)
        inventory = inspect_circuit(args.circuit)
        scenario, proposal = build_scenario_from_evidence(
            evidence, inventory, args.circ_id,
            duration_s=args.duration_s, tolerance_s=args.tolerance_s,
            timing_tolerance_s=args.timing_tolerance_s,
            channels=[c.strip() for c in args.channels.split(",") if c.strip()] or None,
            input_events=_load_json_list(args.inputs_json, "--inputs-json"),
            serial_inputs=_load_json_list(args.serial_inputs_json, "--serial-inputs-json") or None,
            required_outputs=[c.strip() for c in args.required_outputs.split(",") if c.strip()] or None,
        )
    except (SketchVerifyError, ValueError, OSError) as exc:
        print(f"NOT_VERIFIED (сценарий не собран): {exc}", file=sys.stderr)
        return 2

    print("Предложение мастера:")
    print(f"  каналов: {len(proposal['channels'])} {sorted(proposal['channels'])}")
    for skipped in proposal["skipped_pins"]:
        print(f"  пропущен пин {skipped['pin']}: {skipped['why']}")
    for note in proposal["notes"]:
        print(f"  · {note}")
    if proposal.get("serial"):
        print(f"  UART: SerialTerm {proposal['serial']['terminal_id']} @ {proposal['serial']['baudrate']}")

    report = verify_sketch_pair(
        args.runner, args.circuit, args.circ_id, args.mcu,
        args.original, args.candidate, scenario, args.output_dir,
        same_hex_control=not args.skip_same_hex, proposal=proposal)
    print(f"\nВердикт: {report['verdict']} — {report['detail']}")
    print(f"Отчёт: {report.get('report_path', '')}")
    if args.project_dir:
        registry = ArtifactRegistry.load(args.project_dir)
        artifact_id = register_sketch_verification(registry, report)
        if artifact_id:
            registry.save()
            print(f"Зарегистрировано в artifacts.json проекта: {artifact_id}")
    return {"PASS": 0, "FAIL": 1}.get(report["verdict"], 2)


if __name__ == "__main__":
    raise SystemExit(main())
