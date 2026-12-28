#!/usr/bin/env python3
"""Headless последовательная реконструкция: ASM/HEX -> evidence -> скетч -> отчёт.

Примеры:
  python tools/reconstruct.py --asm firmware.asm --mcu atmega328p \
      --board uno_r3 --project-dir workspace/demo --build-sketch

  python tools/reconstruct.py --hex firmware.hex --mcu atmega2560 \
      --board mega_2560 --project-dir workspace/mega

HEX дизассемблируется штатным AVR-бэкендом (нужен avr-objdump); ASM берётся
как есть. Ни одна команда не ходит в сеть: сборка скетча — только локальный
arduino-cli с заранее установленным ядром.
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from core.arduino_compiler import ArduinoCliCompiler
from core.mcu_profiles import MCU_PROFILES, board_fqbn, get_mcu_profile
from core.pipeline import PipelineOptions, ReconstructionPipeline


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    source = parser.add_mutually_exclusive_group(required=True)
    source.add_argument("--asm", type=Path, help="готовый GNU ASM листинг")
    source.add_argument("--hex", type=Path, help="Intel HEX (нужен avr-objdump)")
    parser.add_argument("--mcu", default="atmega328p", help="тип МК, напр. atmega328p")
    parser.add_argument("--f-cpu", type=int, default=0, help="частота Гц (0 — из профиля)")
    parser.add_argument("--board", default="", help="board_id пресета, напр. uno_r3, mega_2560")
    parser.add_argument("--project-dir", type=Path, default=None,
                        help="каталог проекта для артефактов/отчёта (без него — только stdout)")
    parser.add_argument("--project-name", default="sketch",
                        help="имя скетча/каталога (без пути и пробелов)")
    parser.add_argument("--wrap-sketch", action="store_true",
                        help="обернуть в .ino даже без доказанного Arduino Core (с предупреждением)")
    parser.add_argument("--diagnostic-ir-cpp", action="store_true",
                        help="дополнительно VM-C++ из IR (ir_cpp_emitter): диагностика, не продуктовый C++")
    parser.add_argument("--diagnostic-semantic", action="store_true",
                        help="дополнительно семантический скетч (UNVERIFIED): диагностика, не продуктовый .ino")
    parser.add_argument("--build-sketch", action="store_true",
                        help="собрать скетч локальным arduino-cli после генерации")
    parser.add_argument("--mode", choices=["strict", "heuristic", "parallel"], default="parallel",
                        help="треки плана v2: strict / heuristic / parallel (по умолчанию)")
    parser.add_argument("--no-pseudo-c", action="store_true", help="не генерировать pseudo.c")
    parser.add_argument("--no-smt", action="store_true", help="не запускать SMT-проверку блоков (S3)")
    parser.add_argument("--smt-timeout-ms", type=int, default=5000,
                        help="таймаут SMT на блок, мс")
    parser.add_argument("--no-dread", action="store_true",
                        help="не запускать DREAD (лестница замен + хост-дифференциал + мутации)")
    parser.add_argument("--no-ready-sketch", action="store_true",
                        help="не собирать готовый скетч (S5) из merged-тел")
    parser.add_argument("--json-out", type=Path, default=None, help="куда записать JSON-отчёт")
    args = parser.parse_args(argv)

    if args.mcu not in MCU_PROFILES:
        parser.error(f"неизвестный MCU: {args.mcu}")
    profile = get_mcu_profile(args.mcu) or {}
    f_cpu = args.f_cpu or int(profile.get("f_cpu", 16_000_000))

    original_hex: Path | None = None
    if args.asm:
        raw_asm = args.asm.read_text(encoding="utf-8", errors="replace")
    else:
        original_hex = args.hex
        from core.backends.avr_backend import AVRBackend
        backend = AVRBackend()
        ok, missing = backend.check_tools()
        if not ok:
            print(f"AVR-бэкенд недоступен, не хватает: {', '.join(missing)}", file=sys.stderr)
            return 2
        parsed = backend.disassemble(args.hex, mcu_type=args.mcu)
        raw_asm = parsed.get("asm_text") or ""
        if not raw_asm:
            print("дизассемблирование не дало ASM", file=sys.stderr)
            return 2

    options = PipelineOptions(
        project_name=args.project_name,
        board_id=args.board,
        fqbn=board_fqbn(args.board) or "",
        generate_ir_cpp=args.diagnostic_ir_cpp,
        generate_sketch=True,
        generate_semantic=args.diagnostic_semantic,
        wrap_sketch_without_core=args.wrap_sketch,
        build_sketch=args.build_sketch,
        mode=args.mode,
        generate_pseudo_c=not args.no_pseudo_c,
        run_smt_blocks=not args.no_smt,
        smt_timeout_ms=args.smt_timeout_ms,
        run_dread=not args.no_dread,
        make_ready_sketch=not args.no_ready_sketch,
        original_hex=original_hex,
    )
    pipeline = ReconstructionPipeline(
        raw_asm, mcu_type=args.mcu, f_cpu=f_cpu,
        project_dir=args.project_dir,
        arduino_compiler=ArduinoCliCompiler.from_config(),
        options=options,
        progress_cb=lambda msg: print(f"  · {msg}", file=sys.stderr),
    )
    report = pipeline.run()
    print(report.render_text())
    print(f"Вердикт: {report.verdict}")
    if args.json_out:
        args.json_out.write_text(
            json.dumps(report.to_dict(), ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    return 0 if report.verdict == "PASS" else 1


if __name__ == "__main__":
    raise SystemExit(main())
