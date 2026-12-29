"""Фоновый поток MainWindow для долгих операций."""
from __future__ import annotations

import logging
from pathlib import Path
import threading

from PySide6.QtCore import QThread, Signal

from core.ai.firmware_agent import FirmwareAgent
from core.analysis.analysis_db import AnalysisDB
from core.analysis.pin_usage import build_pin_block
from core.analysis.static_analyzer import StaticAnalysisPipeline
from core.backends.rizin_backend import RizinBackend
from core.hardware_manager import HardwareManager


class PipelineWorker(QThread):
    progress = Signal(str)
    result_ready = Signal(dict)
    error = Signal(str)

    def __init__(self, action_name: str, progress_msg: str = "", **kwargs):
        super().__init__()
        self.action_name = action_name
        self.progress_msg = progress_msg
        self.kwargs = kwargs
        self.cancel_event = threading.Event()

    def request_cancel(self) -> None:
        self.cancel_event.set()
        self.requestInterruption()

    def _disassemble_sections_objdump(self, sections, mcu_type, search_dirs=None) -> str:
        """ASM-текст ELF-секций через objdump-бэкенд по архитектуре MCU.

        AVR специализированных путей требует: GenericObjdumpBackend AVR
        архитектурно не поддерживает, поэтому для AVR — AVRBackend, чей
        avr-objdump резолвится ToolchainFinder'ом, включая автоматическое
        обнаружение Arduino IDE 2.x и каталога Arduino15.
        """
        import tempfile as _tempfile

        from core.mcu_profiles import get_mcu_profile

        arch = str((get_mcu_profile(mcu_type) or {}).get("architecture") or "")
        if arch == "avr":
            from core.backends.avr_backend import AVRBackend

            custom_bin = str(search_dirs[0]) if search_dirs else None
            backend = AVRBackend(custom_bin_dir=custom_bin)
        else:
            from core.backends.objdump_backend import GenericObjdumpBackend

            backend = GenericObjdumpBackend(search_dirs=search_dirs)
        temp_root = getattr(self, "kwargs", {}).get("temp_root")
        if temp_root is not None:
            backend.temp_root = Path(temp_root)
        texts = []
        _root_dir = None
        if temp_root is not None:
            _root_path = Path(temp_root)
            _root_path.mkdir(parents=True, exist_ok=True)
            _root_dir = str(_root_path)
        with _tempfile.TemporaryDirectory(prefix="sig-extract-", dir=_root_dir) as tmp:
            for idx, section in enumerate(sections):
                seg_file = Path(tmp) / f"seg_{idx}.bin"
                seg_file.write_bytes(section.data)
                res_x = backend.disassemble(seg_file, mcu_type=mcu_type)
                texts.append(str(res_x.get("asm_text") or ""))
        return "\n".join(texts)

    def run(self):
        try:
            if self.progress_msg:
                self.progress.emit(self.progress_msg)

            if self.action_name == "disasm_verify":
                backend = self.kwargs["backend"]
                res = backend.round_trip_verify(
                    self.kwargs["orig_hex"],
                    self.kwargs["asm_out"],
                    self.kwargs["reasm_hex"],
                    self.kwargs.get("mcu_type", "atmega328p"),
                )
                self.result_ready.emit({
                    "type": "disasm_verify",
                    "backend_name": getattr(backend, "display_name", "backend"),
                    "result": res,
                })

            elif self.action_name == "reasm_verify":
                backend = self.kwargs["backend"]
                res = backend.verify_asm_file(
                    self.kwargs["orig_hex"],
                    self.kwargs["asm_file"],
                    self.kwargs["reasm_hex"],
                    mcu_type=self.kwargs.get("mcu_type", "atmega328p"),
                    segments=self.kwargs.get("segments"),
                )
                self.result_ready.emit({"type": "reasm_verify", "result": res})

            elif self.action_name == "ai_reconstruct":
                orchestrator = self.kwargs["orchestrator"]
                res = orchestrator.full_ai_pipeline(
                    self.kwargs["disasm_meta"],
                    self.kwargs.get("mcu_type", "atmega328p"),
                )
                self.result_ready.emit({"type": "ai_reconstruct", "result": res})

            elif self.action_name == "agent_run":
                agent: FirmwareAgent = self.kwargs["agent"]
                working_db: AnalysisDB = self.kwargs["working_db"]
                run_res = agent.run(
                    self.kwargs["goal"],
                    db=working_db,
                    raw_asm=self.kwargs.get("raw_asm", ""),
                    cpp_code=self.kwargs.get("cpp_code", ""),
                    mcu_type=self.kwargs.get("mcu_type", "atmega328p"),
                    read_only=bool(self.kwargs.get("read_only", False)),
                    inspector=self.kwargs.get("inspector"),
                    conversation_history=self.kwargs.get("conversation_history"),
                    cancel_check=lambda: self.cancel_event.is_set() or self.isInterruptionRequested(),
                    on_event=self.progress.emit,
                )
                self.result_ready.emit({
                    "type": "agent_run",
                    "result": {
                        "run": run_res,
                        "db_dict": working_db.to_dict(),
                        "goal": self.kwargs["goal"],
                        "review": bool(self.kwargs.get("review", False)),
                    },
                })

            elif self.action_name == "static_analyze":
                working_db: AnalysisDB = self.kwargs["working_db"]
                pipeline = StaticAnalysisPipeline()
                report = pipeline.run(
                    self.kwargs["raw_asm"],
                    working_db,
                    mcu_type=self.kwargs.get("mcu_type", "atmega328p"),
                    board_id=self.kwargs.get("board_id"),
                    f_cpu=self.kwargs.get("f_cpu"),
                    toolchain_bin_dir=self.kwargs.get("toolchain_bin_dir"),
                    inspector=self.kwargs.get("inspector"),
                    device_desc=self.kwargs.get("device_desc"),
                    signature_db=self.kwargs.get("signature_db"),
                    clear_previous_auto=True,
                    cancel_check=lambda: self.cancel_event.is_set() or self.isInterruptionRequested(),
                    progress_cb=self.progress.emit,
                )
                self.result_ready.emit({
                    "type": "static_analyze",
                    "result": {
                        "report": report,
                        "db_dict": working_db.to_dict(),
                    },
                })

            elif self.action_name == "check_syntax":
                compiler = self.kwargs["compiler"]
                res = dict(compiler.check_syntax(
                    self.kwargs["cpp_code"],
                    mcu_type=self.kwargs.get("mcu_type", "atmega328p"),
                    f_cpu=self.kwargs.get("f_cpu"),
                    extra_include_dirs=tuple(self.kwargs.get("include_dirs") or ()),
                    temp_root=self.kwargs.get("temp_root"),
                ))
                res["variant"] = self.kwargs.get("variant", "cpp")
                self.result_ready.emit({"type": "check_syntax", "result": res})

            elif self.action_name == "rizin_decompile":
                rz = RizinBackend(custom_rizin_path=self.kwargs.get("custom_rizin_path"))
                if self.kwargs.get("temp_root") is not None:
                    rz.temp_root = Path(self.kwargs["temp_root"])
                res = rz.decompile_function(
                    self.kwargs["firmware_path"],
                    int(self.kwargs["address"]),
                    mcu_type=self.kwargs.get("mcu_type", "atmega328p"),
                )
                self.result_ready.emit({"type": "rizin_decompile", "result": res})

            elif self.action_name == "rizin_import":
                rz = RizinBackend(custom_rizin_path=self.kwargs.get("custom_rizin_path"))
                if self.kwargs.get("temp_root") is not None:
                    rz.temp_root = Path(self.kwargs["temp_root"])
                res = rz.analyze_firmware(
                    self.kwargs["firmware_path"],
                    mcu_type=self.kwargs.get("mcu_type", "atmega328p"),
                    include_vars=True,
                    include_xrefs=True,
                    include_decompile=bool(self.kwargs.get("include_decompile", False)),
                )
                self.result_ready.emit({
                    "type": "rizin_import",
                    "result": res,
                    "include_decompile": bool(self.kwargs.get("include_decompile", False)),
                })

            elif self.action_name == "compile_cpp":
                compiler = self.kwargs["compiler"]
                res = dict(compiler.compile_cpp(
                    self.kwargs["cpp_code"],
                    self.kwargs["output_hex"],
                    mcu_type=self.kwargs.get("mcu_type", "atmega328p"),
                    f_cpu=self.kwargs.get("f_cpu"),
                    extra_include_dirs=tuple(self.kwargs.get("include_dirs") or ()),
                    temp_root=self.kwargs.get("temp_root"),
                ))
                res["variant"] = self.kwargs.get("variant", "cpp")
                self.result_ready.emit({"type": "compile_cpp", "result": res})

            elif self.action_name == "build_all_variants":
                from core.variant_build import build_all_variants

                report = build_all_variants(
                    self.kwargs["sketch_dir"], self.kwargs["build_dir"],
                    cpp_compiler=self.kwargs.get("cpp_compiler"),
                    arduino_compiler=self.kwargs.get("arduino_compiler"),
                    mcu_type=self.kwargs.get("mcu_type", "atmega328p"),
                    f_cpu=self.kwargs.get("f_cpu"),
                    board_id=self.kwargs.get("board_id", ""),
                    fqbn=self.kwargs.get("fqbn", ""),
                    original_sha256=self.kwargs.get("original_sha256"),
                    temp_root=self.kwargs.get("temp_root"))
                project_dir = self.kwargs.get("project_dir")
                if project_dir:
                    try:
                        from core.artifacts import KIND_HEX_BUILD, ArtifactRegistry

                        registry = ArtifactRegistry.load(Path(project_dir))
                        for _v in report.get("variants", []):
                            if _v.get("success") and _v.get("hex_path"):
                                registry.register_file(
                                    KIND_HEX_BUILD, _v["hex_path"],
                                    generator="variant_build",
                                    mcu=str(_v.get("mcu_type") or ""),
                                    meta={"variant": _v.get("name", "")})
                        registry.save()
                    except Exception:
                        pass  # реестр — дополнение; файлы и манифесты уже на диске
                self.result_ready.emit({"type": "build_all_variants", "result": report})

            elif self.action_name == "run_variant":
                from core.host_runner import run_variant_host

                res = run_variant_host(
                    self.kwargs.get("source_text", ""),
                    timeout_s=float(self.kwargs.get("timeout_s", 5.0)),
                    loop_calls=int(self.kwargs.get("loop_calls", 1)))
                res["variant"] = self.kwargs.get("variant", "")
                self.result_ready.emit({"type": "run_variant", "result": res})

            elif self.action_name == "install_libraries":
                # Явное действие пользователя (кнопка в «Зависимостях»): сеть —
                # только здесь и только по подтверждению. Имена валидируются
                # санитизатором, запуск без оболочки, с таймаутом.
                import subprocess as _sp
                import sys as _sys

                from core.dependencies import sanitize_library_names
                from core.toolchain_finder import ToolchainFinder

                names = sanitize_library_names(self.kwargs.get("libraries") or ())
                install_res: dict = {
                    "libraries": names, "success": False, "returncode": None,
                    "stdout": "", "stderr": "", "error": "",
                }
                cli = ToolchainFinder.find_tool("arduino-cli")
                if not names:
                    install_res["error"] = "Не выбрано ни одной библиотеки для установки."
                elif cli is None:
                    install_res["error"] = (
                        "arduino-cli не найден: установите Arduino IDE 2.x "
                        "(встроенный CLI находится автоматически) или укажите путь "
                        "в Настройки → Тулчейн.")
                else:
                    try:
                        proc = _sp.run(
                            [str(cli), "lib", "install", *names],
                            capture_output=True, text=True, errors="replace",
                            timeout=600,
                            creationflags=0x08000000 if _sys.platform == "win32" else 0)
                        install_res["returncode"] = proc.returncode
                        install_res["success"] = proc.returncode == 0
                        install_res["stdout"] = (proc.stdout or "")[-8000:]
                        install_res["stderr"] = (proc.stderr or "")[-8000:]
                        if proc.returncode != 0:
                            install_res["error"] = (
                                f"arduino-cli lib install завершился с кодом {proc.returncode}.")
                    except _sp.TimeoutExpired:
                        install_res["error"] = "Установка библиотек превысила таймаут (600 с)."
                    except OSError as exc:
                        install_res["error"] = f"Не удалось запустить arduino-cli: {exc}"
                self.result_ready.emit(
                    {"type": "install_libraries", "result": install_res})

            elif self.action_name == "profile_execution":
                from core.analysis.ir_program import build_ir_program
                from core.profiler import profile_execution

                _prog = build_ir_program(
                    self.kwargs.get("raw_asm", ""),
                    mcu_type=self.kwargs.get("mcu_type", "atmega328p"),
                    f_cpu=int(self.kwargs.get("f_cpu", 16_000_000)))
                _prof = profile_execution(
                    _prog, max_steps=int(self.kwargs.get("max_steps", 20000)))
                self.result_ready.emit({"type": "profile_execution", "result": _prof})

            elif self.action_name == "simulide_inventory":
                import json
                from core.emulator.simulide_inspector import inspect_circuit

                report = inspect_circuit(self.kwargs["circuit"])
                target = self.kwargs.get("report_path")
                if target:
                    target = Path(target)
                    target.parent.mkdir(parents=True, exist_ok=True)
                    target.write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
                self.result_ready.emit({"type": "simulide_inventory",
                                        "result": {"inventory": report, "report_path": str(target) if target else ""}})

            elif self.action_name in ("simulide_run", "simulide_compare"):
                import hashlib
                import json
                import uuid
                from datetime import datetime, timezone
                from core.emulator.simulide_controller import prepare_circuit, launch_circuit
                source_circuit = Path(self.kwargs["circuit"])
                template_sha256 = hashlib.sha256(source_circuit.read_bytes()).hexdigest()
                output_dir = Path(self.kwargs["output_dir"]) / uuid.uuid4().hex[:12]
                if self.action_name == "simulide_run":
                    firmware = [("selected", self.kwargs["firmware_path"])]
                else:
                    firmware = [("original", self.kwargs["original_hex"])]
                    if self.kwargs.get("reasm_hex"):
                        firmware.append(("reasm", self.kwargs["reasm_hex"]))
                    firmware.append(("reconstructed", self.kwargs["reconstructed_hex"]))
                suffix = Path(self.kwargs["circuit"]).suffix.lower()
                runs = [prepare_circuit(self.kwargs["circuit"], self.kwargs["circ_id"], path,
                                        self.kwargs["mcu_type"], output_dir / f"{label}{suffix}")
                        for label, path in firmware]
                if hashlib.sha256(source_circuit.read_bytes()).hexdigest() != template_sha256:
                    raise RuntimeError("Схема изменилась во время подготовки; повторите операцию.")
                from core.emulator.simulide_controller import frequency_hz
                from core.emulator.simulide_inspector import inspect_circuit
                inventory = inspect_circuit(source_circuit)
                selected_mcu = next((m for m in inventory["mcus"] if m["CircId"] == self.kwargs["circ_id"]), {})
                actual_hz = frequency_hz(runs[0]["frequency"])
                expected_hz = int(self.kwargs.get("f_cpu") or 0)
                clock_warning = (f"Частота схемы {runs[0]['frequency']} не совпадает с "
                                 f"частотой проекта {expected_hz} Hz. Проверьте тайминги."
                                 if actual_hz and expected_hz and actual_hz != expected_hz else "")
                flash_equal = {}
                if self.action_name == "simulide_compare":
                    flash_equal["original_vs_reconstructed"] = (runs[0]["flash_sha256"] == runs[-1]["flash_sha256"])
                    if len(runs) == 3:
                        flash_equal["original_vs_reasm"] = (runs[0]["flash_sha256"] == runs[1]["flash_sha256"])
                manifest = {"format": "simulide-preparation-v1", "prepared_at": datetime.now(timezone.utc).isoformat(),
                            "template_circuit": str(source_circuit.resolve()),
                            "template_sha256": template_sha256,
                            "mcu": self.kwargs["mcu_type"], "f_cpu": expected_hz,
                            "clock_warning": clock_warning, "runs": runs,
                            "circuit_configuration": inventory["circuit"],
                            "component_counts": inventory["component_counts"],
                            "selected_mcu": selected_mcu,
                            "connected_mcu_pins": [p["pin"] for p in inventory["mcu_pins"].get(self.kwargs["circ_id"], [])],
                            "observation_hints": [hint for hint in inventory["observation_hints"]
                                                  if hint["mcu"] == self.kwargs["circ_id"]],
                            "flash_equal": flash_equal, "simulation_observed": False,
                            "equivalence_proven": False}
                manifest_path = output_dir / "manifest.json"
                manifest_path.write_text(json.dumps(manifest, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
                if self.action_name == "simulide_run":
                    launch_circuit(self.kwargs["executable"], runs[0]["circuit"])
                self.result_ready.emit({"type": self.action_name,
                                        "result": {"runs": runs, "clock_warning": clock_warning,
                                                   "manifest": str(manifest_path),
                                                   "flash_equal": manifest["flash_equal"]}})

            elif self.action_name == "simulide_auto_verify":
                from core.emulator.simulide_automation import SimulIDEAutomation
                res = SimulIDEAutomation(self.kwargs["runner"]).verify(
                    self.kwargs["circuit"], self.kwargs["circ_id"], self.kwargs["mcu_type"],
                    self.kwargs["original_hex"], self.kwargs["reconstructed_hex"],
                    self.kwargs["scenario"], self.kwargs["output_dir"])
                self.result_ready.emit({"type": "simulide_auto_verify", "result": res})

            elif self.action_name == "simulide_auto_verify_terminal":
                import uuid
                from tools.verify_terminal_draft import verify_terminal_draft
                res = verify_terminal_draft(
                    runner=self.kwargs["runner"], circuit=self.kwargs["circuit"],
                    circ_id=self.kwargs["circ_id"], mcu=self.kwargs["mcu_type"],
                    original=self.kwargs["original_hex"], candidate=self.kwargs["reconstructed_hex"],
                    base=self.kwargs["scenario"], commands=self.kwargs["commands"],
                    marker=self.kwargs["marker"],
                    output=Path(self.kwargs["output_dir"]) / ('terminal-' + uuid.uuid4().hex[:12]))
                res["terminal_draft"] = True
                self.result_ready.emit({"type": "simulide_auto_verify", "result": res})

            elif self.action_name == "simulide_sketch_verify":
                from core.emulator.simulide_sketch_verify import verify_sketch_pair
                report = verify_sketch_pair(
                    self.kwargs["runner"], self.kwargs["circuit"], self.kwargs["circ_id"],
                    self.kwargs["mcu_type"], self.kwargs["original_hex"],
                    self.kwargs["candidate_hex"], self.kwargs["scenario"],
                    self.kwargs["output_dir"], proposal=self.kwargs.get("proposal"))
                project_dir = self.kwargs.get("project_dir")
                if project_dir:
                    try:
                        from core.artifacts import ArtifactRegistry
                        from core.emulator.simulide_sketch_verify import (
                            register_sketch_verification)
                        registry = ArtifactRegistry.load(Path(project_dir))
                        if register_sketch_verification(registry, report):
                            registry.save()
                    except Exception:
                        pass  # отчёт уже записан; реестр — дополнение
                self.result_ready.emit({"type": "simulide_sketch_verify", "result": report})

            elif self.action_name == "simulide_vcd_compare":
                import json
                import os
                import tempfile
                from datetime import datetime, timezone
                from core.emulator.simulide_vcd import compare_vcd

                report = compare_vcd(self.kwargs["original_vcd"], self.kwargs["reconstructed_vcd"],
                                     tolerance_s=self.kwargs["tolerance_s"])
                target = Path(self.kwargs["report_path"])
                target.parent.mkdir(parents=True, exist_ok=True)
                fd, tmp = tempfile.mkstemp(prefix=".vcd-", suffix=".json", dir=target.parent)
                try:
                    with os.fdopen(fd, "w", encoding="utf-8") as stream:
                        json.dump({"compared_at": datetime.now(timezone.utc).isoformat(), **report},
                                  stream, ensure_ascii=False, indent=2)
                        stream.write("\n")
                    os.replace(tmp, target)
                finally:
                    Path(tmp).unlink(missing_ok=True)
                self.result_ready.emit({"type": "simulide_vcd_compare",
                                        "result": {"report": report, "path": str(target)}})

            elif self.action_name == "simulide_traces":
                import json
                import os
                import tempfile
                from datetime import datetime, timezone
                from core.emulator.simulide_trace import compare_digital_traces

                report = compare_digital_traces(
                    self.kwargs["original_csv"], self.kwargs["reconstructed_csv"],
                    self.kwargs["tolerance_s"])
                target = Path(self.kwargs["report_path"])
                target.parent.mkdir(parents=True, exist_ok=True)
                fd, tmp = tempfile.mkstemp(prefix=".trace-", suffix=".json", dir=target.parent)
                try:
                    with os.fdopen(fd, "w", encoding="utf-8") as stream:
                        json.dump({"compared_at": datetime.now(timezone.utc).isoformat(), **report},
                                  stream, ensure_ascii=False, indent=2)
                        stream.write("\n")
                    os.replace(tmp, target)
                finally:
                    Path(tmp).unlink(missing_ok=True)
                self.result_ready.emit({"type": "simulide_traces",
                                        "result": {"report": report, "path": str(target)}})

            elif self.action_name == "verify_io":
                verifier = self.kwargs["verifier"]
                res = verifier.verify_io_equivalence(
                    self.kwargs["orig_hex"],
                    self.kwargs["rec_hex"],
                    mcu_type=self.kwargs.get("mcu_type", "atmega328p"),
                    f_cpu=self.kwargs.get("f_cpu"),
                )
                self.result_ready.emit({"type": "verify_io", "result": res})

            elif self.action_name == "pin_usage":
                self._run_pin_usage()

            elif self.action_name == "dump_mcu":
                hw: HardwareManager = self.kwargs["hardware"]
                port = self.kwargs["port"]
                mcu_type = self.kwargs["mcu_type"]
                programmer = self.kwargs["programmer"]
                baudrate = int(self.kwargs["baudrate"])
                check_sec = bool(self.kwargs.get("check_security", False))
                dump_eeprom_flag = bool(self.kwargs.get("dump_eeprom", False))
                touch_1200 = bool(self.kwargs.get("touch_1200_bps", False))
                tmp_out = Path(self.kwargs["temp_output"])
                tmp_eeprom = Path(self.kwargs["temp_eeprom"]) if self.kwargs.get("temp_eeprom") else None

                resolved_port = None
                touch_warnings: list[str] = []
                if touch_1200:
                    self.progress.emit(f"1200-bps сброс платы на {port}...")
                    t_res = hw.trigger_1200bps_touch(port)
                    if not t_res.get("success"):
                        self.result_ready.emit({
                            "type": "dump_mcu",
                            "result": {
                                "dump": {"success": False, "error": t_res.get("error", "Ошибка 1200-bps touch.")},
                                "security": None,
                                "eeprom": None,
                                "temp_output": str(tmp_out),
                                "temp_eeprom": str(tmp_eeprom) if tmp_eeprom else "",
                                "mcu_type": mcu_type,
                            },
                        })
                        return
                    resolved_port = str(t_res["port"])
                    if t_res.get("warning"):
                        touch_warnings.append(str(t_res["warning"]))

                security_res = None
                if check_sec:
                    security_res = hw.read_mcu_security_and_fuses(
                        port=port,
                        mcu_type=mcu_type,
                        programmer=programmer,
                        baudrate=baudrate,
                        include_fuses=True,
                        resolved_port=resolved_port,
                    )

                dump_res = hw.dump_flash(
                    port=port,
                    output_path=tmp_out,
                    mcu_type=mcu_type,
                    programmer=programmer,
                    baudrate=baudrate,
                    resolved_port=resolved_port,
                )

                eeprom_res = None
                if dump_res.get("success") and dump_eeprom_flag and tmp_eeprom is not None:
                    self.progress.emit("Чтение EEPROM через avrdude...")
                    eeprom_res = hw.dump_eeprom(
                        port=port,
                        output_path=tmp_eeprom,
                        mcu_type=mcu_type,
                        programmer=programmer,
                        baudrate=baudrate,
                        resolved_port=resolved_port,
                    )

                self.result_ready.emit({
                    "type": "dump_mcu",
                    "result": {
                        "dump": dump_res,
                        "security": security_res,
                        "eeprom": eeprom_res,
                        "touch_warnings": touch_warnings,
                        "temp_output": str(tmp_out),
                        "temp_eeprom": str(tmp_eeprom) if tmp_eeprom else "",
                        "mcu_type": mcu_type,
                        "board_id": self.kwargs.get("board_id"),
                        "f_cpu": self.kwargs.get("f_cpu"),
                    },
                })

            elif self.action_name == "flash_mcu":
                hw = self.kwargs["hardware"]
                res = hw.flash_firmware(
                    port=self.kwargs["port"],
                    firmware_path=self.kwargs["firmware_path"],
                    mcu_type=self.kwargs.get("mcu_type", "atmega328p"),
                    programmer=self.kwargs.get("programmer", "arduino"),
                    baudrate=int(self.kwargs.get("baudrate", 115200)),
                    verify=bool(self.kwargs.get("verify", True)),
                    disable_auto_erase=self.kwargs.get("disable_auto_erase"),
                    bootloader_size=self.kwargs.get("bootloader_size"),
                    allow_bootloader_overwrite=bool(self.kwargs.get("allow_bootloader_overwrite", False)),
                    touch_1200_bps=bool(self.kwargs.get("touch_1200_bps", False)),
                )
                self.result_ready.emit({
                    "type": "flash_mcu",
                    "result": {
                        "flash": res,
                        "mcu_type": self.kwargs.get("mcu_type", "atmega328p"),
                        "firmware_name": Path(self.kwargs["firmware_path"]).name,
                    },
                })

            elif self.action_name in ("arduino_evidence", "arduino_generate",
                                      "arduino_semantic", "auto_reconstruct"):
                self._run_arduino_pipeline()

            elif self.action_name == "arduino_compile":
                from core.arduino_compiler import ArduinoCliCompiler
                sketch_dir = Path(self.kwargs["sketch_dir"])
                sketch_dir.mkdir(parents=True, exist_ok=True)
                ino_text = self.kwargs.get("ino_text") or ""
                sketch_name = self.kwargs.get("sketch_name") or sketch_dir.name
                if ino_text.strip():
                    (sketch_dir / f"{sketch_name}.ino").write_text(ino_text, encoding="utf-8")
                compiler = ArduinoCliCompiler.from_config()
                res = compiler.compile_sketch(
                    sketch_dir,
                    self.kwargs.get("fqbn") or "",
                    self.kwargs["output_dir"],
                    original_sha256=self.kwargs.get("original_sha256") or None,
                    board_id=self.kwargs.get("board_id") or "",
                    staging_parent=self.kwargs.get("staging_parent") or None,
                )
                if res.get("hex_path"):
                    res["hex_path"] = str(res["hex_path"])
                if res.get("elf_path"):
                    res["elf_path"] = str(res["elf_path"])
                self.result_ready.emit({"type": "arduino_compile", "result": res})

            elif self.action_name == "extract_signatures_current":
                from core.analysis.ir_program import build_ir_program
                from core.analysis.signature_extractor import (
                    get_custom_signature_db_path,
                    merge_rules_into_file,
                    rules_from_ir_program,
                )

                program = build_ir_program(
                    self.kwargs["raw_asm"],
                    mcu_type=self.kwargs.get("mcu_type", "atmega328p"),
                    f_cpu=int(self.kwargs.get("f_cpu") or 16_000_000),
                )
                report_x = rules_from_ir_program(
                    program,
                    self.kwargs.get("names_by_addr") or {},
                    source=self.kwargs.get("source") or "текущая прошивка",
                    arch=self.kwargs.get("arch") or "avr",
                )
                target_x = Path(self.kwargs.get("target_path") or get_custom_signature_db_path())
                merge_x = merge_rules_into_file(target_x, report_x.rules)
                self.result_ready.emit({
                    "type": "extract_signatures",
                    "result": {
                        **report_x.to_dict(), **merge_x.to_dict(),
                        "rule_names": [r.name for r in report_x.rules],
                        "source": self.kwargs.get("source") or "текущая прошивка",
                    },
                })

            elif self.action_name == "extract_signatures_elf":
                from core.analysis.signature_extractor import (
                    extract_from_elf,
                    get_custom_signature_db_path,
                    merge_rules_into_file,
                )

                def _disasm_objdump(sections, mcu_type):
                    tc_bin = self.kwargs.get("toolchain_bin_dir")
                    search_dirs = [Path(tc_bin)] if tc_bin else None
                    return self._disassemble_sections_objdump(
                        sections, mcu_type, search_dirs=search_dirs)

                elf_kwargs = dict(
                    mcu_type=self.kwargs.get("mcu_type", "atmega328p"),
                    f_cpu=int(self.kwargs.get("f_cpu") or 16_000_000),
                    arch=self.kwargs.get("arch") or "avr",
                )
                try:
                    report_x = extract_from_elf(
                        self.kwargs["elf_path"], disassembler=_disasm_objdump, **elf_kwargs)
                except (RuntimeError, ValueError) as objdump_exc:
                    # objdump недоступен/не нашёл инструмент — пробуем capstone;
                    # если и его нет, показываем обе причины, а не только capstone.
                    try:
                        report_x = extract_from_elf(self.kwargs["elf_path"], **elf_kwargs)
                    except RuntimeError as cap_exc:
                        raise RuntimeError(
                            "ELF не удалось дизассемблировать ни одним способом:\n"
                            f"• objdump: {objdump_exc}\n"
                            f"• capstone: {cap_exc}\n"
                            "Установите capstone (pip install capstone) или убедитесь, что "
                            "приложение видит тулчейн AVR: Arduino IDE 2.x и каталог "
                            "Arduino15 находятся автоматически (Инструменты → Зависимости "
                            "показывает найденные пути; альтернатива — Настройки → Тулчейн)."
                        ) from cap_exc
                target_x = Path(self.kwargs.get("target_path") or get_custom_signature_db_path())
                merge_x = merge_rules_into_file(target_x, report_x.rules)
                self.result_ready.emit({
                    "type": "extract_signatures",
                    "result": {
                        **report_x.to_dict(), **merge_x.to_dict(),
                        "rule_names": [r.name for r in report_x.rules],
                        "source": Path(self.kwargs["elf_path"]).name,
                    },
                })

            elif self.action_name == "build_signature_corpus":
                import shutil as _shutil
                import tempfile as _tempfile

                from core.analysis.signature_corpus import (
                    ARDUINO_AVR_CORPUS,
                    generate_corpus,
                )
                from core.analysis.signature_extractor import (
                    extract_from_elf,
                    get_custom_signature_db_path,
                    merge_rules_into_file,
                )
                from core.arduino_compiler import ArduinoCliCompiler

                fqbn_x = self.kwargs.get("fqbn") or ""
                compiler_x = ArduinoCliCompiler.from_config()
                if not compiler_x.check_tools():
                    raise RuntimeError(compiler_x.doctor_hint(fqbn_x))
                mcu_x = self.kwargs.get("mcu_type", "atmega328p")
                f_cpu_x = int(self.kwargs.get("f_cpu") or 16_000_000)
                arch_x = self.kwargs.get("arch") or "avr"
                tc_bin_x = self.kwargs.get("toolchain_bin_dir")
                search_dirs_x = [Path(tc_bin_x)] if tc_bin_x else None

                def _disasm(sections, mcu_type):
                    return self._disassemble_sections_objdump(
                        sections, mcu_type, search_dirs=search_dirs_x)

                all_rules_x = []
                per_sketch_x = []
                compiled_ok_x = 0
                cancelled_x = False
                total_x = len(ARDUINO_AVR_CORPUS)
                with _tempfile.TemporaryDirectory(prefix="sig-corpus-") as tmp_x:
                    root_x = Path(tmp_x) / "corpus"
                    staging_x = Path(tmp_x) / "staging"
                    staging_x.mkdir(parents=True, exist_ok=True)
                    generate_corpus(root_x, ARDUINO_AVR_CORPUS)
                    for idx_x, entry_x in enumerate(ARDUINO_AVR_CORPUS, start=1):
                        if self.cancel_event.is_set():
                            cancelled_x = True
                            break
                        self.progress.emit(
                            f"Корпус сигнатур: [{idx_x}/{total_x}] {entry_x.entry_id} "
                            f"({entry_x.title}) — компиляция…")
                        build_out_x = Path(tmp_x) / "build" / entry_x.entry_id
                        res_x = compiler_x.compile_sketch(
                            root_x / entry_x.entry_id, fqbn_x, build_out_x,
                            board_id=self.kwargs.get("board_id") or "",
                            staging_parent=staging_x)
                        item_x = {
                            "id": entry_x.entry_id,
                            "compiled": bool(res_x.get("success")),
                            "extracted": [],
                            "missing_targets": [],
                            "error": "",
                        }
                        if res_x.get("success"):
                            compiled_ok_x += 1
                            elf_x = res_x.get("elf_path")
                            if elf_x:
                                try:
                                    try:
                                        report_x = extract_from_elf(
                                            elf_x, mcu_type=mcu_x, f_cpu=f_cpu_x,
                                            arch=arch_x, disassembler=_disasm)
                                    except (RuntimeError, ValueError):
                                        report_x = extract_from_elf(
                                            elf_x, mcu_type=mcu_x, f_cpu=f_cpu_x,
                                            arch=arch_x)
                                    all_rules_x.extend(report_x.rules)
                                    names_x = sorted({r.name for r in report_x.rules})
                                    item_x["extracted"] = names_x
                                    item_x["missing_targets"] = [
                                        t for t in entry_x.targets if t not in names_x]
                                except Exception as exc_x:  # один скетч не топит партию
                                    item_x["error"] = f"извлечение: {exc_x}"[:300]
                            else:
                                item_x["error"] = "нет .elf в выходе arduino-cli"
                        else:
                            item_x["error"] = str(res_x.get("error") or "")[:300]
                        per_sketch_x.append(item_x)
                        _shutil.rmtree(build_out_x, ignore_errors=True)

                target_x = Path(self.kwargs.get("target_path") or get_custom_signature_db_path())
                merge_x = merge_rules_into_file(target_x, all_rules_x)
                self.result_ready.emit({
                    "type": "signature_corpus",
                    "result": {
                        **merge_x.to_dict(),
                        "entries_total": total_x,
                        "compiled": compiled_ok_x,
                        "rules_count": len(all_rules_x),
                        "rule_names": sorted({r.name for r in all_rules_x}),
                        "missing_targets": sorted({
                            t for item_x in per_sketch_x
                            for t in item_x["missing_targets"]}),
                        "per_sketch": per_sketch_x,
                        "cancelled": cancelled_x,
                    },
                })

        except Exception as e:
            logging.getLogger(__name__).exception(
                "PipelineWorker action=%s failed", self.action_name)
            self.error.emit(str(e))

    def _run_arduino_pipeline(self) -> None:
        """Реформа R2–R4: доказательства / генерация скетча / полный конвейер в фоне."""
        import json as _json

        from core.analysis.arduino_emitter import emit_sketch
        from core.analysis.arduino_evidence import build_evidence
        from core.analysis.ir_program import build_ir_program
        from core.analysis.pin_usage import analyze_pins
        from core.pipeline import PipelineOptions, ReconstructionPipeline

        raw_asm = self.kwargs["raw_asm"]
        mcu_type = self.kwargs.get("mcu_type", "atmega328p")
        f_cpu = int(self.kwargs.get("f_cpu") or 16_000_000)
        board_id = self.kwargs.get("board_id") or ""
        project_name = self.kwargs.get("project_name") or "sketch"
        trusted = self.kwargs.get("function_names") or {}
        project_dir = self.kwargs.get("project_dir")
        original_sha = self.kwargs.get("original_sha256") or ""

        if self.action_name == "auto_reconstruct":
            pipeline = ReconstructionPipeline(
                raw_asm, mcu_type=mcu_type, f_cpu=f_cpu, project_dir=project_dir,
                options=PipelineOptions(
                    project_name=project_name, board_id=board_id,
                    fqbn=self.kwargs.get("fqbn") or "",
                    wrap_sketch_without_core=True,
                    build_sketch=bool(self.kwargs.get("build_sketch", True)),
                    original_sha256=original_sha,
                    signature_db=self.kwargs.get("signature_db"),
                    trusted_function_names=trusted,
                ),
                progress_cb=self.progress.emit,
            )
            report = pipeline.run()
            ino_text = ""
            if report.sketch_dir:
                ino_path = Path(report.sketch_dir) / f"{project_name}.ino"
                if ino_path.is_file():
                    ino_text = ino_path.read_text(encoding="utf-8")
            self.result_ready.emit({
                "type": "auto_reconstruct",
                "result": {"report": report.to_dict(), "text": report.render_text(),
                           "ino_code": ino_text, "verdict": report.verdict,
                           "sketch_dir": report.sketch_dir,
                           "evidence_text": pipeline.evidence.render_text() if pipeline.evidence else ""},
            })
            return

        program = build_ir_program(raw_asm, mcu_type=mcu_type, f_cpu=f_cpu,
                                   function_names=dict(trusted))
        pins = analyze_pins(program, raw_asm, board_id)
        from core.analysis.signatures import get_default_signature_db, matches_for_ir_program

        sig_db = self.kwargs.get("signature_db") or get_default_signature_db()
        evidence = build_evidence(
            program, raw_asm, mcu_type=mcu_type, f_cpu=f_cpu, board_id=board_id,
            firmware_sha256=original_sha, pin_report=pins,
            signature_matches=matches_for_ir_program(sig_db, program),
            trusted_function_names=trusted)
        result: dict = {
            "evidence": evidence.to_dict(),
            "evidence_text": evidence.render_text(),
            "sketch_dir": "",
        }
        pm = self.kwargs.get("project_manager")
        if pm is not None and getattr(pm, "current_project_dir", None):
            try:
                sketch_dir = pm.get_sketch_dir(project_name)
                if sketch_dir is not None:
                    sketch_dir.mkdir(parents=True, exist_ok=True)
                    (sketch_dir / "evidence.json").write_text(
                        _json.dumps(evidence.to_dict(), ensure_ascii=False, indent=2) + "\n",
                        encoding="utf-8")
                    result["sketch_dir"] = str(sketch_dir)
            except Exception:
                pass  # без проекта доказательства всё равно уходят в GUI-отчёт
        if self.action_name == "arduino_generate":
            sketch = emit_sketch(evidence, project_name=project_name, board_id=board_id,
                                 fqbn=self.kwargs.get("fqbn") or "",
                                 wrap_without_core=True)  # явное действие пользователя
            ino_code = sketch.ino_code or ""
            status = sketch.status
            problems = list(sketch.problems)
            # Главный .ino — готовый скетч из тел треков (setup/loop/ISR),
            # а не evidence-заглушка с TODO: заглушка остаётся
            # только если собрать готовый не из чего. Источник тел — merged
            # после DREAD (как в конвейере); без DREAD в среде — эвристика.
            # native.cpp по-прежнему из emit_sketch (вкладка native.cpp).
            try:
                from core.analysis.heuristic_cpp import build_heuristic_cpp
                from core.analysis.ir_native_cpp import lift_program
                from core.verification.block_smt import check_blocks
                from core.verification.dread import run_dread
                from core.verification.sketch_ready import build_ready_sketch
                heur = build_heuristic_cpp(program, f_cpu=f_cpu)
                src_code, src_prov = heur.code, dict(heur.provenance)
                _cls = getattr(heur, "classification", None)
                if _cls is not None and _cls.user:
                    self.progress.emit(
                        f"Пользовательский код: {_cls.summary()['user_functions']} функций; "
                        f"тел ядра/библиотек исключено {len(_cls.excluded_addrs)}")
                elif _cls is not None:
                    _diag = (_cls.diagnostics[0] if _cls.diagnostics
                             else "setup/loop не определены")
                    self.progress.emit(
                        f"⚠ Фильтр пользовательского кода не сработал: {_diag}")
                dread_report = None
                smt_blocks = None
                try:
                    self.progress.emit(
                        "Готовый скетч: SMT по блокам и DREAD — может занять время…")
                    strict_lift = lift_program(program, semantic=False)
                    smt = check_blocks(strict_lift.sidecar, program=program,
                                       timeout_ms=5000, run_cbmc=False)
                    smt_blocks = smt.as_dict().get("blocks")
                    if _cls is not None and smt_blocks:
                        def _ent(b):
                            try:
                                return int(str(b.get("entry")), 0)
                            except Exception:
                                return None
                        smt_blocks = [b for b in smt_blocks
                                      if _ent(b) in _cls.user]
                    dread_report = run_dread(program, strict_lift, heur,
                                             smt_blocks=smt_blocks,
                                             smt_timeout_ms=5000, max_mutants=60)
                    src_code = dread_report["merged_code"]
                    src_prov = dict(dread_report.get("provenance") or {})
                except Exception:
                    dread_report = None  # откат на эвристику: DREAD недоступен в среде
                ready = build_ready_sketch(program, src_code, src_prov,
                                           dread_report=dread_report,
                                           smt_blocks=smt_blocks,
                                           check_host=False,
                                           classification=_cls)
                if ready.get("code"):
                    ino_code = ready["code"]
                    status = ready["label"]
                    # причины-ограничения готового скетча (DREAD≠PASS и т.п.) —
                    # не «проблемы» для диалогового окна: они уже в шапке .ino,
                    # а статус покажет метку. В problems остаются только
                    # настоящие проблемы evidence-эмиттера.
            except Exception:
                pass  # без готового скетча останется evidence-вариант выше
            # Представление native — читаемое на границе показа/записи.
            _native_code = sketch.native_code
            try:
                from core.analysis.readable_cpp import readable_cpp_code as _readable_cpp

                _native_code = _readable_cpp(_native_code)
            except Exception:
                pass
            result.update({
                "ino_code": ino_code,
                "native_code": _native_code,
                "status": status,
                "problems": problems,
                "used_api": sketch.used_api,
            })
            if pm is not None and getattr(pm, "current_project_dir", None) and ino_code:
                try:
                    pm.save_sketch(project_name, ino_code, _native_code, evidence)
                except Exception:
                    pass
        self.result_ready.emit({"type": self.action_name, "result": result})

    def _run_pin_usage(self) -> None:
        try:
            block, report = build_pin_block(
                self.kwargs["raw_asm"],
                mcu_type=self.kwargs["mcu_type"],
                f_cpu=self.kwargs["f_cpu"],
                board_id=self.kwargs.get("board_id", ""),
                function_names=self.kwargs.get("function_names"),
                should_stop=self.cancel_event.is_set,
            )
            result = {
                "block": block,
                "outputs": sum(pin.group != "input" for pin in report.pins),
                "inputs": sum(pin.group != "output" for pin in report.pins),
                "unresolved": len(report.unresolved),
                "supported": report.supported,
            }
        except Exception as exc:  # список пинов вспомогательный: без модального окна
            result = {"error": str(exc)}
        if not self.cancel_event.is_set():
            self.result_ready.emit({
                "type": "pin_usage",
                "result": result,
                "note": self.kwargs.get("note", ""),
                "save": self.kwargs.get("save", False),
            })
