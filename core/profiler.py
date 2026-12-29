# core/profiler.py
"""Профилирование прошивки и вариантов сборки (IDE: «Профиль»).

Три слоя метрик, каждый со своей честностью:

- статическая (`profile_program`): счётчики по IR — функции, инструкции,
  оценка размера flash по размерам инструкций, векторы/ISR, функции
  с косвенными переходами;
- динамическая (`profile_execution`): ограниченный прогон reset-кода на
  `avr_executor` (не циклоаккуратный, только шаги инструкций): горячие
  функции/инструкции, обращения к data-space. Неподдержанная инструкция
  останавливает прогон с явной причиной — пропуск не моделируется;
- сборочная (`summarize_builds`): flash/SRAM/время/диагностики из
  результатов сборки вариантов (`variant_build`) и хост-запуска
  (`host_runner`): RSS и стенное время — только хост-метрики, не AVR.

Qt-независимый модуль.
"""
from __future__ import annotations

from collections import Counter
from typing import Any, Optional


def _insn_size(record: Any) -> int:
    if isinstance(record, dict):
        try:
            return max(0, int(record.get("size", 2)))
        except (TypeError, ValueError):
            return 2
    size = getattr(record, "size", None)
    return max(0, int(size)) if isinstance(size, int) else 2


def profile_program(program: Any) -> dict[str, Any]:
    """Статические метрики программы по IR."""
    functions = getattr(program, "functions", {}) or {}
    records = getattr(program, "records", {}) or {}
    vectors = getattr(program, "vectors", []) or []

    total_insns = 0
    flash_est = 0
    per_fn: list[tuple[int, int, int]] = []  # (entry, insns, bytes)
    for entry, fn in functions.items():
        addrs = list(getattr(fn, "addresses", []) or [])
        size = sum(_insn_size(records.get(a, {})) for a in addrs)
        total_insns += len(addrs)
        flash_est += size
        per_fn.append((int(entry), len(addrs), size))
    per_fn.sort(key=lambda t: t[1], reverse=True)

    indirect_fns = 0
    try:
        indirect_fns = sum(1 for fn in functions.values() if program.has_indirect(fn))
    except Exception:
        indirect_fns = 0

    return {
        "mcu_type": getattr(program, "mcu_type", ""),
        "f_cpu": getattr(program, "f_cpu", None),
        "functions": len(functions),
        "instructions": total_insns,
        "flash_bytes_estimate": flash_est,
        "vectors": len(vectors),
        "isr_functions": sum(1 for fn in functions.values() if getattr(fn, "is_isr", False)),
        "functions_with_indirect": indirect_fns,
        "top_functions": [
            {"address": f"0x{a:04X}", "name": getattr(functions[a], "name", ""),
             "instructions": n, "flash_bytes": size}
            for a, n, size in per_fn[:10]
        ],
        "scope_note": "Статика по IR; размер flash — сумма размеров инструкций функций, не точный образ.",
    }


def profile_execution(program: Any, *, max_steps: int = 20000,
                        start_pc: Optional[int] = None) -> dict[str, Any]:
    """Ограниченный динамический прогон с reset на avr_executor.

    Возвращает горячие функции/инструкции и топ обращений к data-space.
    Ошибка исполнителя на неподдержанной инструкции — частичный профиль
    с явной причиной, а не молчаливый пропуск.
    """
    from core.analysis.avr_executor import AVRExecutionState

    records = getattr(program, "records", {}) or {}
    functions = getattr(program, "functions", {}) or {}
    pc_to_fn: dict[int, int] = {}
    for entry, fn in functions.items():
        for addr in getattr(fn, "addresses", []) or []:
            pc_to_fn[int(addr)] = int(entry)

    start = int(start_pc if start_pc is not None else getattr(program, "reset_address", 0))
    state = AVRExecutionState(pc=start, flash=getattr(program, "flash", b""),
                              trace_enabled=True)
    result: dict[str, Any] = {
        "start_pc": f"0x{start:04X}",
        "status": "not_run",
        "executed_steps": 0,
        "unique_pcs": 0,
        "hot_functions": [],
        "hot_instructions": [],
        "data_access_top": [],
        "error": "",
        "scope_note": ("Шаги инструкций avr_executor, не AVR-циклы; "
                       "останов — при неподдержанной инструкции или бюджете шагов."),
    }
    try:
        run = state.run_until(records, stop_pcs=[], max_steps=max(1, int(max_steps)))
    except Exception as exc:
        result["status"] = "executor_error"
        result["error"] = f"{type(exc).__name__}: {exc}"
        run = {"executed_steps": 0, "status": "executor_error"}
    result["status"] = str(run.get("status", result["status"]))
    result["executed_steps"] = int(run.get("executed_steps", 0) or 0)

    pc_counter: Counter[int] = Counter()
    data_counter: Counter[str] = Counter()
    for step in getattr(state, "trace", []) or []:
        try:
            pc = int(str(step.get("address")), 0)
        except (TypeError, ValueError):
            continue
        pc_counter[pc] += 1
        for access in step.get("data_accesses", []) or []:
            addr = str(access.get("address", ""))
            data_counter[addr] += 1
    result["unique_pcs"] = len(pc_counter)

    fn_counter: Counter[int] = Counter()
    for pc, n in pc_counter.items():
        entry = pc_to_fn.get(pc)
        if entry is not None:
            fn_counter[entry] += n
    result["hot_functions"] = [
        {"address": f"0x{addr:04X}", "name": getattr(functions.get(addr), "name", ""),
         "executed": n}
        for addr, n in fn_counter.most_common(10)
    ]
    result["hot_instructions"] = [
        {"address": f"0x{pc:04X}",
         "mnemonic": str((records.get(pc) or {}).get("mnemonic", "")),
         "executed": n}
        for pc, n in pc_counter.most_common(10)
    ]
    result["data_access_top"] = [
        {"address": addr, "accesses": n} for addr, n in data_counter.most_common(10)
    ]
    return result


def summarize_builds(build_report: Optional[dict[str, Any]] = None,
                       run_result: Optional[dict[str, Any]] = None) -> dict[str, Any]:
    """Компактные строки по вариантам из отчётов сборки/запуска."""
    rows: list[dict[str, Any]] = []
    if build_report:
        for v in build_report.get("variants", []) or []:
            diags = v.get("diagnostics") or []
            rows.append({
                "name": v.get("name", ""),
                "kind": v.get("kind", ""),
                "success": bool(v.get("success")),
                "stage": v.get("stage", ""),
                "flash_used": v.get("flash_used"),
                "flash_size": v.get("flash_size"),
                "ram_static_used": v.get("ram_static_used"),
                "ram_size": v.get("ram_size"),
                "elapsed_s": v.get("elapsed_s"),
                "errors": sum(1 for d in diags if "error" in str(d.get("severity", ""))),
                "warnings": sum(1 for d in diags if d.get("severity") == "warning"),
                "hex_path": v.get("hex_path"),
            })
    out: dict[str, Any] = {"variants": rows}
    if run_result:
        out["host_run"] = {
            "mode": run_result.get("mode"),
            "compiled": run_result.get("compiled"),
            "ran": run_result.get("ran"),
            "exit_code": run_result.get("exit_code"),
            "timed_out": run_result.get("timed_out"),
            "wall_s": run_result.get("wall_s"),
            "peak_rss_kb": run_result.get("peak_rss_kb"),
        }
    return out


def full_profile(program: Any, *, build_report: Optional[dict[str, Any]] = None,
                   run_result: Optional[dict[str, Any]] = None,
                   max_steps: int = 20000, with_execution: bool = True) -> dict[str, Any]:
    """Полный профиль: статика IR + (опц.) динамический прогон + сборки."""
    profile: dict[str, Any] = {"program": profile_program(program)}
    if with_execution:
        profile["execution"] = profile_execution(program, max_steps=max_steps)
    profile["builds"] = summarize_builds(build_report, run_result)
    return profile
