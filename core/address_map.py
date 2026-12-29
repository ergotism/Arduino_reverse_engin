# core/address_map.py
"""Карта адресов: функция оригинала -> артефакты кандидата и вердикты по слоям.

Сводит в одну таблицу то, что иначе размазано по отчётам стадий: для каждой
функции IR-программы — диапазон её адресов, вызывающих/вызываемых, статус
строгого лифтинга, провенанс тела в merged-программе, агрегат SMT-вердиктов
по блокам, вердикт хост-дифференциала (DREAD-2, включая I/O-события) и роль
функции в готовом скетче. Итоговый вердикт строки считается консервативно:
FAIL — если хоть один слой опроверг; PASS — только если дифференциал PASS,
SMT не опроверг ни одного блока и тело присутствует в merged; всё остальное
NOT_VERIFIED с причинами. Карта регистрируется в реестре артефактов с
входами стадий, поэтому правка кода/HEX делает её STALE автоматически.
"""
from __future__ import annotations

from collections.abc import Mapping
from typing import Any, Optional

ADDRESS_MAP_SCHEMA = "address-map/1"


def _hx(value: Any) -> Optional[int]:
    try:
        return int(str(value), 0)
    except (TypeError, ValueError):
        return None


def _hex4(addr: int) -> str:
    return f"0x{addr:04X}"


def build_address_map(program, *, strict_statuses=None, provenance=None,
                      smt_blocks=None, dread=None, sketch=None) -> dict[str, Any]:
    """Собрать карту адресов из IR-программы и отчётов стадий (все опциональны).

    strict_statuses: статусы строгого лифтинга [{"entry": "0x..", "status": ...}]
    provenance:      {entry(int|hex-str) -> трек тела в merged-программе}
    smt_blocks:      блоки отчёта SMT [{"entry": "0x..", "status": "PROVEN|..."}]
    dread:           отчёт DREAD (run_dread): {"dread2": {...}, "provenance": {...}}
    sketch:          отчёт готового скетча: {"reset": "0x..", "main": ..., "isrs": [...]}
    """
    strict_by_entry: dict[int, dict[str, Any]] = {}
    for st in strict_statuses or []:
        entry = _hx(st.get("entry")) if isinstance(st, dict) else None
        if entry is not None:
            strict_by_entry[entry] = {
                "status": str(st.get("status") or ""),
                "return_width": st.get("return_width"),
                "reason": str(st.get("reason") or "")[:300],
            }

    prov_raw = dict(provenance or {})
    if dread and isinstance(dread.get("provenance"), Mapping) and not prov_raw:
        prov_raw = dict(dread["provenance"])
    prov_by_entry: dict[int, str] = {}
    for key, value in prov_raw.items():
        entry = key if isinstance(key, int) else _hx(key)
        if entry is not None:
            prov_by_entry[int(entry)] = str(value or "")

    smt_by_entry: dict[int, dict[str, int]] = {}
    for block in smt_blocks or []:
        if not isinstance(block, dict):
            continue
        entry = _hx(block.get("entry"))
        if entry is None:
            continue
        row = smt_by_entry.setdefault(entry, {"PROVEN": 0, "REFUTED": 0, "UNKNOWN": 0})
        status = str(block.get("status") or "UNKNOWN").upper()
        row[status] = row.get(status, 0) + 1

    dread2 = ((dread or {}).get("dread2") or {}) if isinstance(dread, dict) else {}
    d2_functions = dread2.get("functions") or {}
    d2_skipped = dread2.get("skipped") or {}

    sketch_roles: dict[int, str] = {}
    if isinstance(sketch, dict):
        for role_key, role in (("reset", "setup"), ("main", "loop")):
            entry = _hx(sketch.get(role_key))
            if entry is not None:
                sketch_roles[entry] = role
        for entry_raw in sketch.get("isrs") or []:
            entry = _hx(entry_raw)
            if entry is not None:
                sketch_roles[entry] = "isr"

    rows: list[dict[str, Any]] = []
    counts = {"PASS": 0, "FAIL": 0, "NOT_VERIFIED": 0}
    functions = getattr(program, "functions", None) or {}
    for entry in sorted(functions):
        fn = functions[entry]
        addrs = sorted(int(a) for a in (getattr(fn, "addresses", ()) or ()))
        strict = strict_by_entry.get(entry)
        smt_counts = smt_by_entry.get(entry)
        if smt_counts:
            if smt_counts.get("REFUTED"):
                smt_verdict = "REFUTED"
            elif smt_counts.get("UNKNOWN"):
                smt_verdict = "PARTIAL"
            else:
                smt_verdict = "PROVEN"
            smt = {"verdict": smt_verdict, "blocks": dict(smt_counts)}
        else:
            smt = None
        d2 = d2_functions.get(_hex4(entry))
        d2_row = None
        if d2:
            d2_row = {"verdict": str(d2.get("verdict") or ""),
                      "compared": d2.get("compared"),
                      "io_verdict": d2.get("io_verdict"),
                      "coverage": (dread2.get("coverage") or {}).get(_hex4(entry))}
        reasons: list[str] = []
        if (smt is not None and smt.get('verdict') == 'REFUTED'):
            reasons.append("SMT опроверг блок функции")
        if d2_row and d2_row["verdict"] == "FAIL":
            reasons.append("DREAD-2: расхождение с оригиналом")
        if (smt is not None and smt.get('verdict') == 'REFUTED') or (d2_row and d2_row["verdict"] == "FAIL"):
            verdict = "FAIL"
        elif (d2_row and d2_row["verdict"] == "PASS"
              and not (smt is not None and smt.get('verdict') == 'REFUTED')
              and (smt is None or smt["verdict"] == "PROVEN")
              and entry in prov_by_entry):
            verdict = "PASS"
        else:
            verdict = "NOT_VERIFIED"
            if d2_row is None:
                skip_reason = d2_skipped.get(_hex4(entry))
                reasons.append(f"DREAD-2 не сравнивал: {skip_reason or 'нет данных'}")
            elif d2_row["verdict"] != "PASS":
                reasons.append(f"DREAD-2: {d2_row['verdict'] or 'UNKNOWN'}")
            if smt is not None and smt["verdict"] != "PROVEN":
                reasons.append(f"SMT: {smt['verdict']}")
            if entry not in prov_by_entry:
                reasons.append("тела нет в merged-программе")
        counts[verdict] += 1
        rows.append({
            "entry": _hex4(entry),
            "name": str(getattr(fn, "name", "") or ""),
            "is_isr": bool(getattr(fn, "is_isr", False)),
            "is_reset": bool(getattr(fn, "is_reset", False)),
            "address_range": [_hex4(addrs[0]), _hex4(addrs[-1])] if addrs else None,
            "address_count": len(addrs),
            "callees": [_hex4(int(c)) for c in sorted(getattr(fn, "callees", ()) or ())],
            "callers": [_hex4(int(c)) for c in sorted(getattr(fn, "callers", ()) or ())],
            "strict": strict,
            "provenance": prov_by_entry.get(entry),
            "smt": smt,
            "dread2": d2_row,
            "sketch_role": sketch_roles.get(entry),
            "verdict": verdict,
            "reasons": reasons,
        })

    return {
        "schema": ADDRESS_MAP_SCHEMA,
        "mcu": str(getattr(program, "mcu_type", "") or ""),
        "functions": rows,
        "summary": {"functions": len(rows), **counts},
    }

