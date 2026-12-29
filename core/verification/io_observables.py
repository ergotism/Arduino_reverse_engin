# core/verification/io_observables.py
"""Наблюдаемые I/O-каналы из трассы исполнителя + сравнение последовательностей.

Оригинал исполняется на `avr_executor` с включённой трассой; каждое обращение
к памяти уже записано в `data_accesses` шагов. Здесь из трассы выделяются
только записи в именованные SFR (по таблице `avr_hardware_defs` для MCU
программы): это и есть наблюдаемые каналы функции — PORT/DDR, UDR0, TCCR,
SPDR и т.п. Записи в SREG/SP исключены: это архитектурное состояние
регистров, а не внешние каналы (его эффекты уже покрыты сравнением
результата функции). Записи по адресам без имени в таблице не считаются
каналами — мы их не видим и не выдумываем.

Кандидат на хосте пишет в SFR-переменные стабов; стабы снабжают каждую
запись в лог (см. ``_stub_headers`` в ``dread.py``), поэтому последовательности
событий оригинала и кандидата сравниваются напрямую, по адресам и значениям.
Несовпадение длины — тоже расхождение: лишняя/пропущенная запись наблюдаема.
"""
from __future__ import annotations

from functools import lru_cache
from typing import Any, Optional

# SREG и байты SP в адресном пространстве данных: состояние регистров, не каналы.
_EXCLUDED_DATA_ADDRS = frozenset({0x5D, 0x5E, 0x5F})


@lru_cache(maxsize=16)
def _defs(mcu_type: str):
    from core.analysis.avr_hardware_defs import get_hardware_defs

    return get_hardware_defs(mcu_type or "")


def sfr_name_by_address(mcu_type: str) -> dict[int, str]:
    """Обратная карта «адрес данных -> имя SFR» для известных регистров МК."""
    hw = _defs(mcu_type)
    out: dict[int, str] = {}
    for addr, info in (getattr(hw, "mem_regs", None) or {}).items():
        out[int(addr)] = info.name
    offset = int(getattr(hw, "io_mem_offset", 0) or 0)
    if offset:
        for io_addr, info in (getattr(hw, "io_regs", None) or {}).items():
            out.setdefault(int(io_addr) + offset, info.name)
    return out


def io_write_events(trace_steps, mcu_type: str) -> list[dict[str, Any]]:
    """События записи в именованные SFR из трассы `avr_executor`.

    Формат события: {"step": int, "address": "0xXXXX" (адрес данных),
    "name": str, "value": int}. Только kind == "write".
    """
    names = sfr_name_by_address(mcu_type)
    events: list[dict[str, Any]] = []
    for step_idx, step in enumerate(trace_steps or []):
        for acc in step.get("data_accesses") or []:
            if acc.get("kind") != "write":
                continue
            raw = acc.get("address")
            try:
                addr = int(str(raw), 16) if isinstance(raw, str) else int(raw)
            except (TypeError, ValueError):
                continue
            if addr in _EXCLUDED_DATA_ADDRS:
                continue
            name = names.get(addr)
            if name is None:
                continue
            events.append({
                "step": step_idx,
                "address": f"0x{addr:04X}",
                "name": name,
                "value": int(acc.get("value") or 0) & 0xFF,
            })
    return events


def channel_summary(events) -> dict[str, Any]:
    """Сводка по каналам: сколько записей, какие значения, последнее."""
    summary: dict[str, Any] = {}
    for ev in events or []:
        row = summary.setdefault(ev["name"], {"address": ev["address"],
                                               "writes": 0, "values": set(),
                                               "last": None})
        row["writes"] += 1
        row["values"].add(ev["value"])
        row["last"] = ev["value"]
    return {name: {"address": row["address"], "writes": row["writes"],
                   "values": sorted(row["values"]), "last": row["last"]}
            for name, row in sorted(summary.items())}


def _pair(ev: dict[str, Any]) -> tuple[str, int]:
    return (str(ev.get("address") or ""), int(ev.get("value") or 0) & 0xFF)


def compare_event_sequences(expected, got) -> dict[str, Any]:
    """Сравнение последовательностей событий (адрес, значение) по порядку.

    `got is None` — события кандидата недоступны (стабы без лога): UNKNOWN,
    никогда не PASS. Пустые против пустых — PASS (каналов не было).
    """
    if got is None:
        return {"verdict": "UNKNOWN", "compared": 0,
                "reason": "события кандидата недоступны (стабы SFR без записи в лог)"}
    exp = list(expected or [])
    got = list(got or [])
    for idx, (e, g) in enumerate(zip(exp, got)):
        if _pair(e) != _pair(g):
            return {"verdict": "FAIL", "compared": idx,
                    "first_divergence": {"index": idx,
                                         "expected": dict(e), "got": dict(g)}}
    if len(exp) != len(got):
        idx = min(len(exp), len(got))
        return {"verdict": "FAIL", "compared": idx,
                "first_divergence": {
                    "index": idx,
                    "expected": dict(exp[idx]) if idx < len(exp) else None,
                    "got": dict(got[idx]) if idx < len(got) else None}}
    return {"verdict": "PASS", "compared": len(exp)}


def candidate_writes_sfrs(code: str, sfr_names) -> list[str]:
    """Имена SFR, в которые кандидат-текст записывает (присваивание, |=, ++...).

    Статический признак для случая, когда лог событий кандидата недоступен:
    если оригинал не писал в каналы, а кандидат по тексту тоже не пишет в
    SFR — отсутствие событий согласовано; если пишет — слепота честно UNKNOWN.
    """
    import re

    hits: list[str] = []
    for name in sorted(set(sfr_names or ())):
        if re.search(rf"\b{re.escape(name)}\s*(?:\|=|&=|\+=|-=|\^=|<<=|>>=|\+\+|--|=(?!=))",
                     code or ""):
            hits.append(name)
    return hits


def event_as_dict(ev: Optional[dict[str, Any]]) -> Optional[dict[str, Any]]:
    return dict(ev) if ev is not None else None
