"""
Автоматическое извлечение сигнатур функций из сборок с символами
(ELF `.elf` со `.symtab`, либо текущая прошивка с уже известными именами функций).

Смысл: сигнатура можно выучить только там, где имя функции уже известно.
Голая прошивка `.hex`/`.bin` имен не содержит — из неё имена не извлечь.
Поэтому источники истины для обучения:

1. Собственные сборки: `.ino` собирается arduino-cli (см. `ArduinoCliCompiler`),
   готовый `.elf` в выходном каталоге содержит таблицу символов. Имена функций
   берутся из `.symtab` (`symbol_importer.parse_elf_symbols`), инструкции —
   дизассемблированием исполняемых секций.
2. Текущая загруженная прошивка, по именам которой уже применён импорт символов
   (`imported`), ручная разметка (`user`) или оригинал дизассемблера:
   `rules_from_ir_program` по IR-программе и карте адрес -> имя.

Извлечённое правило обобщает инструкцию так, чтобы оно переживало
перелинковку другой прошивки того же тулчейна:

- операнды переходов/вызовов (`call/jmp/rcall/rjmp/br*/icall/...`) -> `*`;
- абсолютный адрес в `lds/sts` -> `<addr>`;
- регистры и непосредственные операнды арифметики сохраняются как есть
  (это семантика библиотечной функции; другой `-O`/тулчейн = другое правило,
  при слиянии варианты одного имени сосуществуют).

Правила копятся в пользовательской базе `signatures_custom.json` рядом с
настройками приложения (`config/` в папке приложения, см. `config_manager`),
слияние с существующим файлом — без дублей, атомарной заменой. GUI при этом
подмешивает файл к встроенным правилам автоматически при старте.

Модуль Qt-независимый, `shell=True` нигде нет; дизассемблирование ELF
выполняет вызывающий код через переданный `disassembler` (GUI-воркер на
avr-objdump) либо локальный capstone, если он установлен.
"""

from __future__ import annotations

import json
import os
import re
import struct
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Dict, List, Mapping, Optional, Sequence, Tuple

from core.analysis.signatures import FunctionSignatureRule
from core.analysis.symbol_importer import (
    MAX_SYMBOL_FILE_BYTES,
    parse_elf_symbols,
    sanitize_symbol_name,
)

CUSTOM_SIGNATURES_FILENAME = "signatures_custom.json"
DEFAULT_EXTRACT_PRIORITY = 30
DEFAULT_MAX_PATTERN_INSNS = 14
MIN_PATTERN_INSNS = 3
_MAX_ELF_SECTIONS = 4096

# Имена, которые заведомо не являются библиотечными функциями, из которых
# стоит учить сигнатуры: точки входа скетча и автоматические заглушки.
DEFAULT_SKIP_NAMES = frozenset({"main", "setup", "loop"})
_PLACEHOLDER_RE = re.compile(
    r"^(sub_|loc_|unk_|off_|dword_|byte_|word_|j_nullsub|nullsub|sub__)", re.IGNORECASE
)

_CONTROL_MNEMONICS = frozenset({
    "call", "jmp", "rcall", "rjmp", "icall", "ijmp", "eicall", "eijmp",
    "b", "bal", "beq", "bne", "bcs", "bcc", "bhs", "blo", "bmi", "bpl",
    "bvs", "bvc", "bhi", "bls", "bge", "blt", "bgt", "ble",
    "bl", "blx", "bx", "jal", "jr", "cbz", "cbnz", "bra", "bsr",
})
_ADDR_OPERAND_RE = re.compile(r"^0x[0-9a-f]+$")
_REGISTER_RE = re.compile(r"^r\d+$")


def _is_control(mnemonic: str) -> bool:
    return mnemonic in _CONTROL_MNEMONICS or (
        mnemonic.startswith("br") and mnemonic != "break"
    )


@dataclass
class ExtractionReport:
    """Итог извлечения: построенные правила и пропущенные имена с причинами."""

    rules: List[FunctionSignatureRule] = field(default_factory=list)
    skipped: List[Tuple[str, str]] = field(default_factory=list)
    considered: int = 0

    def to_dict(self) -> Dict[str, Any]:
        return {
            "rules_count": len(self.rules),
            "considered": self.considered,
            "skipped": [{"name": n, "reason": r} for n, r in self.skipped],
        }


@dataclass(frozen=True)
class MergeReport:
    added: int = 0
    unchanged: int = 0
    total: int = 0
    path: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return {
            "added": self.added,
            "unchanged": self.unchanged,
            "total": self.total,
            "path": self.path,
        }


def get_custom_signature_db_path() -> Path:
    """Файл пользовательской базы сигнатур в каталоге настроек приложения."""
    from core.config_manager import get_default_config_dir

    return get_default_config_dir() / CUSTOM_SIGNATURES_FILENAME


# --- нормализация инструкций на входе -------------------------------------------------
# Принимаем записи IR (dict с ключами mnemonic/operands/bytes), объекты с атрибутами
# mnemonic/operands (bytes/raw), а также пары (mnemonic, operands).

@dataclass(frozen=True)
class _Insn:
    mnemonic: str
    operands: Tuple[str, ...]
    raw: Tuple[int, ...] = ()


def _coerce_insn(item: Any) -> Optional[_Insn]:
    if isinstance(item, Mapping):
        if item.get("is_raw"):
            return None
        mnemonic = str(item.get("mnemonic") or "").strip().lower()
        ops_raw = item.get("operands", ())
        raw_raw = item.get("bytes") or item.get("raw") or ()
    elif isinstance(item, (tuple, list)) and len(item) >= 1 and not hasattr(item, "mnemonic"):
        mnemonic = str(item[0] or "").strip().lower()
        ops_raw = item[1] if len(item) > 1 else ()
        raw_raw = item[2] if len(item) > 2 else ()
    else:
        if getattr(item, "is_raw", False):
            return None
        mnemonic = str(getattr(item, "mnemonic", "") or "").strip().lower()
        ops_raw = getattr(item, "operands", ())
        raw_raw = getattr(item, "bytes", None) or getattr(item, "raw", None) or ()
    if not mnemonic or mnemonic.startswith("."):
        return None
    if isinstance(ops_raw, str):
        ops = tuple(p.strip().lower() for p in ops_raw.split(",") if p.strip())
    else:
        ops = tuple(re.sub(r"\s+", "", str(o)).lower() for o in (ops_raw or ()))
    try:
        raw = tuple(int(b) & 0xFF for b in raw_raw)
    except (TypeError, ValueError):
        raw = ()
    return _Insn(mnemonic=mnemonic, operands=ops, raw=raw)


def _coerce_insns(insns: Sequence[Any]) -> List[_Insn]:
    out: List[_Insn] = []
    for item in insns or ():
        coerced = _coerce_insn(item)
        if coerced is not None:
            out.append(coerced)
    return out


def _generalize_operand(mnemonic: str, operand: str) -> str:
    # У lds/sts hex-операнд — всегда адрес данных (0x60..0xFFFF по МК/линковке),
    # регистровый операнд вида числа не бывает.
    if mnemonic in ("lds", "sts") and _ADDR_OPERAND_RE.match(operand):
        return "<addr>"
    return operand


def generalize_mnemonic_seq(
    insns: Sequence[Any], *, max_pattern_insns: int = DEFAULT_MAX_PATTERN_INSNS
) -> Tuple[str, ...]:
    """Шаблонная последовательность инструкций: адреса переходов обобщены."""
    coerced = _coerce_insns(insns)[:max_pattern_insns]
    lines: List[str] = []
    for insn in coerced:
        if _is_control(insn.mnemonic):
            lines.append(f"{insn.mnemonic} *" if insn.operands else insn.mnemonic)
            continue
        ops = tuple(_generalize_operand(insn.mnemonic, o) for o in insn.operands)
        lines.append(f"{insn.mnemonic} {', '.join(ops)}" if ops else insn.mnemonic)
    return tuple(lines)


def _build_pattern_hex(coerced: Sequence[_Insn], *, max_bytes_insns: int = 8) -> str:
    """Байтовый префикс функции; инструкции переходов маскируются целиком."""
    with_raw = [i for i in coerced[:max_bytes_insns] if i.raw]
    if len(with_raw) < max(3, len(coerced[:max_bytes_insns]) // 2):
        return ""
    tokens: List[str] = []
    for insn in coerced[:max_bytes_insns]:
        if not insn.raw:
            break
        if _is_control(insn.mnemonic):
            tokens.extend("??" for _ in insn.raw)
        else:
            tokens.extend(f"{b:02x}" for b in insn.raw)
    if len(tokens) < 4 or all(t == "??" for t in tokens):
        return ""
    return " ".join(tokens)


def rule_from_instructions(
    name: str,
    insns: Sequence[Any],
    *,
    source: str = "",
    arch: str = "avr",
    priority: int = DEFAULT_EXTRACT_PRIORITY,
    max_pattern_insns: int = DEFAULT_MAX_PATTERN_INSNS,
) -> Optional[FunctionSignatureRule]:
    """Одно правило из инструкций функции или None, если учить нечего."""
    # C++-методы Arduino приходят mangled (_ZN13HardwareSerial5beginEm):
    # простым деманглером сводим к Class__method, иначе правило было бы
    # безымянным мусором в базе (а методы Serial/SPI/Wire — половина корпуса).
    clean = sanitize_symbol_name(demangle_simple(name) or name, fallback_prefix="fn")
    if clean is None:
        return None
    coerced_all = _coerce_insns(insns)
    if len(coerced_all) < MIN_PATTERN_INSNS:
        return None
    raw_all = tuple(b for i in coerced_all for b in i.raw)
    if raw_all and all(b == 0xFF for b in raw_all):
        return None  # стёртая flash, а не функция
    if len({i.mnemonic for i in coerced_all}) == 1 and coerced_all[0].mnemonic in ("nop", "sbc"):
        return None  # заливка/пустышка, а не тело функции
    seq = generalize_mnemonic_seq(coerced_all, max_pattern_insns=max_pattern_insns)
    if len(seq) < MIN_PATTERN_INSNS:
        return None
    description = f"Автоматически извлечено из сборки: {source}" if source else \
        "Автоматически извлечено из сборки с символами"
    return FunctionSignatureRule(
        name=clean,
        prototype="",
        category="custom",
        description=description[:240],
        arch=(arch or "avr").lower(),
        pattern_hex=_build_pattern_hex(coerced_all),
        mnemonic_seq=seq,
        priority=priority,
    )


def _parse_length_prefixed(s: str, pos: int) -> Tuple[Optional[str], int]:
    start = pos
    while pos < len(s) and s[pos].isdigit():
        pos += 1
    if start == pos:
        return None, pos
    length = int(s[start:pos])
    if length <= 0 or pos + length > len(s):
        return None, pos
    return s[pos:pos + length], pos + length


def _skip_template_args(s: str, pos: int) -> int:
    """Пропуск `I...E` (аргументы шаблона) с учётом вложенности; -1 при обрыве."""
    depth = 0
    while pos < len(s):
        ch = s[pos]
        if ch.isdigit():  # имя в аргументе шаблона пропускаем целиком по длине
            _name, pos = _parse_length_prefixed(s, pos)
            continue
        if ch == "I":
            depth += 1
        elif ch == "E":
            depth -= 1
            if depth == 0:
                return pos + 1
        pos += 1
    return -1


def demangle_simple(name: str) -> Optional[str]:
    """Минимальный деманглер Itanium для учебных сигнатур Arduino/C++.

    Разбирает `_ZN13HardwareSerial5beginEm` -> `HardwareSerial::begin`,
    `_ZNK...` (const-метод), конструкторы/деструкторы (`C1`/`D1` -> имя класса),
    свободные функции `_Z5delaym` -> `delay`; аргументы шаблона пропускаются.
    Полным деманглером не является: неразобранное возвращает None, и вызывающий
    пропускает символ с объяснением, а не выдумывает имя.
    """
    raw = (name or "").strip()
    if not raw.startswith("_Z") or raw.startswith("_ZSt"):
        return None
    s = raw[2:]
    nested = s.startswith("N")
    if nested:
        s = s[1:]
        if s.startswith("K"):  # const-метод: _ZNK...
            s = s[1:]
    components: List[str] = []
    pos = 0
    while pos < len(s):
        ch = s[pos]
        if nested and ch == "E":
            break
        if ch.isdigit():
            comp, next_pos = _parse_length_prefixed(s, pos)
            if comp is None:
                return None
            components.append(comp)
            pos = next_pos
            if pos < len(s) and s[pos] == "I":
                pos = _skip_template_args(s, pos)
                if pos < 0:
                    return None
            if not nested:
                break
            continue
        if nested and ch in ("C", "D") and components \
                and pos + 1 < len(s) and s[pos + 1].isdigit():
            components.append(("~" if ch == "D" else "") + components[-1])
            pos += 2
            continue
        break
    if not components:
        return None
    if any(not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", c.lstrip("~"))
           for c in components):
        return None
    return "::".join(components)


def _skip_reason(name: str, skip_names: frozenset) -> Optional[str]:
    raw = (name or "").strip()
    if not raw:
        return "пустое имя"
    if raw.lower() in skip_names:
        return "точка входа скетча (main/setup/loop), не библиотечная функция"
    if _PLACEHOLDER_RE.match(raw):
        return "автоматическая заглушка дизассемблера, а не настоящее имя"
    if raw.startswith((".L", "$")):
        return "локальная метка компилятора"
    if raw.startswith("_Z") and demangle_simple(raw) is None:
        return "C++ mangled-имя не разбирается минимальным деманглером (сложный шаблон/operator)"
    if sanitize_symbol_name(raw, fallback_prefix="fn") is None:
        return "имя не приводится к допустимому идентификатору"
    return None


def rules_from_named_instructions(
    named_insns: Mapping[str, Sequence[Any]],
    *,
    source: str = "",
    arch: str = "avr",
    skip_names: frozenset = DEFAULT_SKIP_NAMES,
    priority: int = DEFAULT_EXTRACT_PRIORITY,
    max_pattern_insns: int = DEFAULT_MAX_PATTERN_INSNS,
) -> ExtractionReport:
    """Правила по карте «имя функции -> её инструкции» с отчётом о пропущенных."""
    report = ExtractionReport(considered=len(named_insns))
    for name in sorted(named_insns):
        reason = _skip_reason(name, skip_names)
        if reason is not None:
            report.skipped.append((name, reason))
            continue
        rule = rule_from_instructions(
            name, named_insns[name], source=source, arch=arch,
            priority=priority, max_pattern_insns=max_pattern_insns,
        )
        if rule is None:
            report.skipped.append((name, "слишком короткая/пустая функция или стёртая flash"))
            continue
        report.rules.append(rule)
    return report


def rules_from_ir_program(
    program: Any,
    names_by_addr: Mapping[int, str],
    *,
    source: str = "",
    arch: str = "avr",
    **kwargs: Any,
) -> ExtractionReport:
    """Правила по IR-программе и известным именам функций (адрес -> имя).

    Адреса символов ELF могут быть байтовыми, а адреса IR — теми же байтами
    листинга; для AVR дополнительно пробуется адрес, делённый/умноженный на 2
    (словная адресация), чтобы не терять функции из-за соглашения об адресах.
    """
    named: Dict[str, List[Dict[str, Any]]] = {}
    report = ExtractionReport(considered=len(names_by_addr))
    for addr in sorted(names_by_addr):
        name = names_by_addr[int(addr)]
        entry = None
        for cand in (int(addr), int(addr) // 2 if int(addr) % 2 == 0 else None, int(addr) * 2):
            if cand is not None and cand in program.functions:
                entry = cand
                break
        if entry is None:
            report.skipped.append((name, f"нет функции IR по адресу 0x{int(addr):X}"))
            continue
        insns = [
            {
                "mnemonic": program.records[a].get("mnemonic", ""),
                "operands": program.records[a].get("operands", ()),
                "bytes": program.records[a].get("bytes", ()),
            }
            for a in program.functions[entry].addresses
            if a in program.records
        ]
        named.setdefault(name, []).extend(insns)
    inner = rules_from_named_instructions(named, source=source, arch=arch, **kwargs)
    report.rules = inner.rules
    report.skipped.extend(inner.skipped)
    return report


# --- файл пользовательской базы: чтение/слияние --------------------------------------


def rule_to_dict(rule: FunctionSignatureRule) -> Dict[str, Any]:
    """Правило -> JSON-объект в формате `SignatureDatabase.from_json_file`."""
    return {
        "name": rule.name,
        "prototype": rule.prototype,
        "category": rule.category,
        "description": rule.description,
        "arch": rule.arch,
        "pattern_hex": rule.pattern_hex,
        "mnemonic_seq": list(rule.mnemonic_seq),
        "required_mnemonics": list(rule.required_mnemonics),
        "min_insns": rule.min_insns,
        "max_insns": rule.max_insns,
        "priority": rule.priority,
    }


def _rule_from_dict(item: Any) -> FunctionSignatureRule:
    if not isinstance(item, dict) or not item.get("name"):
        raise ValueError("Запись пользовательской базы сигнатур без имени.")
    return FunctionSignatureRule(
        name=str(item["name"]).strip(),
        prototype=str(item.get("prototype") or "").strip(),
        category=str(item.get("category") or "custom").strip(),
        description=str(item.get("description") or "").strip(),
        arch=str(item.get("arch") or "avr").strip().lower(),
        pattern_hex=str(item.get("pattern_hex") or ""),
        mnemonic_seq=tuple(str(x) for x in (item.get("mnemonic_seq") or ())),
        required_mnemonics=tuple(
            str(x).lower() for x in (item.get("required_mnemonics") or ())
        ),
        min_insns=int(item.get("min_insns") or 0),
        max_insns=int(item.get("max_insns") or 0),
        priority=int(item.get("priority") or 20),
    )


def _rule_key(rule: FunctionSignatureRule) -> Tuple[str, str, str, Tuple[str, ...]]:
    return (rule.name.lower(), rule.arch.lower(), rule.pattern_hex.strip().lower(),
            tuple(s.strip().lower() for s in rule.mnemonic_seq))


def merge_rules_into_file(path: str | Path, rules: Sequence[FunctionSignatureRule]) -> MergeReport:
    """Слить правила в JSON-базу пользователя: без дублей, атомарно.

    Дубликат = то же имя+arch+паттерн. Тот же `name` с другим паттерном —
    вариант другого тулчейна/`-O`, он добавляется рядом, а не затирает.
    Битый существующий файл не перезаписывается: исключение, файл как был.
    """
    target = Path(path)
    existing: List[FunctionSignatureRule] = []
    if target.is_file():
        raw = json.loads(target.read_text(encoding="utf-8"))
        items = raw.get("signatures", raw) if isinstance(raw, dict) else raw
        if not isinstance(items, list):
            raise ValueError("JSON пользовательской базы сигнатур должен содержать список.")
        existing = [_rule_from_dict(item) for item in items]

    keys = {_rule_key(r): r for r in existing}
    merged: List[FunctionSignatureRule] = list(existing)
    added = 0
    unchanged = 0
    for rule in rules:
        key = _rule_key(rule)
        if key in keys:
            unchanged += 1
            continue
        keys[key] = rule
        merged.append(rule)
        added += 1

    payload = {"signatures": [rule_to_dict(r) for r in merged]}
    text = json.dumps(payload, ensure_ascii=False, indent=2) + "\n"
    target.parent.mkdir(parents=True, exist_ok=True)
    tmp = target.with_name(f".{target.name}.{os.getpid()}.tmp")
    try:
        tmp.write_text(text, encoding="utf-8")
        os.replace(tmp, target)
    finally:
        if tmp.exists():
            tmp.unlink()
    return MergeReport(added=added, unchanged=unchanged, total=len(merged), path=str(target))


# --- ELF: исполняемые секции и извлечение по файлу -----------------------------------

_ELF_MAGIC = b"\x7fELF"
_SHT_PROGBITS = 1
_SHF_EXECINSTR = 0x4


@dataclass(frozen=True)
class ElfCodeSection:
    name: str
    addr: int
    data: bytes


def _read_cstr(buf: bytes, offset: int) -> str:
    if offset < 0 or offset >= len(buf):
        return ""
    end = buf.find(b"\x00", offset)
    return buf[offset:(len(buf) if end == -1 else end)].decode("utf-8", errors="replace")


def elf_code_sections(data: bytes) -> List[ElfCodeSection]:
    """Исполняемые секции ELF32/ELF64 (LE/BE) с их байтами.

    Чистый Python по заголовкам секций, с теми же лимитами, что и импорт
    символов: битые смещения не материализуются за пределы буфера.
    """
    if len(data) < 52 or not data.startswith(_ELF_MAGIC):
        raise ValueError("Некорректный заголовок ELF.")
    if len(data) > MAX_SYMBOL_FILE_BYTES:
        raise ValueError("Размер ELF превышает допустимый лимит.")
    ei_class, ei_data = data[4], data[5]
    if ei_class not in (1, 2) or ei_data not in (1, 2):
        raise ValueError(f"Неподдерживаемый класс/порядок байт ELF: {ei_class}/{ei_data}.")
    end = "<" if ei_data == 1 else ">"
    if ei_class == 1:
        (_etype, _machine, _ver, _entry, _phoff, e_shoff, _flags, _ehsz,
         _phent, _phnum, e_shentsize, e_shnum, e_shstrndx) = struct.unpack_from(
            f"{end}HHIIIIIHHHHHH", data, 16)
        min_shent = 40
    else:
        if len(data) < 64:
            raise ValueError("Усечённый заголовок ELF64.")
        (_etype, _machine, _ver, _entry, _phoff, e_shoff, _flags, _ehsz,
         _phent, _phnum, e_shentsize, e_shnum, e_shstrndx) = struct.unpack_from(
            f"{end}HHIQQQIHHHHHH", data, 16)
        min_shent = 64
    if e_shoff == 0 or e_shnum == 0:
        return []
    if e_shnum > _MAX_ELF_SECTIONS:
        raise ValueError(f"Слишком много секций ELF ({e_shnum} > {_MAX_ELF_SECTIONS}).")
    if e_shentsize < min_shent or e_shoff + e_shnum * e_shentsize > len(data):
        raise ValueError("Таблица секций ELF выходит за пределы файла.")

    sections: List[Dict[str, int]] = []
    for i in range(e_shnum):
        off = e_shoff + i * e_shentsize
        if ei_class == 1:
            sh_name, sh_type, sh_flags, sh_addr, sh_offset, sh_size, *_rest = \
                struct.unpack_from(f"{end}IIIIIIIIII", data, off)
        else:
            sh_name, sh_type, sh_flags, sh_addr, sh_offset, sh_size, *_rest = \
                struct.unpack_from(f"{end}IIQQQQIIQQ", data, off)
        sections.append({"name_off": sh_name, "type": sh_type, "flags": sh_flags,
                         "addr": sh_addr, "offset": sh_offset, "size": sh_size})

    shstrtab = b""
    if 0 <= e_shstrndx < len(sections):
        ss = sections[e_shstrndx]
        if 0 <= ss["offset"] and ss["offset"] + ss["size"] <= len(data):
            shstrtab = data[ss["offset"]:ss["offset"] + ss["size"]]

    out: List[ElfCodeSection] = []
    for sec in sections:
        if sec["type"] != _SHT_PROGBITS or not (sec["flags"] & _SHF_EXECINSTR):
            continue
        if sec["size"] <= 0 or sec["offset"] < 0 or sec["offset"] + sec["size"] > len(data):
            continue
        out.append(ElfCodeSection(
            name=_read_cstr(shstrtab, sec["name_off"]) or ".text",
            addr=int(sec["addr"]),
            data=bytes(data[sec["offset"]:sec["offset"] + sec["size"]]),
        ))
    return out


def _capstone_named_instructions(
    sections: Sequence[ElfCodeSection], symbols: Sequence[Any], mcu_type: str
) -> Dict[str, List[Dict[str, Any]]]:
    """Инструкции по символам через capstone (если установлен)."""
    try:
        import capstone  # type: ignore[import-not-found]
    except ImportError as exc:
        raise RuntimeError(
            "Нет дизассемблера для ELF: установите capstone (`pip install capstone`) "
            "или avr-objdump в составе тулчейна AVR (приложение находит его через "
            "ToolchainFinder, включая автоматическое обнаружение Arduino IDE 2.x "
            "и каталога Arduino15; альтернатива — путь в Настройки → Тулчейн)."
        ) from exc
    from core.backends.capstone_backend import _resolve_capstone_arch_mode

    cs_arch, cs_mode = _resolve_capstone_arch_mode({"architecture": "avr"})
    if cs_arch is None:  # pragma: no cover - зависит от сборки capstone
        raise RuntimeError("Capstone не поддерживает AVR в этой сборке.")
    md = capstone.Cs(cs_arch, cs_mode)
    if hasattr(md, "skipdata"):
        md.skipdata = True

    funcs = sorted(
        (s for s in symbols if s.kind == "function" and s.space == "code"),
        key=lambda s: s.address,
    )
    bounds: Dict[int, int] = {}
    for idx, sym in enumerate(funcs):
        if sym.size and sym.size > 0:
            bounds[sym.address] = sym.address + sym.size
        elif idx + 1 < len(funcs):
            bounds[sym.address] = funcs[idx + 1].address
        else:
            bounds[sym.address] = sym.address + len(sections[0].data) if sections else sym.address

    named: Dict[str, List[Dict[str, Any]]] = {s.name: [] for s in funcs}
    addr_to_name = [(s.address, bounds[s.address], s.name) for s in funcs]
    for section in sections:
        for insn in md.disasm(section.data, section.addr):
            for start, end, name in addr_to_name:
                if start <= insn.address < end:
                    named[name].append({
                        "mnemonic": insn.mnemonic,
                        "operands": tuple(
                            p.strip() for p in insn.op_str.split(",") if p.strip()
                        ),
                        "bytes": list(insn.bytes),
                    })
                    break
    return named


def extract_from_elf(
    path: str | Path,
    *,
    mcu_type: str = "atmega328p",
    f_cpu: int = 16_000_000,
    arch: str = "avr",
    disassembler: Optional[Callable[[Sequence[ElfCodeSection], str], str]] = None,
    source: Optional[str] = None,
) -> ExtractionReport:
    """Сигнатуры из ELF с `.symtab`: имена — из символов, код — дизассемблированием.

    `disassembler(sections, mcu_type) -> asm_text` даёт вызывающий код (GUI-воркер
    на avr-objdump); без него — capstone, если установлен.
    """
    p = Path(path)
    data = p.read_bytes()
    src_label = source or p.name
    symbols = parse_elf_symbols(data, is_avr=(arch == "avr"))
    names_by_addr = {
        s.address: s.name for s in symbols if s.kind == "function" and s.space == "code"
    }
    if not names_by_addr:
        raise ValueError(f"В {p.name} нет функций с символами — сигнатуры учить не из чего.")
    sections = elf_code_sections(data)
    if not sections:
        raise ValueError(f"В {p.name} нет исполняемых секций с кодом.")

    if disassembler is not None:
        from core.analysis.ir_program import build_ir_program

        asm_text = disassembler(sections, mcu_type)
        program = build_ir_program(asm_text, mcu_type=mcu_type, f_cpu=f_cpu)
        return rules_from_ir_program(
            program, names_by_addr, source=src_label, arch=arch
        )
    named = _capstone_named_instructions(sections, symbols, mcu_type)
    return rules_from_named_instructions(named, source=src_label, arch=arch)
