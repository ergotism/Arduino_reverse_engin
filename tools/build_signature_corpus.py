#!/usr/bin/env python3
"""Пакетное наращивание базы сигнатур: корпус учебных скетчей -> ELF -> правила.

Без `--compile` только генерирует скетчи каталога (`core.analysis.signature_corpus`)
в выходной каталог с манифестом. С `--compile` дополнительно собирает каждый
скетч офлайн через arduino-cli (локально, без сети), извлекает сигнатуры из
готовых ELF (`core.analysis.signature_extractor`) и сливает их в пользовательскую
базу `config/signatures_custom.json` (или `--db`), откуда GUI подхватывает их
при старте. Функции популярных библиотек добавляются внешним каталогом:
`--catalog extra.json` (записи вида {"id", "title", "body", "includes",
"globals", "targets"}).

Примеры:
  python tools/build_signature_corpus.py --out corpus
  python tools/build_signature_corpus.py --out corpus --compile --board uno_r3
  python tools/build_signature_corpus.py --out corpus --compile --only millis,memcpy_probe

Коды возврата: 0 — всё собралось (или только генерация); 1 — были ошибки
компиляции отдельных скетчей; 2 — нет arduino-cli/неизвестная плата.
"""

from __future__ import annotations

import argparse
import json
import shutil
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from core.analysis.signature_corpus import (
    ARDUINO_AVR_CORPUS,
    CorpusEntry,
    generate_corpus,
    load_catalog_file,
)
from core.analysis.signature_extractor import (
    extract_from_elf,
    get_custom_signature_db_path,
    merge_rules_into_file,
)
from core.arduino_compiler import ArduinoCliCompiler
from core.mcu_profiles import board_fqbn, get_mcu_profile


def _disassemble_objdump(sections, mcu_type: str) -> str:
    """Дизассемблер ELF-секций для экстрактора: avr-objdump по временным .bin."""
    import tempfile

    from core.backends.objdump_backend import GenericObjdumpBackend

    backend = GenericObjdumpBackend()
    texts = []
    with tempfile.TemporaryDirectory(prefix="sig-corpus-") as tmp:
        for idx, section in enumerate(sections):
            seg_file = Path(tmp) / f"seg_{idx}.bin"
            seg_file.write_bytes(section.data)
            result = backend.disassemble(seg_file, mcu_type=mcu_type)
            texts.append(str(result.get("asm_text") or ""))
    return "\n".join(texts)


def _select_entries(args) -> tuple[CorpusEntry, ...]:
    entries = list(ARDUINO_AVR_CORPUS)
    if args.catalog:
        entries.extend(load_catalog_file(args.catalog))
    if args.only:
        wanted = {x.strip() for x in args.only.split(",") if x.strip()}
        entries = [e for e in entries if e.entry_id in wanted]
    if args.limit and args.limit > 0:
        entries = entries[: args.limit]
    return tuple(entries)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", type=Path, default=Path("signature_corpus"),
                        help="каталог корпуса (скетчи + manifest.json)")
    parser.add_argument("--board", default="uno_r3", help="board_id пресета, напр. uno_r3, mega_2560")
    parser.add_argument("--fqbn", default="", help="FQBN платы (переопределяет --board)")
    parser.add_argument("--mcu", default="atmega328p", help="тип МК для дизассемблирования ELF")
    parser.add_argument("--compile", action="store_true",
                        help="компилировать каждый скетч и извлекать сигнатуры (без флага — только генерация)")
    parser.add_argument("--only", default="", help="список id записей через запятую")
    parser.add_argument("--limit", type=int, default=0, help="только первые N записей")
    parser.add_argument("--catalog", type=Path, default=None,
                        help="внешний JSON-каталог записей (функции библиотек)")
    parser.add_argument("--db", type=Path, default=None,
                        help="файл пользовательской базы сигнатур (по умолчанию config/signatures_custom.json)")
    parser.add_argument("--no-merge", action="store_true", help="не сливать правила в базу, только отчёт")
    parser.add_argument("--keep-build", action="store_true",
                        help="не удалять выходы компиляции после извлечения")
    parser.add_argument("--timeout", type=int, default=300, help="таймаут сборки одного скетча, с")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    entries = _select_entries(args)
    if not entries:
        print("Нет записей корпуса для обработки (--only/--catalog?).", file=sys.stderr)
        return 2

    manifest = generate_corpus(args.out, entries)
    print(f"Скетчей сгенерировано: {len(entries)} -> {args.out}")
    if not args.compile:
        print("Генерация без компиляции. Для извлечения сигнатур повторите с --compile "
              "(нужен локальный arduino-cli с установленным ядром AVR).")
        return 0

    fqbn = args.fqbn or board_fqbn(args.board)
    if not fqbn:
        print(f"Неизвестная плата {args.board!r}: нет FQBN. Укажите --fqbn явно.", file=sys.stderr)
        return 2
    compiler = ArduinoCliCompiler.from_config()
    if not compiler.check_tools():
        print(compiler.doctor_hint(fqbn), file=sys.stderr)
        return 2

    prof = get_mcu_profile(args.mcu) or {}
    arch = str(prof.get("architecture", "avr"))
    f_cpu = int(prof.get("f_cpu", 16_000_000))
    build_root = args.out / "_build"
    staging_parent = build_root / "staging"
    staging_parent.mkdir(parents=True, exist_ok=True)

    all_rules = []
    compiled_ok = 0
    manifest_by_id = {item["id"]: item for item in manifest["entries"]}
    for entry in entries:
        item = manifest_by_id[entry.entry_id]
        build_out = build_root / entry.entry_id
        print(f"[compile] {entry.entry_id} ({entry.title}) ...", flush=True)
        result = compiler.compile_sketch(
            args.out / entry.entry_id, fqbn, build_out,
            board_id=args.board, staging_parent=staging_parent, timeout=args.timeout,
        )
        item["compiled"] = bool(result.get("success"))
        if not result.get("success"):
            item["error"] = str(result.get("error") or "компиляция не удалась")[:500]
            print(f"  FAIL: {item['error']}")
            continue
        compiled_ok += 1
        elf_path = result.get("elf_path")
        item["elf"] = str(elf_path) if elf_path else None
        if not elf_path:
            item["error"] = "arduino-cli не вернул .elf в выходном каталоге"
            print(f"  FAIL: {item['error']}")
            continue
        try:
            try:
                report = extract_from_elf(
                    elf_path, mcu_type=args.mcu, f_cpu=f_cpu, arch=arch,
                    disassembler=_disassemble_objdump)
            except (RuntimeError, ValueError):
                report = extract_from_elf(elf_path, mcu_type=args.mcu, f_cpu=f_cpu, arch=arch)
        except Exception as exc:  # один битый ELF не останавливает весь корпус
            item["error"] = f"извлечение: {exc}"[:500]
            print(f"  FAIL: {item['error']}")
            continue
        all_rules.extend(report.rules)
        extracted_names = sorted({r.name for r in report.rules})
        item["extracted"] = extracted_names
        item["missing_targets"] = [t for t in entry.targets if t not in extracted_names]
        print(f"  правил: {len(report.rules)}; целей не найдено: {item['missing_targets'] or '—'}")
        if not args.keep_build:
            shutil.rmtree(build_out, ignore_errors=True)

    (args.out / "manifest.json").write_text(
        json.dumps(manifest, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")

    unique_names = sorted({r.name for r in all_rules})
    print(f"\nИтого: собрано {compiled_ok}/{len(entries)}, извлечено правил "
          f"{len(all_rules)} (имён: {len(unique_names)})")
    missing_all = sorted({
        t for item in manifest["entries"] for t in (item.get("missing_targets") or [])
    })
    if missing_all:
        print("Цели без символа в ELF (макросы/inline/оптимизация): " + ", ".join(missing_all))

    if not args.no_merge and all_rules:
        target_db = args.db or get_custom_signature_db_path()
        merge = merge_rules_into_file(target_db, all_rules)
        print(f"База сигнатур {merge.path}: добавлено {merge.added}, "
              f"уже было {merge.unchanged}, всего {merge.total}.")
    return 0 if compiled_ok == len(entries) else 1


if __name__ == "__main__":
    raise SystemExit(main())
