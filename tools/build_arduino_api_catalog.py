#!/usr/bin/env python3
"""Каталог отпечатков Arduino Core API по компиляторным пробам (план §7.1, PR-6).

Зачем: детекторы pulseIn/shiftOut/shiftIn/SoftwareSerial нельзя выдумывать
эвристиками — план требует отпечатков, снятых с настоящего скомпилированного
ядра, и проверки устойчивости на двух платах (uno/mega2560).

Инструмент (dev-only, в офлайн-продукт не ходит):
1. Для каждого API компилирует минимальный probe-скетч заданным arduino-cli
   с ядром arduino:avr@1.8.8 для каждого FQBN из списка (по умолчанию
   uno + mega:cpu=atmega2560).
2. Из ELF берёт символы (avr-nm -S: адрес+размер, методология
   tools/avr_library_fingerprints.py) и дизассемблер (avr-objdump).
3. Строит позиционно-независимые отпечатки функций существующим механизмом
   core/analysis/firmware_diff.fingerprint_asm_functions.
4. Пишет каталог JSON: {api, fqbn, board, symbol, fingerprint, insn_count,
   size_bytes, tokens}. Токены хранятся, чтобы рантайм-детектор мог делать
   и точное совпадение (fingerprint), и частичное (Jaccard биграмм — hint).

Запуск: локально с установленным arduino-cli + ядром arduino:avr, либо в CI
(.github/workflows/arduino-api-catalog.yml — закреплённые версии как в
convey15-build.yml). Без тулчейна — честный exit 2 с подсказкой, а не пустой
каталог.

Коды выхода: 0 — каталог собран (в --check: всё устойчиво);
1 — --check нашёл нестабильные отпечатки между платами;
2 — нет тулчейна/ошибка сборки пробы.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from core.analysis.avr_hardware_defs import AVR_SRAM_BOUNDS  # noqa: E402
from core.analysis.firmware_diff import fingerprint_asm_functions  # noqa: E402

CATALOG_GENERATOR = "build_arduino_api_catalog"
CATALOG_SCHEMA = 1
CORE_VERSION = "1.8.8"

# Минимальные probe-скетчи: один API — один скетч (план §7.1 п.1).
PROBE_SKETCHES: dict[str, dict] = {
    # Ядро arduino:avr собирается с -flto: одиночный вызов малой функции
    # инлайнится в loop(), и символа в ELF нет (подтверждено CI-прогоном).
    # Вызов через volatile-указатель на функцию инлайнинг запрещает, тело
    # функции при этом остаётся ровно тем, что компилятор строит для ядра.
    "pulseIn": {
        "source": (
            "static unsigned long (*volatile pulse_in_fn)(uint8_t, uint8_t, unsigned long) = pulseIn;\n"
            "void setup() { pinMode(7, INPUT); }\n"
            "void loop() { unsigned long w = pulse_in_fn(7, HIGH, 1000000UL); (void)w; }\n"
        ),
        "symbols": ["pulseIn", "countPulseASM"],
    },
    "pulseInLong": {
        "source": (
            "static unsigned long (*volatile pulse_in_long_fn)(uint8_t, uint8_t, unsigned long) = pulseInLong;\n"
            "void setup() { pinMode(7, INPUT); }\n"
            "void loop() { unsigned long w = pulse_in_long_fn(7, HIGH, 100000UL); (void)w; }\n"
        ),
        "symbols": ["pulseInLong"],
    },
    "shiftOut": {
        "source": (
            "static void (*volatile shift_out_fn)(uint8_t, uint8_t, uint8_t, uint8_t) = shiftOut;\n"
            "void setup() { pinMode(8, OUTPUT); pinMode(9, OUTPUT); }\n"
            "void loop() { shift_out_fn(8, 9, MSBFIRST, 0xA5); }\n"
        ),
        "symbols": ["shiftOut"],
    },
    "shiftIn": {
        "source": (
            "static uint8_t (*volatile shift_in_fn)(uint8_t, uint8_t, uint8_t) = shiftIn;\n"
            "void setup() { pinMode(10, INPUT); pinMode(9, OUTPUT); }\n"
            "void loop() { uint8_t v = shift_in_fn(10, 9, LSBFIRST); (void)v; }\n"
        ),
        "symbols": ["shiftIn"],
    },
    "SoftwareSerial": {
        "source": (
            "#include <SoftwareSerial.h>\n"
            "SoftwareSerial ss(10, 11);\n"
            "static void (SoftwareSerial::*volatile begin_fn)(long) = &SoftwareSerial::begin;\n"
            "static int (SoftwareSerial::*volatile read_fn)() = &SoftwareSerial::read;\n"
            "static int (SoftwareSerial::*volatile available_fn)() = &SoftwareSerial::available;\n"
            "static size_t (SoftwareSerial::*volatile write_fn)(uint8_t) =\n"
            "    static_cast<size_t (SoftwareSerial::*)(uint8_t)>(&SoftwareSerial::write);\n"
            "void setup() { (ss.*begin_fn)(9600); }\n"
            "void loop() { if ((ss.*available_fn)()) { int c = (ss.*read_fn)(); (void)(ss.*write_fn)((uint8_t)c); } }\n"
        ),
        # C++-методы: символы мангленные, отбираем все с подстрокой класса.
        "symbols": [],
        "symbol_substring": "SoftwareSerial",
    },
    "__empty__": {
        "source": "void setup() {}\nvoid loop() {}\n",
        # Пустые setup/loop компилятор выбрасывает (gc-sections/LTO) — символов нет;
        # собираем все кодовые символы .text как «не-API» контрольный состав.
        "symbols": [],
        "collect_all_code_symbols": True,
    },
}

DEFAULT_FQBN_BOARDS = {
    "arduino:avr:uno": "atmega328p",
    "arduino:avr:mega:cpu=atmega2560": "atmega2560",
}

_NM_RE = re.compile(r"^([0-9a-fA-F]+)\s+([0-9a-fA-F]+)\s+([tTwW])\s+(\S+)$")
_OBJDUMP_RE = re.compile(r"^\s*([0-9a-fA-F]+):\s+(.*)$")
_BYTE_TOKEN_RE = re.compile(r"^[0-9a-fA-F]{2}(?:\s+|$)")


def parse_nm_symbols(output: str, *, min_size: int = 16) -> dict[str, tuple[int, int]]:
    """avr-nm -S: явные адрес+размер; дублирующиеся имена выбрасываются (неоднозначны)."""
    symbols: dict[str, tuple[int, int]] = {}
    duplicates: set[str] = set()
    for line in (output or "").splitlines():
        match = _NM_RE.match(line.strip())
        if not match:
            continue
        start, size = int(match.group(1), 16), int(match.group(2), 16)
        name = match.group(4)
        if start % 2 or size < min_size:
            continue
        if name in symbols:
            duplicates.add(name)
        else:
            symbols[name] = (start, size)
    for name in duplicates:
        symbols.pop(name, None)
    return symbols


_READELF_RE = re.compile(
    r"^\s*\d+:\s+([0-9a-fA-F]+)\s+(\d+)\s+(FUNC|NOTYPE)\s+(\S+)\s+\S+\s+(\S+)\s+(\S+)\s*$")
_OBJDUMP_HEADER_RE = re.compile(r"^([0-9a-fA-F]+) <([^>]+)>:\s*$")


def parse_readelf_symbols(output: str, *, min_size: int = 2) -> dict[str, tuple[int, int]]:
    """avr-readelf -sW: Value Size Type Bind Vis Ndx Name; размеры — st_size из ELF.

    Основной источник правды (в отличие от avr-nm -S в avr-gcc 7.3, который
    почти не печатает размеры). Дублирующиеся имена выбрасываются."""
    symbols: dict[str, tuple[int, int]] = {}
    duplicates: set[str] = set()
    for line in (output or "").splitlines():
        match = _READELF_RE.match(line.strip())
        if not match:
            continue
        addr, size = int(match.group(1), 16), int(match.group(2))
        name = match.group(6).split("@")[0]
        if size < min_size or addr % 2:
            continue
        if name in symbols:
            duplicates.add(name)
        else:
            symbols[name] = (addr, size)
    for name in duplicates:
        symbols.pop(name, None)
    return symbols


def parse_objdump_headers(output: str) -> list[tuple[int, str]]:
    """Заголовки «<addr> <символ>:» дизассемблера objdump — запасные границы функций."""
    headers: list[tuple[int, str]] = []
    for line in (output or "").splitlines():
        match = _OBJDUMP_HEADER_RE.match(line.strip())
        if match:
            headers.append((int(match.group(1), 16), match.group(2)))
    return headers


_NM_PLAIN_RE = re.compile(r"^([0-9a-fA-F]+)\s+([A-Za-z])\s+(\S+)$")


def parse_nm_plain(output: str) -> dict[str, int]:
    """Классический avr-nm (без -S): адрес+тип+имя есть у всех символов,
    в отличие от колонки размеров, которую avr-gcc 7.3 печатает редко."""
    starts: dict[str, int] = {}
    duplicates: set[str] = set()
    for line in (output or "").splitlines():
        match = _NM_PLAIN_RE.match(line.strip())
        if not match:
            continue
        addr, name = int(match.group(1), 16), match.group(3)
        if addr % 2:
            continue
        if name in starts:
            duplicates.add(name)
        else:
            starts[name] = addr
    for name in duplicates:
        starts.pop(name, None)
    return starts


def elf_symbols(bin_dir: Path, elf: Path) -> tuple[dict[str, tuple[int, int]], str]:
    """(символы с размерами, диагностика).

    Источники: readelf (размеры из st_size — где проставлены), классический
    nm (адреса всех символов). Размер 0 допустим: граница функции тогда
    берётся по следующему заголовку objdump в build_catalog."""
    readelf_symbols: dict[str, tuple[int, int]] = {}
    diag_parts: list[str] = []
    readelf = bin_dir / "avr-readelf"
    if readelf.is_file():
        res = _run([str(readelf), "-sW", str(elf)])
        readelf_symbols = parse_readelf_symbols(res.stdout)
        diag_parts.append(f"readelf={len(readelf_symbols)}")
        if len(readelf_symbols) < 10:  # диагностика по сырым строкам readelf
            pulse = [l.strip() for l in (res.stdout or "").splitlines()
                     if "pulse" in l.lower()][:3]
            diag_parts.append(f"readelf_pulse_lines={pulse}")
    nm_res = _run([str(bin_dir / "avr-nm"), str(elf)])
    starts = parse_nm_plain(nm_res.stdout)
    diag_parts.append(f"nm_plain={len(starts)}")
    symbols: dict[str, tuple[int, int]] = {}
    for name, addr in starts.items():
        raddr, rsize = readelf_symbols.get(name, (addr, 0))
        symbols[name] = (raddr if raddr else addr, rsize)
    for name, value in readelf_symbols.items():
        symbols.setdefault(name, value)
    return symbols, " ".join(diag_parts)


def parse_objdump_insns(output: str) -> list[tuple[int, str, str]]:
    """avr-objdump -d (--no-show-raw-insn или с байтами): [(addr, mnemonic, operands)]."""
    insns: list[tuple[int, str, str]] = []
    for line in (output or "").splitlines():
        match = _OBJDUMP_RE.match(line)
        if not match:
            continue
        rest = match.group(2).strip()
        # Срезать сырые байты инструкции («cf ef» в начале), если вывод с ними.
        while True:
            byte_match = _BYTE_TOKEN_RE.match(rest)
            if not byte_match:
                break
            rest = rest[byte_match.end():].strip()
        if not rest or rest.startswith("<"):
            continue
        parts = rest.split(None, 1)
        mnemonic = parts[0].lower()
        operands = parts[1] if len(parts) > 1 else ""
        # Аннотации вида «<symbol>» и комментарии objdump не часть операндов.
        operands = re.sub(r"\s*<[^>]*>\s*$", "", operands)
        operands = operands.split(";")[0].strip()
        insns.append((int(match.group(1), 16), mnemonic, operands))
    return insns


def to_pseudo_dump(symbol: str, insns: list[tuple[int, str, str]]) -> str:
    """Переупаковка в формат проекта (метка + «insn ; 0xADDR») для fingerprint_asm_functions."""
    lines = [f"{symbol}:"]
    for addr, mnemonic, operands in insns:
        lines.append(f"    {mnemonic} {operands} ; 0x{addr:X}".rstrip())
    return "\n".join(lines) + "\n"


def fingerprint_symbol(symbol: str, insns: list[tuple[int, str, str]], *,
                       sram_start: int = 0x0100) -> dict | None:
    """Отпечаток одной функции по её инструкциям; None, если функция пуста."""
    if not insns:
        return None
    pseudo = to_pseudo_dump(symbol, insns)
    fps = fingerprint_asm_functions(pseudo, known_names={symbol: symbol},
                                    sram_start=sram_start)
    for fp in fps:
        if fp.name == symbol:
            return {"fingerprint": fp.digest, "insn_count": fp.insn_count,
                    "tokens": list(fp.tokens)}
    return None


def _bigrams(tokens: list[str]) -> Counter:
    if not tokens:
        return Counter()
    if len(tokens) == 1:
        return Counter({(tokens[0], ""): 1})
    return Counter(zip(tokens, tokens[1:]))


def _jaccard(a: Counter, b: Counter) -> float:
    if not a and not b:
        return 1.0
    if not a or not b:
        return 0.0
    inter = sum((a & b).values())
    union = sum((a | b).values())
    return inter / union if union else 0.0


def check_catalog_stability(entries: list[dict]) -> dict:
    """Группирует по (api, symbol): устойчив, если отпечаток одинаков на всех платах."""
    groups: dict[tuple[str, str], list[dict]] = {}
    for entry in entries:
        groups.setdefault((entry["api"], entry["symbol"]), []).append(entry)
    report: dict = {"groups": {}, "stable": True}
    for (api, symbol), items in sorted(groups.items()):
        digests = sorted({item["fingerprint"] for item in items})
        boards = sorted(item["fqbn"] for item in items)
        stable = len(digests) == 1 and len(boards) >= 2
        similarities: dict[str, float] = {}
        if len(items) >= 2:
            base = _bigrams(items[0].get("tokens") or [])
            for other in items[1:]:
                similarities[other["fqbn"]] = round(
                    _jaccard(base, _bigrams(other.get("tokens") or [])), 4)
        report["groups"][f"{api}:{symbol}"] = {
            "boards": boards, "digests": digests, "stable": stable,
            "jaccard_vs_first": similarities,
        }
        if len(boards) >= 2 and not stable:
            report["stable"] = False
    return report


def find_avr_bin_dir(arduino_data: Path | None = None) -> Path | None:
    """Каталог bin установленного avr-gcc (новый по версии каталога), или None."""
    roots = []
    env_data = os.environ.get("ARDUINO_DIRECTORIES_DATA")
    if env_data:
        roots.append(Path(env_data))
    if arduino_data is not None:
        roots.append(arduino_data)
    roots.append(Path.home() / ".arduino15")
    candidates: list[Path] = []
    for root in roots:
        tools_dir = root / "packages" / "arduino" / "tools" / "avr-gcc"
        if tools_dir.is_dir():
            for version_dir in sorted(p for p in tools_dir.iterdir() if p.is_dir()):
                bin_dir = version_dir / "bin"
                if (bin_dir / "avr-objdump").is_file() and (bin_dir / "avr-nm").is_file():
                    candidates.append(bin_dir)
    return candidates[-1] if candidates else None


def _run(cmd: list[str], timeout: int = 360) -> subprocess.CompletedProcess:
    return subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)


def build_catalog(*, arduino_cli: str, arduino_data: Path | None,
                  fqbns: dict[str, str], apis: list[str] | None,
                  work_dir: Path) -> list[dict]:
    """Компилирует пробы и собирает записи каталога. Бросает RuntimeError с причиной."""
    bin_dir = find_avr_bin_dir(arduino_data)
    if bin_dir is None:
        raise RuntimeError(
            "не найден avr-gcc (avr-objdump/avr-nm) под packages/arduino/tools/avr-gcc: "
            "установите ядро arduino:avr (arduino-cli core install arduino:avr@1.8.8) "
            "или запустите в CI (.github/workflows/arduino-api-catalog.yml)")
    objdump = str(bin_dir / "avr-objdump")
    nm = str(bin_dir / "avr-nm")
    env = dict(os.environ)
    data_dir = arduino_data or (Path(env["ARDUINO_DIRECTORIES_DATA"]) if env.get("ARDUINO_DIRECTORIES_DATA") else None)
    if data_dir is not None:
        env["ARDUINO_DIRECTORIES_DATA"] = str(data_dir)

    selected = apis or list(PROBE_SKETCHES)
    unknown = [a for a in selected if a not in PROBE_SKETCHES]
    if unknown:
        raise RuntimeError(f"неизвестные пробы: {unknown}; доступно: {sorted(PROBE_SKETCHES)}")

    entries: list[dict] = []
    for api in selected:
        probe = PROBE_SKETCHES[api]
        sketch_dir = work_dir / api
        sketch_dir.mkdir(parents=True, exist_ok=True)
        (sketch_dir / f"{api}.ino").write_text(probe["source"], encoding="utf-8")
        for fqbn, mcu in fqbns.items():
            build_path = work_dir / f"build-{api}-{fqbn.replace(':', '_').replace('=', '-')}"
            build_path.mkdir(parents=True, exist_ok=True)
            res = _run([arduino_cli, "compile", "--fqbn", fqbn,
                        "--build-path", str(build_path), str(sketch_dir)])
            if res.returncode != 0:
                tail = (res.stderr or res.stdout or "")[-1500:]
                raise RuntimeError(
                    f"компиляция пробы {api} для {fqbn} не удалась:\n{tail}")
            elf = build_path / f"{api}.ino.elf"
            if not elf.is_file():
                # arduino-cli может класть ELF рядом со скетчем/в build-path; ищем ближайший.
                found = sorted(build_path.glob("*.elf")) or sorted(sketch_dir.glob("*.elf"))
                if not found:
                    raise RuntimeError(f"ELF пробы {api} ({fqbn}) не найден в {build_path}")
                elf = found[0]
            symbols, sym_diag = elf_symbols(bin_dir, elf)
            dis_res = _run([objdump, "-d", "--no-show-raw-insn", str(elf)], timeout=180)
            insns = parse_objdump_insns(dis_res.stdout)
            headers = parse_objdump_headers(dis_res.stdout)
            header_starts = sorted(a for a, _ in headers)
            header_names = {name for _, name in headers}
            wanted: list[str] = list(probe.get("symbols") or [])
            substring = probe.get("symbol_substring")
            if substring:
                # Только кодовые символы: objdump-заголовки есть лишь у функций
                # в .text; статические данные класса (active_object и т. п.) отсекаются.
                wanted += sorted(n for n in header_names if substring in n)
            if probe.get("collect_all_code_symbols"):
                wanted += sorted(header_names)
            missing = [s for s in probe.get("symbols") or [] if s not in symbols]
            if missing:
                similar = [s for s in symbols
                           if any(m.lower() in s.lower() for m in missing)
                           or "pulse" in s.lower() or "shift" in s.lower() or "count" in s.lower()]
                raise RuntimeError(
                    f"проба {api} ({fqbn}): символы не найдены в ELF: {missing}; "
                    f"elf={elf} {sym_diag} похожие={similar[:8]}")
            sram_start = AVR_SRAM_BOUNDS.get(mcu, (0x0100, 2048))[0]
            for symbol in wanted:
                start, size = symbols[symbol]
                end = start + size
                if size <= 0:  # запасная граница — следующий заголовок objdump
                    nxt = next((a for a in header_starts if a > start), None)
                    end = nxt if nxt is not None else start
                fn_insns = [i for i in insns if start <= i[0] < end]
                fp = fingerprint_symbol(symbol, fn_insns, sram_start=sram_start)
                if fp is None:
                    if symbol in (probe.get("symbols") or []):
                        raise RuntimeError(f"проба {api} ({fqbn}): пустой отпечаток для {symbol}")
                    print(f"проба {api} ({fqbn}): пропуск символа без кода: {symbol}")
                    continue
                entries.append({
                    "api": api, "fqbn": fqbn, "board_mcu": mcu, "symbol": symbol,
                    "fingerprint": fp["fingerprint"], "insn_count": fp["insn_count"],
                    "size_bytes": size, "tokens": fp["tokens"],
                })
            print(f"проба {api} × {fqbn}: {len(wanted)} символов")
    return entries


def _fail(message: str) -> int:
    """Печать в stderr + GitHub-аннотация (видна через API, когда логи недоступны)."""
    print(message, file=sys.stderr)
    escaped = message.replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A")
    print(f"::error title=API catalog probe failed::{escaped}")
    return 2


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--arduino-cli", default=os.environ.get("ARDUINO_CLI") or shutil.which("arduino-cli") or "",
                        help="путь к arduino-cli (или env ARDUINO_CLI / PATH)")
    parser.add_argument("--arduino-data", type=Path, default=None,
                        help="ARDUINO_DIRECTORIES_DATA (по умолчанию: env или ~/.arduino15)")
    parser.add_argument("--fqbn", action="append", default=[],
                        help="FQBN платы (можно несколько; по умолчанию uno + mega2560)")
    parser.add_argument("--api", action="append", default=[],
                        help="только эти пробы (можно несколько; по умолчанию все)")
    parser.add_argument("--output", type=Path, default=ROOT / "core" / "analysis" / "arduino_catalog.json")
    parser.add_argument("--work-dir", type=Path, default=None)
    parser.add_argument("--check", type=Path, default=None, metavar="CATALOG",
                        help="не компилировать: проверить устойчивость существующего каталога")
    args = parser.parse_args(argv)

    if args.check is not None:
        try:
            catalog = json.loads(args.check.read_text(encoding="utf-8"))
        except (OSError, ValueError) as exc:
            return _fail(f"каталог не читается: {exc}")
        report = check_catalog_stability(catalog.get("entries") or [])
        for name, group in report["groups"].items():
            status = "устойчив" if group["stable"] else "НЕУСТОЙЧИВ"
            print(f"{name}: {status} платы={group['boards']} отпечатков={len(group['digests'])} "
                  f"jaccard={group['jaccard_vs_first']}")
        print("ИТОГ: " + ("все отпечатки устойчивы на двух платах" if report["stable"]
                          else "есть неустойчивые отпечатки (детекторы по ним — только hint)"))
        if not report["stable"]:
            bad = [f"{name}(boards={g['boards']}, отпечатков={len(g['digests'])}, "
                   f"jaccard={g['jaccard_vs_first']})"
                   for name, g in report["groups"].items() if not g["stable"]]
            print("::error::неустойчивые отпечатки: " + "; ".join(bad))
        return 0 if report["stable"] else 1

    if not args.arduino_cli or not Path(args.arduino_cli).is_file():
        return _fail("arduino-cli не найден: укажите --arduino-cli, env ARDUINO_CLI или PATH. "
                     "В CI это делает .github/workflows/arduino-api-catalog.yml.")

    fqbns = {}
    for fqbn in args.fqbn or list(DEFAULT_FQBN_BOARDS):
        fqbns[fqbn] = DEFAULT_FQBN_BOARDS.get(fqbn, "")
    work_dir = args.work_dir or Path(tempfile.mkdtemp(prefix="api-catalog-"))
    work_dir.mkdir(parents=True, exist_ok=True)
    try:
        entries = build_catalog(arduino_cli=args.arduino_cli, arduino_data=args.arduino_data,
                                fqbns=fqbns, apis=args.api or None, work_dir=work_dir)
    except (RuntimeError, subprocess.TimeoutExpired, OSError) as exc:
        return _fail(f"сборка каталога не удалась: {exc}")

    catalog = {
        "schema": CATALOG_SCHEMA,
        "generator": CATALOG_GENERATOR,
        "core_version": CORE_VERSION,
        "entries": entries,
    }
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(catalog, ensure_ascii=False, indent=1) + "\n", encoding="utf-8")
    print(f"каталог записан: {args.output} ({len(entries)} записей)")
    report = check_catalog_stability(entries)
    for name, group in report["groups"].items():
        status = "устойчив" if group["stable"] else "НЕУСТОЙЧИВ"
        print(f"  {name}: {status} jaccard={group['jaccard_vs_first']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
