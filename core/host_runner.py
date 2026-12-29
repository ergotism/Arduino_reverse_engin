# core/host_runner.py
"""Хост-запуск сгенерированного варианта кода (IDE: кнопка «Run»).

Вариант собирается хост-g++ со стаб-заголовками DREAD (`_stub_headers`,
режим for_run: PROGMEM читает из `__host_flash`, SFR — обычные переменные,
Arduino API — заглушки) и исполняется с таймаутом:

- скетч с `setup()`/`loop()` — харнесс вызывает setup() и loop()
  `loop_calls` раз (режим `sketch`); бесконечный `for(;;)` внутри loop()
  честно завершается по таймауту (`timed_out=True`), а не «успехом»;
- файл со своим `int main()` — собирается и запускается как есть
  (режим `own_main`);
- трековые .cpp/.c без точки входа — линковочный smoke: компиляция +
  сборка с пустым main (режим `link_smoke`): доказывает только то, что
  вариант собирается и линкуется на хосте; в отчёте это названо прямо.

Замеряются: факт компиляции, код возврата, stdout/stderr (хвосты),
стенное время и пиковый RSS дочернего процесса (Linux). Это не эмуляция
AVR и не доказательство эквивалентности — для этого есть DREAD-2 и
`avr_executor`; здесь — быстрый «запусти и посмотри».
"""
from __future__ import annotations

import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Any, Optional

_SETUP_RE = re.compile(r"\bvoid\s+setup\s*\(")
_LOOP_RE = re.compile(r"\bvoid\s+loop\s*\(")
_MAIN_RE = re.compile(r"\bint\s+main\s*\(")
_MAX_TIMEOUT_S = 120.0
_TAIL = 8000


def _run_with_rusage(argv: list[str], *, timeout_s: float):
    """Запуск с точным пиковым RSS именно этого ребёнка (wait4 rusage).

    Возвращает (returncode|None, timed_out, stdout, stderr, peak_rss_kb).
    POSIX: потоки читают stdout/stderr, главный поток ждёт wait4(WNOHANG)
    с дедлайном; ru_maxrss относится к конкретному процессу варианта.
    Не-POSIX: subprocess.run, RSS честно None.
    """
    import os
    import threading

    if os.name != "posix":
        try:
            proc = subprocess.run(argv, capture_output=True, text=True,
                                  errors="replace", timeout=timeout_s)
            return proc.returncode, False, proc.stdout or "", proc.stderr or "", None
        except subprocess.TimeoutExpired as exc:
            out = exc.stdout.decode("utf-8", "replace") if isinstance(exc.stdout, bytes) else str(exc.stdout or "")
            err = exc.stderr.decode("utf-8", "replace") if isinstance(exc.stderr, bytes) else str(exc.stderr or "")
            return None, True, out, err, None

    proc = subprocess.Popen(argv, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                            text=True, errors="replace")
    chunks: dict[str, list[str]] = {"out": [], "err": []}

    def _drain(stream, key):
        try:
            while True:
                data = stream.read(4096)
                if not data:
                    break
                chunks[key].append(data)
        except (OSError, ValueError):
            pass

    readers = [
        threading.Thread(target=_drain, args=(proc.stdout, "out"), daemon=True),
        threading.Thread(target=_drain, args=(proc.stderr, "err"), daemon=True),
    ]
    for t in readers:
        t.start()

    deadline = time.monotonic() + max(0.01, float(timeout_s))
    timed_out = False
    status = 0
    rusage = None
    while True:
        wpid, st, ru = os.wait4(proc.pid, os.WNOHANG)
        if wpid == proc.pid:
            status, rusage = st, ru
            break
        if time.monotonic() >= deadline:
            timed_out = True
            proc.kill()
            _pid, status, rusage = os.wait4(proc.pid, 0)
            break
        time.sleep(0.002)
    proc.returncode = os.waitstatus_to_exitcode(status)
    for t in readers:
        t.join(timeout=2.0)
    rss = None
    if rusage is not None:
        # Linux: ru_maxrss в KiB; macOS: в байтах
        rss = int(rusage.ru_maxrss // 1024) if sys.platform == "darwin" else int(rusage.ru_maxrss)
    return (None if timed_out else proc.returncode), timed_out, \
        "".join(chunks["out"]), "".join(chunks["err"]), rss


def _host_compiler_candidates() -> list[Path]:
    """Стандартные места установки MinGW-w64/MSYS2/Git вне PATH.

    GUI-приложение нередко стартует без оболочки и не видит PATH, в который
    пользователь добавил компилятор только в своём профиле/терминале.
    """
    dirs: list[Path] = []
    if sys.platform == "win32":
        pf = os.environ.get("ProgramFiles", r"C:\Program Files")
        pfx = os.environ.get("ProgramFiles(x86)", r"C:\Program Files (x86)")
        dirs += [
            Path("C:/mingw64/bin"),
            Path("C:/msys64/mingw64/bin"),
            Path("C:/msys64/usr/bin"),
            Path(pf) / "Git" / "mingw64" / "bin",
            Path(pf) / "Git" / "usr" / "bin",
            Path(pfx) / "Git" / "mingw64" / "bin",
            Path(pfx) / "Git" / "usr" / "bin",
            Path.home() / "scoop" / "apps" / "gcc" / "current" / "bin",
        ]
    elif sys.platform == "darwin":
        dirs += [Path("/opt/homebrew/bin"), Path("/usr/local/bin")]
    else:
        dirs += [Path("/usr/bin"), Path("/usr/local/bin")]
    return dirs


def find_host_compiler() -> Optional[str]:
    """Хост-компилятор для запуска вариантов на этом компьютере.

    Порядок: PATH → ToolchainFinder (каталог тулчейна из настроек и
    обнаруженные toolchain-каталоги) → стандартные места MinGW/MSYS2/Git.
    avr-g++ из Arduino IDE сознательно не используется: он собирает код
    для AVR, а хост-запуску нужен исполняемый для этой машины.
    """
    for name in ("g++", "c++", "clang++"):
        found = shutil.which(name)
        if found:
            return found
    try:
        from core.toolchain_finder import ToolchainFinder

        for name in ("g++", "c++", "clang++"):
            found = ToolchainFinder.find_tool(name)
            if found is not None:
                return str(found)
    except Exception:
        pass  # поиск по настройкам — дополнение, не условие запуска
    suffix = ".exe" if sys.platform == "win32" else ""
    for directory in _host_compiler_candidates():
        for name in ("g++", "c++", "clang++"):
            candidate = directory / f"{name}{suffix}"
            if candidate.is_file():
                return str(candidate)
    return None


def detect_mode(source_text: str) -> str:
    """Режим хост-запуска по содержимому варианта."""
    if _MAIN_RE.search(source_text):
        return "own_main"
    if _SETUP_RE.search(source_text) and _LOOP_RE.search(source_text):
        return "sketch"
    return "link_smoke"


def run_variant_host(source_text: str, *, timeout_s: float = 5.0,
                       loop_calls: int = 1) -> dict[str, Any]:
    """Собрать и запустить вариант на хосте; результат — dict-метрики.

    Никогда не бросает: ошибки компиляции/запуска возвращаются полями
    результата (`compiled`, `error`, `diagnostics`-текст в `stderr`).
    """
    result: dict[str, Any] = {
        "compiled": False,
        "ran": False,
        "mode": "link_smoke",
        "exit_code": None,
        "timed_out": False,
        "stdout": "",
        "stderr": "",
        "wall_s": 0.0,
        "peak_rss_kb": None,
        "error": "",
        "note": "",
    }
    timeout_s = min(max(float(timeout_s or 5.0), 0.1), _MAX_TIMEOUT_S)
    loop_calls = max(1, min(int(loop_calls or 1), 100))
    code = str(source_text or "")
    if not code.strip():
        result["error"] = "Исходный текст варианта пуст."
        return result
    compiler = find_host_compiler()
    if compiler is None:
        result["error"] = (
            "Хост-компилятор g++/c++/clang++ не найден (проверены PATH, каталог "
            "тулчейна из настроек и стандартные места MinGW/MSYS2/Git). "
            "avr-g++ из Arduino IDE не подходит: он собирает код для AVR, "
            "а не исполняемый для этого компьютера. Установите MinGW-w64/MSYS2 "
            "или укажите каталог с g++ в Настройки → Тулчейн.")
        return result
    mode = detect_mode(code)
    result["mode"] = mode

    from core.verification.dread import _stub_headers

    started = time.monotonic()
    with tempfile.TemporaryDirectory(prefix="host-run-") as tmp:
        root = Path(tmp)
        candidate = root / "candidate.cpp"
        candidate.write_text(code, encoding="utf-8")
        try:
            sfr_names = _stub_headers(root, code, for_run=True)
        except Exception as exc:
            result["error"] = f"Не удалось подготовить стабы: {exc}"
            return result

        if mode == "own_main":
            build_sources = [str(candidate)]
            exe = root / "variant"
        else:
            lines = [
                "#include <cstdint>",
                "#include <stddef.h>",
                "uint8_t __host_flash[65536];",
            ]
            lines += [f"volatile uint8_t {n} = 0;" for n in sfr_names]
            lines.append(f'#include "{candidate}"')
            if mode == "sketch":
                lines.append("int main(void) {")
                lines.append("  setup();")
                for _ in range(loop_calls):
                    lines.append("  loop();")
                lines.append("  return 0;")
                lines.append("}")
                result["note"] = (
                    "Режим sketch: выполнены setup() и loop() со стабами "
                    "(Serial/SFR не печатаются в stdout; PROGMEM — из __host_flash).")
            else:
                lines.append("int main(void) { return 0; }")
                result["note"] = (
                    "Режим link_smoke: у варианта нет точки входа "
                    "(setup/loop/main) — проверены только компиляция и линковка на хосте.")
            harness = root / "harness.cpp"
            harness.write_text("\n".join(lines) + "\n", encoding="utf-8")
            build_sources = [str(harness)]
            exe = root / "variant"

        try:
            proc = subprocess.run(
                [compiler, "-std=c++17", "-O1", "-I", str(root), *build_sources, "-o", str(exe)],
                capture_output=True, text=True, errors="replace", timeout=60)
        except subprocess.TimeoutExpired:
            result["error"] = "Компиляция хост-варианта превысила таймаут (60 с)."
            result["wall_s"] = round(time.monotonic() - started, 3)
            return result
        except OSError as exc:
            result["error"] = f"Не удалось запустить {compiler}: {exc}"
            return result
        if proc.returncode != 0:
            result["error"] = "Хост-компиляция не прошла."
            result["stderr"] = (proc.stderr or "")[-_TAIL:]
            result["wall_s"] = round(time.monotonic() - started, 3)
            return result
        result["compiled"] = True

        try:
            exit_code, timed_out, out, err, rss = _run_with_rusage(
                [str(exe)], timeout_s=timeout_s)
            result["ran"] = True
            result["exit_code"] = exit_code
            result["timed_out"] = timed_out
            result["stdout"] = out[-_TAIL:]
            result["stderr"] = err[-_TAIL:]
            result["peak_rss_kb"] = rss
            if timed_out:
                result["note"] = (result["note"] + " " if result["note"] else "") + (
                    f"Таймаут {timeout_s:g} с: вариант не завершился "
                    "(для бесконечного loop() это ожидаемое поведение).")
        except OSError as exc:
            result["error"] = f"Не удалось запустить собранный вариант: {exc}"
        result["wall_s"] = round(time.monotonic() - started, 3)
    return result
