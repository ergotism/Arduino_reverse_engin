# core/arduino_compiler.py
"""Офлайн-сборка Arduino-скетчей через arduino-cli.

Принципы:
- Только локальные ресурсы. Команды `core update-index`, `core install`,
  `lib install` и любые сетевые вызовы из этого модуля **не выполняются
  никогда** (покрыто тестом состава команды). Отсутствие ядра превращается
  в человекочитаемую подсказку доктора, а не в сетевой вызов.
- Внешние инструменты запускаются только списком аргументов, без shell,
  с таймаутом и `LC_ALL=C` — как в `CppCompiler`.
- Результат — HEX (+ELF при наличии) и манифест
  `<hex>.arduino.build.json`; `stale_sketch_reason()` по образцу
  `cpp_compiler.stale_build_reason` блокирует устаревший HEX для SimulIDE.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Iterable, Optional, Sequence

ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from core.config_manager import config
from core.cpp_compiler import check_cpp_safety, parse_gcc_diagnostics
from core.hex_utils import load_intel_hex
from core.mcu_profiles import ARDUINO_BOARD_PRESETS, MCU_PROFILES, board_fqbn, get_board_preset
from core.toolchain_finder import ToolchainPaths, find_tool

ARDUINO_BUILD_INFO_SUFFIX = ".arduino.build.json"
_COMPILE_TIMEOUT_SEC = 180
_QUERY_TIMEOUT_SEC = 30

# Закреплённые версии CI-рецепта (.github/workflows/convey15-build.yml):
# подсказки доктора обязаны совпадать с тем, что реально собирается в CI.
PINNED_CLI_VERSION = "1.6.1"
PINNED_CORE = "arduino:avr@1.8.8"
PINNED_CORE_ID = "arduino:avr"

_VERSION_RE = re.compile(r"(\d+\.\d+\.\d+)")


def arduino_build_info_path(hex_path: str | Path) -> Path:
    hex_path = Path(hex_path)
    return hex_path.with_name(hex_path.name + ARDUINO_BUILD_INFO_SUFFIX)


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as stream:
        while chunk := stream.read(65536):
            digest.update(chunk)
    return digest.hexdigest()


def sketch_source_hashes(sketch_dir: str | Path) -> dict[str, str]:
    """SHA-256 исходников скетча (имя файла -> SHA), отсортировано по имени.

    Обычный каталог скетча (`<dir>/<dir>.ino`) хэшируется целиком (arduino-cli
    собирает все его исходники). Плоское хранилище проекта (reconstructed_src,
    где рядом лежат варианты кода) — только файлы самого скетча: главный .ino
    и native.cpp; варианты в манифест сборки не входят.
    """
    root = Path(sketch_dir)
    result: dict[str, str] = {}
    if not root.is_dir():
        return result
    proper_dir = (root / f"{root.name}.ino").is_file()
    for name in sorted(os.listdir(root)):
        candidate = root / name
        if not candidate.is_file():
            continue
        if proper_dir:
            included = candidate.suffix.lower() in {".ino", ".cpp", ".h", ".hpp", ".c"}
        else:
            included = candidate.suffix.lower() == ".ino" or name == "native.cpp"
        if included:
            result[name] = _sha256_file(candidate)
    return result


def stale_sketch_reason(
    hex_path: str | Path,
    sketch_dir: str | Path | None = None,
    *,
    fqbn: str | None = None,
    original_sha256: str | None = None,
) -> str | None:
    """Reject a sketch HEX stale against edited sources, FQBN or original.

    Mirrors `stale_build_reason` for bare-metal C++: the manifest attests the
    inputs of *this compilation*. Any drift blocks SimulIDE verification
    until a rebuild.
    """
    hex_path = Path(hex_path)
    if not hex_path.is_file():
        return "HEX скетча ещё не собран. Скомпилируйте скетч заново."
    try:
        info = json.loads(arduino_build_info_path(hex_path).read_text(encoding="utf-8"))
        status = info["status"]
    except (OSError, ValueError, KeyError, TypeError):
        return "Неизвестно, из какого скетча собран HEX. Скомпилируйте скетч заново."
    if status != "ok":
        return "Последняя сборка скетча завершилась ошибкой: HEX относится к старой версии кода."
    if info.get("hex_sha256") != _sha256_file(hex_path):
        return "HEX изменён после сборки. Скомпилируйте скетч заново."
    if fqbn is not None and info.get("fqbn") != fqbn:
        return "Выбран другой FQBN после сборки HEX. Скомпилируйте скетч заново."
    if original_sha256 is not None and info.get("original_sha256") not in (None, original_sha256):
        return "Оригинал прошивки изменился после сборки HEX. Соберите скетч заново."
    if sketch_dir is not None:
        recorded = info.get("source_sha256") or {}
        current = sketch_source_hashes(sketch_dir)
        if recorded != current:
            changed = sorted(set(recorded) ^ set(current)) or [
                name for name in current if recorded.get(name) != current[name]]
            return ("Исходники скетча изменились после сборки "
                    f"({', '.join(changed[:4])}). Скомпилируйте скетч заново.")
    return None


class ArduinoCliCompiler:
    """Сборка `.ino` офлайн через arduino-cli для FQBN из пресетов плат."""

    def __init__(
        self,
        custom_arduino_cli_path: str | Path | None = None,
        toolchain: ToolchainPaths | None = None,
        *,
        data_dir: str | Path | None = None,
        user_dir: str | Path | None = None,
        libraries: Sequence[str | Path] = (),
    ):
        self.custom_path = custom_arduino_cli_path
        self.toolchain = toolchain
        if toolchain is not None and toolchain.arduino_cli is not None and not custom_arduino_cli_path:
            self.cli_path = toolchain.arduino_cli
        else:
            self.cli_path = (
                find_tool("arduino-cli", None)  # PATH + Arduino15/PlatformIO каталоги
                if not custom_arduino_cli_path
                else self._resolve_custom(Path(custom_arduino_cli_path))
            )
        self.data_dir = Path(data_dir) if data_dir else None
        self.user_dir = Path(user_dir) if user_dir else None
        self.libraries = [Path(p) for p in libraries]

    @staticmethod
    def from_config() -> "ArduinoCliCompiler":
        libraries = config.get("arduino_libraries") or []
        if isinstance(libraries, str):
            libraries = [libraries]
        return ArduinoCliCompiler(
            custom_arduino_cli_path=config.get("custom_arduino_cli_path") or None,
            data_dir=config.get("arduino_data_dir") or None,
            user_dir=config.get("arduino_user_dir") or None,
            libraries=[p for p in libraries if p],
        )

    @staticmethod
    def _resolve_custom(raw: Path) -> Path | None:
        candidate = raw.expanduser()
        if candidate.is_file():
            return candidate.resolve()
        exe = candidate / ("arduino-cli.exe" if os.name == "nt" else "arduino-cli")
        return exe.resolve() if exe.is_file() else None

    def check_tools(self) -> bool:
        return self.cli_path is not None

    # -- окружение и запуск ---------------------------------------------------
    def _env(self) -> dict[str, str]:
        env = {**os.environ, "LC_ALL": "C"}
        if self.data_dir is not None:
            env["ARDUINO_DIRECTORIES_DATA"] = str(self.data_dir)
        if self.user_dir is not None:
            env["ARDUINO_DIRECTORIES_USER"] = str(self.user_dir)
        return env

    def _run(self, cmd: list[str], timeout: int = _QUERY_TIMEOUT_SEC) -> subprocess.CompletedProcess:
        return subprocess.run(
            cmd,
            env=self._env(),
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            errors="replace",
            timeout=timeout,
            creationflags=0x08000000 if sys.platform == "win32" else 0,
        )

    def cli_version(self) -> str | None:
        if not self.check_tools():
            return None
        try:
            res = self._run([str(self.cli_path), "version"])
        except (OSError, subprocess.TimeoutExpired):
            return None
        match = _VERSION_RE.search(res.stdout or res.stderr or "")
        return match.group(1) if match else None

    def installed_cores(self) -> dict[str, str]:
        """`core list` офлайн: id ядра -> версия. Никогда не обновляет индекс."""
        if not self.check_tools():
            return {}
        try:
            res = self._run([str(self.cli_path), "core", "list"])
        except (OSError, subprocess.TimeoutExpired):
            return {}
        cores: dict[str, str] = {}
        for line in (res.stdout or "").splitlines():
            parts = line.split()
            if len(parts) >= 2 and ":" in parts[0] and _VERSION_RE.fullmatch(parts[1].strip()):
                cores[parts[0]] = parts[1]
            elif len(parts) >= 2 and ":" in parts[0] and parts[0] not in ("ID",):
                # core list может печатать и другие колонки; версия — первое похожее на semver.
                for token in parts[1:]:
                    if _VERSION_RE.fullmatch(token.strip()):
                        cores[parts[0]] = token
                        break
        return cores

    def core_installed(self, core_id: str = PINNED_CORE_ID) -> bool:
        return core_id in self.installed_cores()

    # -- состав команд (чистая функция: тестируется без тулчейна) -------------
    def build_command(
        self,
        sketch_dir: str | Path,
        fqbn: str,
        build_path: str | Path,
        output_dir: str | Path,
        libraries: Iterable[str | Path] | None = None,
    ) -> list[str]:
        """Точный argv компиляции. Сетевых подкоманд здесь нет по построению."""
        assert self.cli_path is not None, "build_command требует найденный arduino-cli"
        command = [
            str(self.cli_path), "compile",
            "--fqbn", fqbn,
        ]
        for library in (list(libraries) if libraries is not None else self.libraries):
            command += ["--libraries", str(library)]
        command += [
            "--build-path", str(build_path),
            "--output-dir", str(output_dir),
            "--warnings", "default",
            str(sketch_dir),
        ]
        return command

    # -- проверки --------------------------------------------------------------
    @staticmethod
    def _stage_flat_sketch(root: Path, staging_parent: Path) -> tuple[Path | None, str | None]:
        """Копия плоского каталога хранения в staging_parent/<имя>/ только с
        нужными сборке файлами (главный .ino + native.cpp); варианты кода и
        прочие файлы хранения в сборку скетча не попадают."""
        if not root.is_dir():
            return None, f"Каталог скетча не найден: {root}"
        inos = sorted(p for p in root.glob("*.ino") if p.is_file())
        if len(inos) != 1:
            return None, (f"В плоском каталоге {root} должен быть ровно один главный .ino; "
                          f"найдено: {len(inos)}.")
        staged = staging_parent / inos[0].stem
        staged.mkdir(parents=True, exist_ok=True)
        shutil.copy2(inos[0], staged / inos[0].name)
        native = root / "native.cpp"
        if native.is_file():
            shutil.copy2(native, staged / native.name)
        return staged, None

    @staticmethod
    def validate_sketch_dir(sketch_dir: str | Path) -> str | None:
        """arduino-cli требует `<dir>/<dir>.ino`; проверяем до запуска тулчейна."""
        root = Path(sketch_dir)
        if not root.is_dir():
            return f"Каталог скетча не найден: {root}"
        expected = root / f"{root.name}.ino"
        if not expected.is_file():
            return (f"Нет главного файла скетча {expected.name} в каталоге {root.name}. "
                    "arduino-cli требует, чтобы имя .ino совпадало с именем каталога.")
        return None

    @staticmethod
    def _safety_error(sketch_dir: Path) -> str | None:
        for name in sorted(os.listdir(sketch_dir)):
            candidate = sketch_dir / name
            if candidate.is_file() and candidate.suffix.lower() in {".ino", ".cpp", ".h", ".hpp", ".c"}:
                try:
                    text = candidate.read_text(encoding="utf-8", errors="replace")
                except OSError as exc:
                    return f"Не удалось прочитать {name}: {exc}"
                error = check_cpp_safety(text)
                if error:
                    return f"{name}: {error}"
        return None

    def doctor_hint(self, fqbn: str = "") -> str:
        """Человекочитаемая подсказка вместо сырого stderr компилятора."""
        if not self.check_tools():
            return (
                "arduino-cli не найден. Установите закреплённую версию "
                f"{PINNED_CLI_VERSION} (см. .github/workflows/convey15-build.yml) "
                "или укажите путь в Настройки → Arduino. После установки ядро "
                f"{PINNED_CORE} ставится один раз вручную командами "
                "`arduino-cli core update-index` и "
                f"`arduino-cli core install {PINNED_CORE}` — сама IDE сеть не использует."
            )
        core_id = fqbn.split(":")[0] + ":" + fqbn.split(":")[1] if fqbn.count(":") >= 1 else PINNED_CORE_ID
        if fqbn and not self.core_installed(core_id):
            return (
                f"Ядро {core_id} не установлено. Один раз (нужна сеть) выполните: "
                f"`arduino-cli core install {core_id}`. "
                f"Для классических AVR закреплено {PINNED_CORE}. Дальше IDE работает полностью офлайн."
            )
        return ""

    # -- сборка ------------------------------------------------------------------
    def compile_sketch(
        self,
        sketch_dir: str | Path,
        fqbn: str,
        output_dir: str | Path,
        *,
        libraries: Sequence[str | Path] = (),
        original_sha256: str | None = None,
        board_id: str = "",
        build_path: str | Path | None = None,
        staging_parent: str | Path | None = None,
        timeout: int = _COMPILE_TIMEOUT_SEC,
    ) -> dict:
        """Собирает скетч офлайн; результат — HEX/ELF + манифест. Fail-closed при ошибках.

        `explicit_libraries` объединяются с заданными в конструкторе; каждый
        каталог обязан существовать (allowlist корней библиотек).

        Плоский каталог хранения (reconstructed_src с одним .ino и вариантами
        кода рядом) собирается через стейджинг: при заданном `staging_parent`
        в него копируются только главный .ino (+native.cpp) в подкаталог с
        именем .ino — arduino-cli требует именно такое имя каталога, а
        варианты кода в сборке скетча не участвуют.
        """
        root = Path(sketch_dir).resolve()
        build_root = root
        if staging_parent is not None and not (root / f"{root.name}.ino").is_file():
            staged, stage_error = self._stage_flat_sketch(root, Path(staging_parent))
            if stage_error:
                return {"success": False, "stage": "config", "diagnostics": [], "error": stage_error}
            build_root = staged
        error = self.validate_sketch_dir(build_root)
        if error:
            return {"success": False, "stage": "config", "diagnostics": [], "error": error}
        if not fqbn or "::" in fqbn or " " in fqbn:
            return {"success": False, "stage": "config", "diagnostics": [], "error": f"Некорректный FQBN: {fqbn!r}"}
        safety = self._safety_error(build_root)
        if safety:
            return {"success": False, "stage": "security_check", "diagnostics": [], "error": safety}
        all_libraries = [*self.libraries, *[Path(p) for p in libraries]]
        for library in all_libraries:
            if not library.is_dir():
                return {"success": False, "stage": "config", "diagnostics": [],
                        "error": f"Каталог библиотеки не найден: {library}"}
        if not self.check_tools():
            return {"success": False, "stage": "tools", "diagnostics": [], "error": self.doctor_hint(fqbn),
                    "hint": "install_arduino_cli"}

        out_dir = Path(output_dir).resolve()
        out_dir.mkdir(parents=True, exist_ok=True)
        owns_build_path = build_path is None
        work_build = (Path(tempfile.mkdtemp(prefix="arduino-build-",
                                            dir=str(staging_parent) if staging_parent is not None else None))
                      if owns_build_path else Path(build_path))
        work_build.mkdir(parents=True, exist_ok=True)
        command = self.build_command(build_root, fqbn, work_build, out_dir, all_libraries)
        try:
            res = self._run(command, timeout=timeout)
        except subprocess.TimeoutExpired:
            return {"success": False, "stage": "compilation", "diagnostics": [],
                    "error": f"Компиляция превысила таймаут ({timeout} с).", "command": command}
        except OSError as exc:
            return {"success": False, "stage": "tools", "diagnostics": [], "error": f"Не удалось запустить arduino-cli: {exc}",
                    "command": command}
        finally:
            if owns_build_path:
                # build_path содержит промежуточные .o/.elf; готовый HEX уже в output_dir.
                shutil.rmtree(work_build, ignore_errors=True)

        if res.returncode != 0:
            raw = (res.stderr or res.stdout or "").strip()
            hint = self.doctor_hint(fqbn)
            return {"success": False, "stage": "compilation",
                    "diagnostics": parse_gcc_diagnostics(raw),
                    "error": (hint + "\n" + raw).strip() if hint else raw,
                    "hint": hint, "command": command, "output": raw}

        hex_path = self._find_output(out_dir, build_root.name, ".hex")
        elf_path = self._find_output(out_dir, build_root.name, ".elf")
        if hex_path is None:
            return {"success": False, "stage": "output", "diagnostics": [],
                    "error": "arduino-cli завершился успешно, но HEX в выходном каталоге не найден.",
                    "command": command}
        flash_used = None
        try:
            _image, segments = load_intel_hex(hex_path)
            flash_used = segments[-1][1] if segments else 0
        except Exception:
            flash_used = None

        info = {
            "status": "ok",
            "kind": "arduino_sketch",
            "source_sha256": sketch_source_hashes(build_root),
            "original_sha256": original_sha256,
            "hex_sha256": _sha256_file(hex_path),
            "board_id": board_id or None,
            "fqbn": fqbn,
            "arduino_cli": self.cli_version(),
            "core": self.installed_cores().get(":".join(fqbn.split(":")[:2])),
            "libraries": [str(p) for p in all_libraries],
            "command": [Path(c).name if i == 0 else c for i, c in enumerate(command)],
            "built_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            "network_used": False,
        }
        try:
            arduino_build_info_path(hex_path).write_text(
                json.dumps(info, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
        except OSError:
            pass  # без манифеста stale_sketch_reason честно отклонит HEX

        return {
            "success": True,
            "stage": "ok",
            "diagnostics": parse_gcc_diagnostics(res.stderr or ""),
            "hex_path": hex_path,
            "elf_path": elf_path,
            "flash_used": flash_used,
            "manifest": info,
            "command": command,
        }

    def check_syntax(
        self,
        sketch_dir: str | Path,
        fqbn: str,
        *,
        libraries: Sequence[str | Path] = (),
        timeout: int = _COMPILE_TIMEOUT_SEC,
        temp_root: str | Path | None = None,
    ) -> dict:
        """Полная офлайн-компиляция во временный каталог (`.ino` одной строкой не проверить).

        temp_root — каталог для временного дерева (проектный .tmp из GUI);
        None — системный TEMP (инструменты/тесты)."""
        root_dir: str | None = None
        if temp_root is not None:
            root_path = Path(temp_root)
            root_path.mkdir(parents=True, exist_ok=True)
            root_dir = str(root_path)
        with tempfile.TemporaryDirectory(prefix="arduino-syntax-", dir=root_dir) as tmp:
            out_dir = Path(tmp) / "out"
            return self.compile_sketch(
                sketch_dir, fqbn, out_dir, libraries=libraries,
                staging_parent=Path(tmp) / "staging", timeout=timeout)

    @staticmethod
    def _find_output(out_dir: Path, stem: str, suffix: str) -> Path | None:
        exact = out_dir / f"{stem}.ino{suffix}"
        if exact.is_file():
            return exact
        candidates = sorted(out_dir.glob(f"*{suffix}"))
        return candidates[0] if candidates else None


def fqbn_for_board(board_id: str) -> str | None:
    """FQBN пресета платы или None, если плата не покрыта arduino-cli путём."""
    return board_fqbn(board_id)


def board_for_mcu(mcu_type: str) -> list[str]:
    """board_id пресетов с этим MCU (кандидаты, не утверждение «это ваша плата»)."""
    return [key for key, preset in ARDUINO_BOARD_PRESETS.items()
            if preset.get("mcu") == mcu_type]
