"""Автообнаружение установки Arduino IDE 2.x: bundled arduino-cli + Arduino15."""
from __future__ import annotations

import os
from pathlib import Path

from core.toolchain_finder import (
    ToolchainFinder,
    _arduino15_candidates,
    _find_bundled_arduino_cli,
    _ide_root_candidates,
    _natural_key,
)


def _make_exe(path: Path) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("#!/bin/sh\n", encoding="utf-8")
    path.chmod(path.stat().st_mode | 0o111)
    return path


def test_windows_ide_candidates_from_env():
    env = {
        "ProgramFiles": "C:/PF",
        "ProgramFiles(x86)": "C:/PF86",
        "LOCALAPPDATA": "C:/Users/u/AppData/Local",
    }
    roots = _ide_root_candidates(platform="windows", env=env, home=Path("C:/Users/u"))
    assert Path("C:/PF/Arduino IDE") in roots
    assert Path("C:/PF86/Arduino IDE") in roots
    assert Path("C:/Users/u/AppData/Local/Programs/Arduino IDE") in roots


def test_bundled_cli_windows_layout(tmp_path):
    ide_root = tmp_path / "Arduino IDE"
    if os.name == "nt":
        cli_rel = Path("resources/app/lib/backend/resources/arduino-cli.exe")
    else:
        cli_rel = Path("resources/app/lib/backend/resources/arduino-cli.exe")
    cli = _make_exe(ide_root / cli_rel)
    found = _find_bundled_arduino_cli([ide_root], platform="windows")
    assert found == cli.resolve()


def test_bundled_cli_darwin_layout(tmp_path):
    ide_root = tmp_path / "Arduino IDE.app"
    cli = _make_exe(
        ide_root / "Contents/Resources/app/lib/backend/resources/arduino-cli")
    found = _find_bundled_arduino_cli([ide_root], platform="darwin")
    assert found == cli.resolve()


def test_arduino15_candidates_linux_home(tmp_path):
    roots = _arduino15_candidates(platform="linux", env={}, home=tmp_path)
    assert tmp_path / ".arduino15" in roots


def test_natural_key_picks_newer_arduino_tool_version():
    older = Path("/x/avr-gcc/7.3.0-atmel3.6.1-arduino9/bin")
    newer = Path("/x/avr-gcc/7.3.0-atmel3.6.1-arduino10/bin")
    assert sorted([older, newer], key=_natural_key, reverse=True)[0] == newer


def test_find_all_tools_discovers_ide_and_arduino15(tmp_path, monkeypatch):
    home = tmp_path / "home"
    ide_root = tmp_path / "Arduino IDE"
    cli_name = "arduino-cli.exe" if os.name == "nt" else "arduino-cli"
    cli = _make_exe(
        ide_root / "resources/app/lib/backend/resources" / cli_name)

    gcc_bin = (home / ".arduino15/packages/arduino/tools/avr-gcc"
               / "7.3.0-atmel3.6.1-arduino7/bin")
    for tool in ("avr-gcc", "avr-g++", "avr-as", "avr-objdump", "avr-objcopy", "avr-ld"):
        _make_exe(gcc_bin / (tool + ".exe" if os.name == "nt" else tool))
    avrdude_root = (home / ".arduino15/packages/arduino/tools/avrdude"
                    / "6.3.0-arduino17")
    avrdude = _make_exe(avrdude_root / "bin" / ("avrdude.exe" if os.name == "nt" else "avrdude"))
    conf = avrdude_root / "etc" / "avrdude.conf"
    conf.parent.mkdir(parents=True, exist_ok=True)
    conf.write_text("# fake conf\n", encoding="utf-8")

    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("ARDUINO_IDE_DIR", str(ide_root))
    monkeypatch.delenv("ARDUINO_DIRECTORIES_DATA", raising=False)
    monkeypatch.delenv("XDG_DATA_HOME", raising=False)
    monkeypatch.setattr("core.toolchain_finder.shutil.which", lambda *a, **k: None)

    ToolchainFinder.clear_cache()
    try:
        tc = ToolchainFinder.find_all_tools()
        assert tc.arduino_cli == cli.resolve()
        assert tc.arduino_ide_dir == ide_root.resolve()
        assert tc.arduino15_dir == (home / ".arduino15").resolve()
        assert tc.avr_gcc is not None and tc.avr_gcc.name.startswith("avr-gcc")
        assert tc.avr_objdump is not None
        assert tc.avrdude == avrdude.resolve()
        assert tc.avrdude_conf == conf.resolve()
        assert tc.is_avr_complete()
    finally:
        ToolchainFinder.clear_cache()


def test_dependency_report_surfaces_ide_dirs():
    import types

    from core.dependencies import dependency_report

    fake_tools = types.SimpleNamespace(
        avr_gcc=None, avr_gpp=None, avr_objcopy=None, avr_objdump=None,
        arduino_cli=Path("C:/Arduino IDE/resources/arduino-cli.exe"),
        arduino_ide_dir=Path("C:/Arduino IDE"),
        arduino15_dir=Path("C:/Users/u/AppData/Local/Arduino15"))
    report = dependency_report({}, toolchain=fake_tools)
    tools = report["toolchains"]
    assert tools["arduino_ide_dir"].endswith("Arduino IDE")
    assert tools["arduino15_dir"].endswith("Arduino15")
    assert tools["arduino_cli"] is not None
