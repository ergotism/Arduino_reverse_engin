"""Каталог учебных скетчей корпуса сигнатур и генератор (без компиляции)."""
from __future__ import annotations

import importlib.util
import json
from pathlib import Path

import pytest

from core.analysis.analysis_db import is_valid_identifier
from core.analysis.signature_corpus import (
    ARDUINO_AVR_CORPUS,
    generate_corpus,
    load_catalog_file,
    render_sketch,
)


def _load_cli_module():
    tool_path = Path(__file__).parent.parent / "tools" / "build_signature_corpus.py"
    spec = importlib.util.spec_from_file_location("build_signature_corpus", tool_path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_catalog_is_substantial_and_well_formed():
    assert len(ARDUINO_AVR_CORPUS) >= 50
    ids = [e.entry_id for e in ARDUINO_AVR_CORPUS]
    assert len(set(ids)) == len(ids)
    for entry in ARDUINO_AVR_CORPUS:
        entry.validate()
        for target in entry.targets:
            assert is_valid_identifier(target), target
    # Бесфункциональные записи (макросы) — меньшинство и помечены честно.
    inline_only = [e.entry_id for e in ARDUINO_AVR_CORPUS if not e.expect_symbol]
    assert 0 < len(inline_only) <= 5
    # Ключевые штатные функции на месте.
    all_targets = {t for e in ARDUINO_AVR_CORPUS for t in e.targets}
    for expected in ("pinMode", "digitalWrite", "analogRead", "millis", "delay",
                     "memcpy", "strlen", "HardwareSerial__begin", "__udivmodhi4"):
        assert expected in all_targets, expected


def test_render_sketch_keeps_calls_uneliminable():
    entry = next(e for e in ARDUINO_AVR_CORPUS if e.entry_id == "millis")
    text = render_sketch(entry)
    assert "#include <Arduino.h>" in text
    assert "volatile unsigned long corpus_sink_ul" in text
    assert "corpus_sink_ul = millis();" in text
    assert "void loop() {}" in text


def test_generate_corpus_writes_sketches_and_manifest(tmp_path):
    manifest = generate_corpus(tmp_path / "corpus")
    assert len(manifest["entries"]) == len(ARDUINO_AVR_CORPUS)
    for item in manifest["entries"]:
        sketch = Path(item["sketch"])
        assert sketch.is_file()
        assert sketch.stem == sketch.parent.name  # arduino-cli требует совпадения
    on_disk = json.loads((tmp_path / "corpus" / "manifest.json").read_text(encoding="utf-8"))
    assert [e["id"] for e in on_disk["entries"]] == [e["id"] for e in manifest["entries"]]


def test_load_catalog_file_for_library_functions(tmp_path):
    catalog = tmp_path / "servo.json"
    catalog.write_text(json.dumps({"entries": [{
        "id": "servo_attach",
        "title": "Servo.attach",
        "body": "corpus_sink_i = servo.attach(9);",
        "includes": ["<Servo.h>"],
        "globals": "Servo servo;",
        "targets": ["Servo__attach"],
    }]}), encoding="utf-8")
    entries = load_catalog_file(catalog)
    assert len(entries) == 1
    entry = entries[0]
    assert entry.entry_id == "servo_attach"
    assert entry.targets == ("Servo__attach",)
    text = render_sketch(entry)
    assert "#include <Servo.h>" in text and "Servo servo;" in text


def test_load_catalog_file_rejects_bad_entries(tmp_path):
    bad = tmp_path / "bad.json"
    bad.write_text(json.dumps([{"id": "no body here"}]), encoding="utf-8")
    with pytest.raises(ValueError):
        load_catalog_file(bad)


def test_cli_generate_only(tmp_path):
    cli = _load_cli_module()
    out = tmp_path / "corpus"
    rc = cli.main(["--out", str(out), "--only", "millis,memcpy_probe"])
    assert rc == 0
    assert (out / "millis" / "millis.ino").is_file()
    assert (out / "memcpy_probe" / "memcpy_probe.ino").is_file()
    manifest = json.loads((out / "manifest.json").read_text(encoding="utf-8"))
    assert [e["id"] for e in manifest["entries"]] == ["millis", "memcpy_probe"]


def test_cli_compile_without_arduino_cli_reports_cleanly(tmp_path, monkeypatch):
    """Без arduino-cli --compile завершается кодом 2, а не трейсбэком."""
    cli = _load_cli_module()

    class _NoTools:
        def check_tools(self):
            return False

        def doctor_hint(self, fqbn=""):
            return "нет arduino-cli"

    monkeypatch.setattr(cli.ArduinoCliCompiler, "from_config", classmethod(lambda cls: _NoTools()))
    rc = cli.main(["--out", str(tmp_path / "c"), "--compile", "--only", "millis"])
    assert rc == 2
