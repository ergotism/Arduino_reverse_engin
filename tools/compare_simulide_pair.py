"""Run a generic two-HEX SimulIDE scenario; never conflate test errors with mismatch.

A mismatch is a completed comparison, NOT a PASS. An incomplete capture or
transport/runner error is NOT_VERIFIED. Distinct file SHA alone does not imply
distinct loaded Flash. Neither outcome establishes universal equivalence.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from core.emulator.simulide_automation import SimulIDEAutomation
from core.emulator.simulide_controller import SimulIDEError
from core.hex_utils import IntelHexError, load_firmware_image


def _loaded_flash_fingerprint(path: Path) -> str:
    """Hash addressed non-erased bytes, not Intel HEX record serialization.

    An omitted byte and an explicit 0xFF both leave erased AVR Flash at 0xFF.
    Source boundaries and start-address records do not change the loaded image.
    This is an identity guard, not proof about the runner's actual Flash state.
    """
    image = load_firmware_image(path)
    entries = (sorted(image.byte_map.items()) if image.is_hex else
               enumerate(image.raw_bytes))
    digest = hashlib.sha256()
    for address, value in entries:
        if value != 0xFF:
            digest.update(address.to_bytes(4, 'little'))
            digest.update(bytes((value,)))
    return digest.hexdigest()


def compare(runner: Path, circuit: Path, circ_id: str, mcu: str, original: Path,
            candidate: Path, scenario: Path, output: Path, *, timeout_s: int = 120) -> dict:
    output.mkdir(parents=True, exist_ok=True)
    manifest = {"status": "not_verified", "original_sha256": None,
                "candidate_sha256": None, "equivalence_proven": False}
    try:
        manifest["original_sha256"] = hashlib.sha256(original.read_bytes()).hexdigest()
        manifest["candidate_sha256"] = hashlib.sha256(candidate.read_bytes()).hexdigest()
        if manifest["original_sha256"] == manifest["candidate_sha256"]:
            raise SimulIDEError("Two independent HEX images required; input files have identical SHA-256.")
        manifest['original_loaded_flash_fingerprint'] = _loaded_flash_fingerprint(original)
        manifest['candidate_loaded_flash_fingerprint'] = _loaded_flash_fingerprint(candidate)
        if manifest['original_loaded_flash_fingerprint'] == manifest['candidate_loaded_flash_fingerprint']:
            raise SimulIDEError('Two independent firmware images required; identical loaded Flash.')
        plan = json.loads(scenario.read_text(encoding="utf-8"))
        result = SimulIDEAutomation(runner, timeout_s=timeout_s).verify(
            circuit, circ_id, mcu, original, candidate, plan, output)
        report = result["report"]
        matched, inconclusive, count = (report.get("matched_observations"),
                                        report.get("inconclusive"), report.get("mismatch_count"))
        if (type(matched) is not bool or type(inconclusive) is not bool or
                type(count) is not int or count < 0 or
                matched != (count == 0 and not inconclusive)):
            raise SimulIDEError("Inconsistent VCD/UART observation classification.")
        # An observed mismatch is FAIL even if another channel is missing;
        # absence of any mismatch with incomplete capture is NOT_VERIFIED.
        status = "mismatch" if count else ("not_verified" if inconclusive else
                                           "observations_match")
        manifest.update({"status": status, "mismatch_count": count,
                         "report_path": result["report_path"]})
        if inconclusive:
            manifest["inconclusive_channels"] = report.get("inconclusive_channels", [])
        if status == "not_verified":
            manifest["error"] = "Selected I/O capture inconclusive; see report_path."
    except (SimulIDEError, OSError, ValueError, KeyError, IntelHexError) as exc:
        manifest["error"] = f"{type(exc).__name__}: {exc}"[:1000]
    (output / "comparison.json").write_text(json.dumps(manifest, ensure_ascii=False, indent=2) + "\n",
                                            encoding="utf-8")
    return manifest


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    for flag in ("runner", "circuit", "original", "candidate", "scenario", "output"):
        parser.add_argument("--" + flag, type=Path, required=True)
    parser.add_argument("--circ-id", required=True)
    parser.add_argument("--mcu", required=True)
    parser.add_argument("--timeout-s", type=int, default=120)
    args = parser.parse_args()
    result = compare(args.runner, args.circuit, args.circ_id, args.mcu,
                     args.original, args.candidate, args.scenario, args.output,
                     timeout_s=args.timeout_s)
    print(json.dumps(result, ensure_ascii=False, indent=2))
    return 2 if result["status"] == "not_verified" else 0


if __name__ == "__main__":
    sys.exit(main())
