"""
Встроенный AVR-дизассемблер на чистом Python (`avrpy`).

Не требует внешних утилит: линейный свип по байтам прошивки с размерами
инструкций из таблицы кодировок AVR (`core/backends/_avr_disasm.py`).
Нужен как надёжный fallback, когда недоступны avr-objdump (GNU binutils)
и capstone с поддержкой AVR, а rizin на конкретной машине даёт битый
свип для AVR. Вход: Intel HEX / raw BIN (как у остальных generic-бэкендов)
и ELF32/ELF64 (секции программной памяти извлекаются напрямую).
"""

from __future__ import annotations

import struct
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple, Union

from core.backends._avr_disasm import disassemble_avr_segment
from core.backends._common import build_generic_asm_result, load_firmware_segments
from core.backends.base_backend import BaseBackend
from core.mcu_profiles import get_mcu_profile

# Адресано-пространственный фильтр ELF-секций: программная память AVR в ELF
# лежит по адресам от 0, секции пространства данных — от 0x0080_0000
# (.data/.bss — 0x800100.., .eeprom — 0x810000..), их в дизассемблирование
# flash не берём.
_ELF_FLASH_ADDR_LIMIT = 0x0080_0000
_ELF_MAX_BYTES = 64 * 1024 * 1024


def _elf_segments(data: bytes) -> List[Tuple[str, int, bytes]]:
    """Извлекает ALLOC PROGBITS-секции программной памяти из ELF32/ELF64."""
    if len(data) < 64 or data[:4] != b"\x7fELF":
        raise ValueError("Не ELF-файл.")
    ei_class = data[4]
    ei_data = data[5]
    en = "<" if ei_data != 2 else ">"
    if ei_class == 1:  # ELF32
        (e_shoff,) = struct.unpack_from(en + "I", data, 0x20)
        e_shentsize, e_shnum, e_shstrndx = struct.unpack_from(en + "HHH", data, 0x2E)
        sh_fmt, sh_size = en + "IIIIIIIIII", 40
    elif ei_class == 2:  # ELF64
        (e_shoff,) = struct.unpack_from(en + "Q", data, 0x28)
        e_shentsize, e_shnum, e_shstrndx = struct.unpack_from(en + "HHH", data, 0x3A)
        sh_fmt, sh_size = en + "IIQQQQIIQQ", 64
    else:
        raise ValueError(f"Неподдерживаемый класс ELF: {ei_class}.")
    if e_shoff == 0 or e_shentsize < sh_size:
        raise ValueError("В ELF нет таблицы секций.")
    if len(data) < e_shoff + sh_size:
        raise ValueError("ELF усечён: заголовок секции вне файла.")

    def _section(idx: int) -> Tuple[int, int, int, int, int]:
        name, typ, _flags, addr, off, size = struct.unpack_from(
            sh_fmt, data, e_shoff + idx * e_shentsize
        )[:6]
        return name, typ, addr, off, size

    if e_shnum == 0:
        e_shnum = _section(0)[4]  # расширенное число секций — в sh_size[0]
    if e_shstrndx == 0xFFFF:
        e_shstrndx = struct.unpack_from(sh_fmt, data, e_shoff)[6]  # sh_link[0]

    str_off = str_size = 0
    if 0 < e_shstrndx < max(e_shnum, 1):
        _n, _t, _a, str_off, str_size = _section(e_shstrndx)

    def _sec_name(name_off: int) -> str:
        if not str_off or name_off >= str_size:
            return ""
        end = data.find(b"\x00", str_off + name_off, str_off + str_size)
        if end < 0:
            return ""
        return data[str_off + name_off:end].decode("utf-8", "replace")

    out: List[Tuple[str, int, bytes]] = []
    for idx in range(e_shnum):
        if e_shoff + (idx + 1) * e_shentsize > len(data):
            break
        name_off, typ, _flags, addr, off, size = struct.unpack_from(
            sh_fmt, data, e_shoff + idx * e_shentsize
        )[:6]
        flags = struct.unpack_from(en + ("I" if ei_class == 1 else "Q"), data,
                                   e_shoff + idx * e_shentsize + (8 if ei_class == 2 else 8))[0]
        if typ != 1 or not (flags & 0x2) or size == 0:
            continue  # только PROGBITS + SHF_ALLOC
        if addr >= _ELF_FLASH_ADDR_LIMIT:
            continue  # пространство данных / EEPROM, не flash-код
        raw = data[off:off + size]
        out.append((_sec_name(name_off) or f".sec_{idx}", int(addr), raw))
    out.sort(key=lambda s: s[1])
    if not out:
        raise ValueError("В ELF нет секций программной памяти (PROGBITS/ALLOC).")
    return out


class AvrPyBackend(BaseBackend):
    """Встроенный (без внешних инструментов) дизассемблер AVR. Только чтение."""

    backend_id = "avrpy"
    display_name = "AVR Python disassembler (internal, no tools needed)"
    supported_architectures = ("avr",)
    supports_assembly = False
    supports_decompile = False

    def check_tools(self, mcu_type: Optional[str] = None) -> tuple[bool, list[str]]:
        if mcu_type:
            prof = get_mcu_profile(mcu_type)
            if prof and str(prof.get("architecture", "")).lower() != "avr":
                return False, [f"avrpy supports AVR only (profile arch: {prof.get('architecture')})"]
        return True, []

    def disassemble(
        self,
        input_firmware: Union[str, Path],
        output_asm: Optional[Union[str, Path]] = None,
        mcu_type: str = "atmega2560",
    ) -> dict[str, Any]:
        prof = get_mcu_profile(mcu_type)
        if not prof:
            raise ValueError(f"Неизвестный профиль МК: {mcu_type}")
        if str(prof.get("architecture", "")).lower() != "avr":
            raise ValueError(f"avrpy поддерживает только AVR (профиль {mcu_type!r}: {prof.get('architecture')!r}).")

        p = Path(input_firmware)
        if not p.is_file():
            raise FileNotFoundError(f"Файл прошивки не найден: {p}")
        with p.open("rb") as fh:
            magic = fh.read(4)
        if magic == b"\x7fELF":
            if p.stat().st_size > _ELF_MAX_BYTES:
                raise ValueError(f"ELF слишком велик для встроенного разбора: {p}")
            loaded = _elf_segments(p.read_bytes())
        else:
            loaded = load_firmware_segments(p, default_base_addr=int(prof.get("default_base_addr", 0)))
        if not loaded:
            raise ValueError(f"Файл прошивки пуст: {p}")

        addr_bits = int(prof.get("address_bits", 32))
        instructions: List[Tuple[int, str, str, str, str]] = []
        segments_meta: List[Dict[str, Any]] = []
        call_targets: Dict[int, List[int]] = {}
        for sec_name, start, raw in loaded:
            segments_meta.append({"name": sec_name, "start": int(start), "end": int(start) + len(raw)})
            for addr, raw_hex, mnem, ops in disassemble_avr_segment(raw, int(start)):
                instructions.append((int(addr), raw_hex, mnem, ops, sec_name))
                if mnem == "call":
                    try:
                        target = int(ops.strip(), 0)
                    except ValueError:
                        continue
                    call_targets.setdefault(target, []).append(int(addr))

        vtable: Dict[int, str] = {}
        for key, value in (prof.get("vectors") or {}).items():
            vaddr = int(key)
            if any(int(s["start"]) <= vaddr < int(s["end"]) for s in segments_meta):
                vtable[vaddr] = str(value)

        result = build_generic_asm_result(
            backend_id=self.backend_id,
            source_name=p.name,
            mcu_type=mcu_type,
            profile=prof,
            segments=segments_meta,
            instructions=instructions,
            call_targets=call_targets,
            entry_points=[],
            vector_table=vtable,
            read_only=True,
            extra_header=[
                "; AVR decoded by the internal Python disassembler (avrpy): "
                "linear sweep, no external tools."
            ],
        )
        if output_asm is not None:
            out_p = Path(output_asm)
            out_p.parent.mkdir(parents=True, exist_ok=True)
            out_p.write_text(result["asm_text"], encoding="utf-8")
            result["asm_path"] = out_p
        return result

    def assemble(
        self,
        asm_path: Union[str, Path],
        output_path: Union[str, Path],
        mcu_type: str = "atmega2560",
        segments: Optional[List[dict]] = None,
    ) -> dict[str, Any]:
        return {
            "success": False,
            "output_path": None,
            "error": "AvrPyBackend поддерживает только дизассемблирование (read-only).",
        }

    def round_trip_verify(
        self,
        original_firmware: Union[str, Path],
        asm_output: Union[str, Path],
        reassembled_output: Union[str, Path],
        mcu_type: str = "atmega2560",
    ) -> dict[str, Any]:
        try:
            disasm = self.disassemble(original_firmware, output_asm=asm_output, mcu_type=mcu_type)
        except Exception as exc:
            return {"success": False, "is_verified": False, "read_only": True, "error": str(exc)}
        return {
            "success": True,
            "is_verified": False,
            "read_only": True,
            "disassembly": disasm,
            "verification": None,
            "note": "Дизассемблирование выполнено встроенным AVR-дизассемблером (avrpy, только чтение).",
        }
