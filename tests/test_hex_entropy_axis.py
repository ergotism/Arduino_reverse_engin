"""Ось карты энтропии HEX: абсолютные адреса flash, а не индекс блока сегмента.

Реконструированный HEX (сегмент ~2 КБ) раньше растягивался на всю ширину
полосы и выглядел «занятым на 100%», хотя бэкап-дамп показывал всю память.
"""
import pytest
from PySide6.QtWidgets import QApplication

from core.analysis.binary_inspector import BinaryInspector, EntropyBlock
from gui.widgets.hex_entropy_widget import EntropyBarWidget, HexEntropyWidget

FLASH = 32768


def _app():
    return QApplication.instance() or QApplication([])


def _block(address, size=256):
    return EntropyBlock(
        address=address, address_hex=f"0x{address:04X}", size=size, entropy=5.0,
        empty_ratio=0.0, classification="code_or_data", section=".text")


def test_bar_maps_blocks_to_absolute_flash_axis():
    _app()
    bar = EntropyBarWidget()
    bar.resize(1000, 50)
    blocks = [_block(a) for a in range(0, 0x900, 256)]  # приложение 0x0000..0x0900
    bar.set_blocks(blocks, axis_start=0, axis_end=FLASH)
    assert bar.axis_span() == FLASH
    # Конец приложения — около 7% ширины, а не у правого края.
    assert bar.x_of_address(0x0900) == pytest.approx(0x0900 / FLASH * 1000, abs=1)
    # Клик по x=середины полосы — пустая область flash: блока нет.
    assert bar._block_at_x(500) is None
    # Клик по первому блоку находит его.
    hit = bar._block_at_x(3)
    assert hit is not None and hit.address == 0
    bar.close()


def test_bar_without_axis_keeps_legacy_index_mode():
    _app()
    bar = EntropyBarWidget()
    bar.resize(1000, 50)
    bar.set_blocks([_block(0), _block(256)])  # axis_end выводится из блоков
    # Без явной оси конец блоков = правый край (прежняя растянутая картина).
    assert bar.axis_span() == 512
    assert bar._block_at_x(999) is not None
    bar.close()


def test_widget_uses_inspector_flash_size_for_axis():
    _app()
    app_bytes = bytes(range(256)) * 9  # 2304 байта «кодa» без 0xFF-промежутков
    insp = BinaryInspector([(".text", 0x0000, app_bytes)], flash_size=FLASH)
    hw = HexEntropyWidget()
    hw.resize(1000, 600)
    hw.set_inspector(insp)
    assert hw._axis_end == FLASH
    assert hw._axis_is_flash is True
    assert "Занято flash" in hw.summary_label.text()
    assert hw.entropy_bar.axis_span() == FLASH
    hw.close()


def test_widget_without_flash_size_falls_back_to_segment_range():
    _app()
    insp = BinaryInspector([(".text", 0x0000, b"\x08\x95" * 512)])
    hw = HexEntropyWidget()
    hw.set_inspector(insp)
    assert hw._axis_end == 1024
    assert hw._axis_is_flash is False
    assert "Занято flash" not in hw.summary_label.text()
    hw.close()


def test_dump_with_gap_shows_bootloader_at_right_side():
    _app()
    dump = bytearray(b"\xff" * FLASH)
    dump[0:0x900] = b"\x00" * 0x900
    dump[0x7E00:] = b"\x0c" * (FLASH - 0x7E00)
    insp = BinaryInspector([(".text", 0x0000, bytes(dump))], flash_size=FLASH)
    hw = HexEntropyWidget()
    hw.resize(1000, 600)
    hw.set_inspector(insp)
    hw.show()
    _app().processEvents()
    bar = hw.entropy_bar
    assert bar.width() > 100
    # Блок загрузчика находится кликом у правого края; середина — пустота (gap 0xFF).
    hit = bar._block_at_x(bar.x_of_address(0x7F00))
    assert hit is not None and hit.address >= 0x7E00
    mid = bar._block_at_x(bar.x_of_address(0x4000))
    assert mid is not None and mid.entropy < 0.5  # блок из 0xFF — пустой, не приложения
    hw.close()
