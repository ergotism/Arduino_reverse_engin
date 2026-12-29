"""Чистый (без Qt) транспорт UART поверх PySerial.

Выделен из прежнего `core/terminal/serial_client.py`: Qt-обёртка
(QObject/QThread, сигналы) живёт в `gui/widgets/serial_client.py`, а здесь —
только конфигурация порта, открытие/закрытие, запись и цикл чтения чанками.
Модуль импортируется без PySide6: транспорт тестируется headless.
"""
from __future__ import annotations

import threading
import time
from dataclasses import dataclass
from typing import Iterator, List

try:
    import serial
    import serial.tools.list_ports

    HAS_PYSERIAL = True
except ImportError:  # pragma: no cover - зависит от окружения
    serial = None  # type: ignore[assignment]
    HAS_PYSERIAL = False


class SerialUnavailable(RuntimeError):
    """Библиотека pyserial не установлена."""


@dataclass
class SerialConfig:
    """Конфигурация подключения к COM-порту."""
    port: str
    baudrate: int = 115200
    bytesize: int = 8
    parity: str = "N"
    stopbits: float = 1.0
    timeout: float = 0.1


def list_available_ports() -> List[str]:
    """Список доступных COM / tty портов ([] при отсутствии pyserial)."""
    if not HAS_PYSERIAL or serial is None:
        return []
    try:
        ports = serial.tools.list_ports.comports()
        return [p.device for p in ports]
    except Exception:
        return []


def open_serial(config: SerialConfig):
    """Открыть порт по конфигурации; SerialUnavailable без pyserial.

    Ошибки открытия (нет порта, занят) пробрасываются как есть
    (serial.SerialException / OSError) — решает вызывающий.
    """
    if not HAS_PYSERIAL or serial is None:
        raise SerialUnavailable(
            "Библиотека pyserial не установлена. Установите: pip install pyserial")
    return serial.Serial(
        port=config.port,
        baudrate=config.baudrate,
        bytesize=config.bytesize,
        parity=config.parity,
        stopbits=config.stopbits,
        timeout=config.timeout,
    )


def close_quietly(ser) -> None:
    """Закрыть порт, не поднимая исключений (уже закрыт/None — нормально)."""
    if ser is None:
        return
    try:
        if ser.is_open:
            ser.close()
    except Exception:
        pass


def write_bytes(ser, payload: bytes) -> None:
    """Записать байты и сбросить буфер; ошибки пробрасываются."""
    ser.write(payload)
    ser.flush()


def read_chunks(ser, stop: threading.Event) -> Iterator[bytes]:
    """Генератор чанков из порта до установки `stop` или закрытия порта.

    Исключение чтения прерывает генератор исключением — вызывающий
    (фоновый поток GUI) превращает его в сигнал ошибки.
    """
    while not stop.is_set() and ser is not None and ser.is_open:
        waiting = ser.in_waiting
        if waiting > 0:
            raw = ser.read(waiting)
            if raw:
                yield raw
        else:
            time.sleep(0.01)
