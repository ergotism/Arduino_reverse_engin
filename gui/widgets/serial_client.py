"""Qt-клиент UART: QObject + фоновый поток чтения поверх core-транспорта.

Публичный API и сигналы прежнего `core.terminal.serial_client.SerialClient`
сохранены; сам транспорт (pyserial, цикл чтения) — чистый Python в
`core.terminal.serial_transport` и тестируется без Qt.
"""
from __future__ import annotations

import threading
from typing import List, Optional

from PySide6.QtCore import QObject, QThread, Signal, Slot

from core.i18n import tr
from core.terminal import serial_transport as transport
from core.terminal.serial_transport import SerialConfig

__all__ = ["SerialClient", "SerialConfig"]


class _SerialReaderWorker(QThread):
    """Фоновый рабочий поток для непрерывного чтения байтов из порта."""
    data_received = Signal(bytes)
    error_occurred = Signal(str)

    def __init__(self, ser_instance, parent=None):
        super().__init__(parent)
        self._ser = ser_instance
        self._stop = threading.Event()

    def run(self):
        try:
            for chunk in transport.read_chunks(self._ser, self._stop):
                self.data_received.emit(chunk)
        except Exception as exc:
            if not self._stop.is_set():
                self.error_occurred.emit(str(exc))

    def stop(self):
        self._stop.set()
        if self.isRunning() and QThread.currentThread() is not self:
            self.wait(1000)


class SerialClient(QObject):
    """Клиент управления Serial-портом для UI."""
    data_received = Signal(bytes)
    error_occurred = Signal(str)
    connection_changed = Signal(bool)

    def __init__(self, parent=None):
        super().__init__(parent)
        self._ser = None
        self._worker: Optional[_SerialReaderWorker] = None
        self._config: Optional[SerialConfig] = None

    @property
    def is_connected(self) -> bool:
        return self._ser is not None and bool(self._ser.is_open)

    @classmethod
    def list_available_ports(cls) -> List[str]:
        """Возвращает список доступных COM / tty портов."""
        return transport.list_available_ports()

    def open_port(self, config: SerialConfig) -> tuple[bool, str]:
        """Устанавливает соединение с COM-портом."""
        self.close_port()
        ser_instance = None
        worker: Optional[_SerialReaderWorker] = None
        try:
            ser_instance = transport.open_serial(config)
            self._ser = ser_instance
            self._config = config

            worker = _SerialReaderWorker(self._ser, parent=self)
            worker.data_received.connect(self.data_received.emit)
            worker.error_occurred.connect(self._handle_worker_error)
            self._worker = worker
            worker.start()

            self.connection_changed.emit(True)
            return True, ""
        except Exception as exc:
            if worker is not None:
                try:
                    worker.stop()
                except Exception:
                    pass
            transport.close_quietly(ser_instance)
            self._worker = None
            self._ser = None
            self._config = None
            return False, str(exc)

    def close_port(self) -> None:
        """Разрывает текущее соединение и останавливает рабочий поток чтения."""
        was_active = self._worker is not None or self._ser is not None

        if self._worker is not None:
            worker = self._worker
            self._worker = None
            worker.stop()
            worker.deleteLater()

        transport.close_quietly(self._ser)
        self._ser = None
        self._config = None
        if was_active:
            self.connection_changed.emit(False)

    @Slot(str)
    def _handle_worker_error(self, err_msg: str) -> None:
        """Обрабатывает ошибку фонового чтения: закрывает порт и уведомляет UI."""
        self.close_port()
        self.error_occurred.emit(err_msg)

    def send_bytes(self, payload: bytes) -> bool:
        """Отправляет массив сырых байт в открытый порт."""
        if not self.is_connected or self._ser is None:
            return False
        try:
            transport.write_bytes(self._ser, payload)
            return True
        except Exception as exc:
            self.error_occurred.emit(tr("msg_serial_send_error").format(exc))
            return False

    def send_text(self, text: str, line_ending: str = "\r\n", encoding: str = "utf-8") -> bool:
        """Отправляет текстовую строку с переводом строки."""
        payload = (text + line_ending).encode(encoding)
        return self.send_bytes(payload)

    def send_hex(self, hex_str: str) -> bool:
        """Парсит и отправляет HEX-строку (например, 'AA BB 01 FF' или '0xAA, 0xBB')."""
        clean_hex = hex_str.replace("0x", "").replace("0X", "").replace(" ", "").replace(",", "")
        if not clean_hex:
            raise ValueError("Пустая HEX-строка.")
        payload = bytes.fromhex(clean_hex)
        return self.send_bytes(payload)
