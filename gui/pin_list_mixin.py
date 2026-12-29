"""Список пинов в начале C++: анализ идёт в фоне по текущему ASM."""
from __future__ import annotations

from datetime import datetime

from PySide6.QtGui import QTextCursor
from PySide6.QtWidgets import QMessageBox

from core.analysis.pin_usage import pin_block_span
from core.i18n import tr
from core.mcu_profiles import get_mcu_profile


def _utf16_length(text: str) -> int:
    return len(text.encode("utf-16-le")) // 2  # позиции QTextCursor считаются в UTF-16


class PinListMixin:
    """Добавляет и обновляет в редакторе C++ список управляемых и читаемых пинов."""

    _inserted_pin_block = ""  # блок в том виде, в каком его вставил анализ

    def _without_inserted_pins(self, code: str) -> str:
        """Код без списка пинов, вставленного анализом: тот строится заново.

        Список, исправленный вручную, остаётся частью кода: его нельзя потерять.
        """
        return code.replace(self._inserted_pin_block, "", 1) if self._inserted_pin_block else code

    def action_list_pins(self) -> None:
        if not self._get_raw_asm().strip():
            QMessageBox.information(self, tr("menu_list_pins"), tr("msg_pins_need_asm"))
        elif not self._pins_supported():
            QMessageBox.information(self, tr("menu_list_pins"), tr("msg_pins_avr_only"))
        else:
            self._request_pin_list()

    def _main_cpp_editor(self):
        """Главная рабочая поверхность C++: heuristic-пул (после удаления
        legacy-страницы reconstructed.cpp); фолбэк на cpp_editor для голых
        экземпляров миксина в тестах."""
        editor = getattr(self, "cpp_heuristic_editor", None)
        if editor is None:
            editor = getattr(self, "cpp_editor", None)
        return editor

    def _pins_supported(self) -> bool:
        return (get_mcu_profile(self.current_mcu) or {}).get("architecture") == "avr"

    def action_generate_cpp_from_ir(self) -> None:
        """C++ из IR в основной редактор + фоновый список пинов.

        Совместимая точка входа прежнего потока «IR → основной редактор»:
        треки strict/heuristic пишут в свои редакторы, а этот метод сохраняет
        семантику главной рабочей поверхности (heuristic-пул) — замена
        пользовательского кода только с вопросом и бэкапом
        `reconstructed_before_ir_*.cpp`; неудачная запись копии оставляет
        редактор как есть.
        """
        program = self._dual_track_program()
        if program is None:
            return
        from core.analysis.heuristic_cpp import build_heuristic_cpp
        from core.analysis.readable_cpp import readable_cpp_code

        code = readable_cpp_code(
            build_heuristic_cpp(program, f_cpu=self.current_f_cpu).code)
        current = self._main_cpp_editor().toPlainText()
        if current.strip() and self._without_inserted_pins(current).strip() != code.strip():
            answer = QMessageBox.question(
                self, tr("title_generate_cpp_ir"),
                tr("msg_replace_cpp_ir").format(hint=self._cpp_backup_hint("ir")))
            if answer != QMessageBox.StandardButton.Yes:
                return
            if self.current_project_dir:
                stamp = datetime.now().strftime("%Y%m%d_%H%M%S_%f")
                try:
                    self.pm.save_reconstructed_cpp(
                        current, f"reconstructed_before_ir_{stamp}.cpp")
                except (OSError, RuntimeError) as exc:
                    QMessageBox.warning(
                        self, tr("title_generate_cpp_ir"),
                        tr("msg_backup_save_failed").format(exc))
                    return
        self._main_cpp_editor().setPlainText(code)
        self._request_pin_list(save=True)

    def _request_pin_list(self, *, note: str = "", save: bool = False) -> None:
        """Вызывается после замены C++. Идущая фоновая задача сначала завершится.

        ``note`` — сообщение о самой замене: оно остаётся в строке состояния
        рядом с итогом анализа. ``save`` — сохранить reconstructed.cpp.
        """
        if not self._get_raw_asm().strip() or not self._pins_supported():
            return
        self._pending_pin_list = (note, save)
        if self.worker is None:
            self._start_pending_pin_list()

    def _start_pending_pin_list(self) -> None:
        pending, self._pending_pin_list = self._pending_pin_list, None
        if pending is None:
            return
        note, save = pending
        self._start_worker(
            "pin_usage",
            f"{note} {tr('status_pins_progress')}".strip(),
            raw_asm=self._get_raw_asm(),
            mcu_type=self.current_mcu,
            f_cpu=self.current_f_cpu,
            board_id=self.current_board_id or "",
            function_names=self._function_names_for_analysis()[0],
            note=note,
            save=save,
        )

    def _apply_pin_list(self, result: dict, *, note: str = "", save: bool = False) -> None:
        if result.get("error"):
            self.statusBar().showMessage(f"{note} {tr('status_pins_failed')}: {result['error']}".strip())
            return
        block = result["block"].rstrip("\n") + "\n\n"
        text = self._main_cpp_editor().toPlainText()
        start, end = pin_block_span(text) or (0, 0)
        # Правка курсором, а не setPlainText: сохраняются отмена и остальной код.
        cursor = QTextCursor(self._main_cpp_editor().document())
        cursor.setPosition(_utf16_length(text[:start]))
        cursor.setPosition(_utf16_length(text[:end]), QTextCursor.MoveMode.KeepAnchor)
        cursor.insertText(block)
        self._inserted_pin_block = block
        if result.get("supported", True):
            message = tr("status_pins_done").format(
                outputs=result["outputs"], inputs=result["inputs"], unresolved=result["unresolved"])
        else:
            message = tr("status_pins_unsupported").format(mcu=self.current_mcu)
        if save and self.current_project_dir:
            try:
                self.pm.save_reconstructed_cpp(self._main_cpp_editor().toPlainText())
                self._auto_commit("Pin list in reconstructed C++")
            except (OSError, RuntimeError) as exc:
                message += f" Не удалось сохранить reconstructed.cpp: {exc}"
        self.statusBar().showMessage(f"{note} {message}".strip())
