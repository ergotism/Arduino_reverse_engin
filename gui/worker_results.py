"""Обработка результатов фоновых задач PipelineWorker в MainWindow."""
from __future__ import annotations

from datetime import datetime
import json
import logging
from pathlib import Path

from PySide6.QtCore import QTimer
from PySide6.QtWidgets import (
    QDialog, QDialogButtonBox, QInputDialog, QLabel, QMessageBox,
    QPlainTextEdit, QTableWidget, QTableWidgetItem, QVBoxLayout,
)

from core.ai.firmware_agent import apply_proposed_changes
from core.analysis.analysis_db import AnalysisDB
from core.analysis.rizin_importer import apply_rizin_analysis, build_decompiled_bundle
from core.i18n import tr
from core.representations import normalize_representation
from core.mcu_profiles import get_mcu_profile
from gui.widgets.agent_review_dialog import AgentReviewDialog


class WorkerResultsMixin:
    """Обработка результатов фоновых задач PipelineWorker в MainWindow."""

    # Три представления (core/representations.py) + legacy-имена старых
    # сборок: диагностики по ним маршрутизируются в ближайшее представление
    # (только чтение; новая генерация legacy-имён не порождает). B-кандидаты
    # (native_b_rizin и т.п.) резолвятся через normalize_representation.
    _VARIANT_EDITORS = {
        "pseudo_c": "pseudo_c_editor",
        "pseudo": "pseudo_c_editor",
        "sketch": "arduino_editor",
        "sketch_ready": "arduino_editor",
        "native": "arduino_editor",
        "cpp": "arduino_editor",
        "strict": "arduino_editor",
        "heuristic": "arduino_editor",
        "merged": "arduino_editor",
        "c_skeleton": "arduino_editor",
    }
    _VARIANT_TABS = {
        "pseudo_c": "pseudo_c",
        "pseudo": "pseudo_c",
        "sketch": "arduino",
        "sketch_ready": "arduino",
        "native": "arduino",
        "cpp": "arduino",
        "strict": "arduino",
        "heuristic": "arduino",
        "merged": "arduino",
        "c_skeleton": "arduino",
    }

    def _current_variant_if_any(self):
        """(variant, editor) текущей вкладки, если миксин собран полностью.

        Голый WorkerResultsMixin без IrTabsMixin (тестовые фейки) метода
        _current_variant_editor не имеет — тогда (None, None), и вызывающие
        падают обратно на pool-редактор по имени варианта.
        """
        fn = getattr(self, "_current_variant_editor", None)
        if callable(fn):
            return fn()
        return None, None

    def _refresh_project_files_if_any(self) -> None:
        """Обновить дерево файлов проекта после сборки — новые HEX видны сразу.

        Безопасность для неполных фейков миксина: метода может не быть,
        а сбой перестройки дерева не должен ломать показ результата сборки.
        """
        fn = getattr(self, "_refresh_project_files", None)
        if callable(fn):
            try:
                fn()
            except Exception:
                pass

    def _variant_editor(self, variant: str):
        """Редактор варианта для подсветки/перехода.

        Если текущая вкладка — этот вариант (страница пула трека ИЛИ документ
        дерева проекта), берётся редактор именно её — пользователь правит
        то, что видит; иначе канонический pool-редактор варианта.
        """
        wanted = str(variant or "")
        if wanted == "sketch_ready":
            wanted = "sketch"
        cur_variant, cur_editor = self._current_variant_if_any()
        if cur_editor is not None and str(cur_variant or "") == wanted:
            return cur_editor
        attr = self._VARIANT_EDITORS.get(str(variant or ""))
        if not attr:
            _rep = normalize_representation(str(variant or ""))
            attr = self._VARIANT_EDITORS.get(_rep or "")
        return getattr(self, attr, None) if attr else None

    def _apply_variant_diagnostics(self, variant: str, diagnostics) -> None:
        """Подсветка проблем компилятора в редакторе соответствующего варианта
        + те же диагностики в док «Проблемы»."""
        diags = list(diagnostics or [])
        editor = self._variant_editor(variant)
        if editor is not None and hasattr(editor, "set_diagnostics"):
            editor.set_diagnostics(diags)
        dock = getattr(self, "problems_dock", None)
        if dock is not None and hasattr(dock, "set_variant_diagnostics"):
            dock.set_variant_diagnostics(str(variant or ""), diags)
            if dock.diagnostics_count() > 0 and not dock.isVisible():
                dock.show()
                if dock.has_errors():
                    dock.raise_()

    def _goto_problem(self, variant: str, line: int) -> None:
        """Переход из дока «Проблемы» к строке варианта.

        Если текущая вкладка — тот же вариант (страница пула или документ
        дерева проекта), остаёмся на ней; иначе открываем каноническую
        страницу варианта.
        """
        wanted = str(variant or "")
        if wanted == "sketch_ready":
            wanted = "sketch"
        cur_variant, cur_editor = self._current_variant_if_any()
        if cur_editor is not None and str(cur_variant or "") == wanted:
            cur_editor.goto_line(int(line))
            cur_editor.setFocus()
            return
        tab = self._VARIANT_TABS.get(str(variant or ""))
        if tab:
            self.ensure_main_page(tab)
        editor = self._variant_editor(str(variant or ""))
        if editor is not None:
            editor.goto_line(int(line))
            editor.setFocus()

    def _register_built_hex(self, hex_path, *, generator: str, variant: str = "") -> None:
        """Регистрация собранного GUI-действием HEX в реестре проекта.

        Реестр — дополнение (свежесть/STALE для SimulIDE опирается на
        манифесты сборщиков): ошибка записи не должна ломать результат
        сборки, который уже показан пользователю.
        """
        project_dir = getattr(self, "current_project_dir", None)
        if not project_dir or not hex_path:
            return
        try:
            from core.artifacts import KIND_HEX_BUILD, ArtifactRegistry

            registry = ArtifactRegistry.load(Path(project_dir))
            registry.register_file(
                KIND_HEX_BUILD, hex_path, generator=generator,
                mcu=str(getattr(self, "current_mcu", "") or ""),
                meta={"variant": variant} if variant else {})
            registry.save()
        except Exception:
            pass

    _PROBLEM_EDITOR_VARIANTS = {
        "pseudo_c_editor": ("pseudo_c", "pseudo"),
        "arduino_editor": ("sketch", "native", "sketch_ready", "cpp",
                           "strict", "heuristic", "merged", "c_skeleton"),
    }

    def _connect_problems_editor_signals(self) -> None:
        """Правка текста редактора чистит его диагностики в доке «Проблемы»."""
        dock = getattr(self, "problems_dock", None)
        if dock is None:
            return
        for attr, variants in self._PROBLEM_EDITOR_VARIANTS.items():
            editor = getattr(self, attr, None)
            sig = getattr(editor, "diagnostics_cleared", None) if editor is not None else None
            if sig is None:
                continue
            for variant in variants:
                sig.connect(lambda _v=variant: dock.clear_variant(_v))

    def _show_build_all_dialog(self, report: dict) -> None:
        dlg = QDialog(self)
        dlg.setWindowTitle(tr("btn_compile_all_variants"))
        layout = QVBoxLayout(dlg)
        variants = report.get("variants", []) or []
        table = QTableWidget(len(variants), 7)
        table.setHorizontalHeaderLabels(
            [tr("problems_col_variant"), tr("build_col_status"), "Flash",
             tr("build_col_ram"), tr("build_col_time"),
             tr("build_col_errors"), "HEX"])
        for row, v in enumerate(variants):
            diags = v.get("diagnostics") or []
            errs = sum(1 for d in diags if "error" in str(d.get("severity", "")))
            warns = sum(1 for d in diags if d.get("severity") == "warning")
            flash = ""
            if v.get("flash_used") is not None:
                flash = str(v["flash_used"]) + (f"/{v['flash_size']}" if v.get("flash_size") else "")
            ram = ""
            if v.get("ram_static_used") is not None:
                ram = str(v["ram_static_used"]) + (f"/{v['ram_size']}" if v.get("ram_size") else "")
            cells = [
                str(v.get("name", "")),
                "OK" if v.get("success") else f"✗ {v.get('stage', '')}",
                flash, ram,
                str(v.get("elapsed_s", "")),
                f"{errs}/{warns}",
                str(v.get("hex_path") or (v.get("error", "")[:60])),
            ]
            for col, text in enumerate(cells):
                table.setItem(row, col, QTableWidgetItem(text))
        table.resizeColumnsToContents()
        layout.addWidget(table)
        for note in report.get("notes", []) or []:
            layout.addWidget(QLabel(str(note)))
        buttons = QDialogButtonBox(QDialogButtonBox.StandardButton.Close)
        buttons.rejected.connect(dlg.reject)
        layout.addWidget(buttons)
        dlg.exec()

    def _show_run_dialog(self, res: dict) -> None:
        dlg = QDialog(self)
        dlg.setWindowTitle(tr("btn_run_variant"))
        layout = QVBoxLayout(dlg)
        status = []
        if res.get("timed_out"):
            status.append(tr("run_status_timeout"))
        elif res.get("ran"):
            status.append(tr("run_status_exit").format(code=res.get("exit_code")))
        elif res.get("compiled"):
            status.append(tr("run_status_compiled"))
        else:
            status.append(tr("run_status_not_built"))
        summary = tr("run_summary").format(
            variant=res.get("variant") or "—", mode=res.get("mode"),
            status="; ".join(status), wall=res.get("wall_s"),
            rss=res.get("peak_rss_kb"))
        layout.addWidget(QLabel(summary))
        if res.get("note"):
            layout.addWidget(QLabel(str(res["note"])))
        err_text = str(res.get("error") or "")
        stderr_text = str(res.get("stderr") or "")
        if err_text:
            layout.addWidget(QLabel(err_text))
        # Причина отказа сборки — сразу и с действием, а не спрятана в stderr:
        # отсутствующий заголовок библиотеки или хост-компилятор.
        from core.dependencies import missing_include_hint

        hint_info = missing_include_hint(err_text + "\n" + stderr_text)
        if hint_info is not None:
            hint_text = str(hint_info.get("install_hint") or "").strip()
            header = str(hint_info.get("header") or "")
            label_text = f"{header}: {hint_text}" if hint_text else header
            if label_text:
                layout.addWidget(QLabel(label_text))
        elif not res.get("compiled") and "не найден" in err_text:
            layout.addWidget(QLabel(tr("run_hint_no_host_compiler")))
        out = QPlainTextEdit()
        out.setReadOnly(True)
        text = str(res.get("stdout") or "")
        if stderr_text:
            text += ("\n--- stderr ---\n" if text else "") + stderr_text
        if not res.get("compiled") and err_text and err_text not in text:
            text = err_text + (("\n" + text) if text else "")
        out.setPlainText(text or tr("run_no_output"))
        layout.addWidget(out)
        buttons = QDialogButtonBox(QDialogButtonBox.StandardButton.Close)
        buttons.rejected.connect(dlg.reject)
        layout.addWidget(buttons)
        dlg.exec()

    def _show_profiler_dialog(self, execution: dict) -> None:
        dlg = QDialog(self)
        dlg.setWindowTitle(tr("btn_profiler"))
        layout = QVBoxLayout(dlg)
        static = getattr(self, "_pending_static_profile", None) or {}
        lines: list[str] = []
        if static:
            lines.append(tr("prof_program").format(
                mcu=static.get("mcu_type"), functions=static.get("functions"),
                instructions=static.get("instructions"),
                flash=static.get("flash_bytes_estimate"),
                vectors=static.get("vectors"), isr=static.get("isr_functions"),
                indirect=static.get("functions_with_indirect")))
        lines.append(tr("prof_execution").format(
            status=execution.get("status"),
            steps=execution.get("executed_steps"),
            pcs=execution.get("unique_pcs")))
        if execution.get("error"):
            lines.append(tr("prof_stopped").format(error=execution["error"]))
        hot_fns = execution.get("hot_functions") or []
        if hot_fns:
            lines.append(tr("prof_hot_functions").format(items=", ".join(
                f"{h.get('address')}({h.get('name')})×{h.get('executed')}" for h in hot_fns[:5])))
        hot_ins = execution.get("hot_instructions") or []
        if hot_ins:
            lines.append(tr("prof_hot_instructions").format(items=", ".join(
                f"{h.get('address')} {h.get('mnemonic')}×{h.get('executed')}" for h in hot_ins[:5])))
        builds = getattr(self, "_last_build_report", None) or {}
        for v in builds.get("variants", []) or []:
            lines.append(tr("prof_variant").format(
                name=v.get("name"), mark="OK" if v.get("success") else "✗",
                flash=v.get("flash_used"), ram=v.get("ram_static_used"),
                time=v.get("elapsed_s")))
        run_res = getattr(self, "_last_run_result", None) or {}
        if run_res:
            lines.append(tr("prof_host_run").format(
                mode=run_res.get("mode"), wall=run_res.get("wall_s"),
                rss=run_res.get("peak_rss_kb"), timeout=run_res.get("timed_out")))
        text = QPlainTextEdit()
        text.setReadOnly(True)
        text.setPlainText("\n".join(lines))
        layout.addWidget(text)
        buttons = QDialogButtonBox(QDialogButtonBox.StandardButton.Close)
        buttons.rejected.connect(dlg.reject)
        layout.addWidget(buttons)
        dlg.exec()

    def _cpp_backup_hint(self, tag: str) -> str:
        """Что случится с текущим C++ при замене (для диалога подтверждения)."""
        if not self.current_project_dir:
            return tr("msg_backup_hint_no_project")
        return tr("msg_backup_hint_saved").format(tag=tag)

    def _main_cpp_editor(self):
        """Главная рабочая поверхность C++: представление native на
        Arduino-странице (с переключением слота на native); фолбэки для
        голых экземпляров в тестах — pseudo-C, затем legacy cpp_editor."""
        editor = getattr(self, "arduino_editor", None)
        if editor is not None:
            _show = getattr(self, "_show_arduino_source", None)
            if callable(_show):
                try:
                    _show("native")
                except Exception:
                    pass
            return editor
        editor = getattr(self, "pseudo_c_editor", None)
        if editor is None:
            editor = getattr(self, "cpp_editor", None)
        return editor

    def _backup_cpp_before_replace(self, new_code: str, tag: str = "ai") -> str | None:
        """Сохраняет текущий C++ перед заменой.

        Возвращает имя файла копии, пустую строку, если сохранять нечего,
        или None, если копию записать не удалось.
        """
        _main_editor = self._main_cpp_editor()
        current = _main_editor.toPlainText() if _main_editor is not None else ""
        if not current.strip() or self._without_inserted_pins(current).strip() == new_code.strip():
            return ""
        if not self.current_project_dir:
            return ""
        stamp = datetime.now().strftime("%Y%m%d_%H%M%S_%f")
        name = f"reconstructed_before_{tag}_{stamp}.cpp"
        try:
            self.pm.save_reconstructed_cpp(current, name)
        except (OSError, RuntimeError):
            return None
        return name

    def _on_worker_finished(self, data: dict):
        w_type = data.get("type")
        res = data.get("result") or {}

        if w_type in ("disasm_verify", "reasm_verify"):
            disasm = res.get("disassembly")
            if isinstance(disasm, dict) and "asm_text" in disasm:
                self.disasm_meta = disasm
                prof = get_mcu_profile(self.current_mcu) or {}
                self.analysis_db.sync_from_disassembly(
                    disasm,
                    mcu_type=self.current_mcu,
                    architecture=str(prof.get("architecture", "unknown")),
                )
                self._persist_analysis_db()
                self._set_raw_asm(disasm["asm_text"])
                self._refresh_analysis_views()

            if res.get("success") and res.get("read_only"):
                bname = str(data.get("backend_name") or self.backend.backend_id)
                note = str(res.get("note", ""))
                self.ai_dock.set_v1_read_only(bname, note)
                self._auto_commit(f"Disassemble firmware ({bname})")
                self.statusBar().showMessage(note or f"Дизассемблирование завершено ({bname}, read-only).")
            elif res.get("success") and res.get("verification"):
                v = res["verification"]
                is_exact = bool(v["is_exact_match"])
                self.ai_dock.set_v1_status(
                    is_exact, v["match_percent_bits"], v["sha256_original"]
                )
                try:
                    self.pm.update_verification_status(asm_bit_exact=is_exact)
                except Exception:
                    pass
                commit_label = "Disassemble & verify ASM" if w_type == "disasm_verify" else "Reassemble & verify ASM"
                self._auto_commit(f"{commit_label} ({v['match_percent_bits']:.2f}%)")
                if is_exact:
                    self.statusBar().showMessage(tr("msg_v1_ok"))
                else:
                    self.statusBar().showMessage(
                        f"{tr('msg_v1_fail')} ({v['match_percent_bits']:.2f}%)"
                    )
            else:
                self.statusBar().showMessage("Ошибка дизассемблирования / сборки.")
                QMessageBox.critical(self, tr("title_error"), str(res.get("error", "Неизвестная ошибка.")))

        elif w_type == "agent_run":
            run_res = res.get("run")
            if run_res is None:
                return
            self.ai_dock.append_agent_log(run_res.format_trace())
            review_mode = bool(res.get("review", False))
            if run_res.success:
                self.agent_history = list(run_res.updated_history or [])

            if run_res.success and not run_res.read_only and res.get("db_dict"):
                proposed = list(run_res.proposed_changes or [])
                if review_mode and proposed:
                    dlg = AgentReviewDialog(proposed, self)
                    if dlg.exec():
                        selected = dlg.selected_changes()
                        target_layer = "user" if dlg.promote_to_user() else "ai"
                        goal_short = str(res.get("goal") or "")[:50]
                        applied_info = apply_proposed_changes(
                            self.analysis_db,
                            selected,
                            target_layer=target_layer,
                            label=f"AI Agent (reviewed): {goal_short}",
                        )
                        self._persist_analysis_db()
                        self._refresh_analysis_views()
                        self._auto_commit(f"AI Agent: {applied_info['applied']} changes ({target_layer})")
                        self.ai_dock.append_agent_log(
                            f"[Ревью] Применено {applied_info['applied']} из {len(proposed)} правок (слой {target_layer})."
                        )
                        self.statusBar().showMessage(
                            f"Применено {applied_info['applied']} правок агента после ревью."
                        )
                    else:
                        self.ai_dock.append_agent_log("[Ревью] Все предложенные правки отклонены.")
                        self.statusBar().showMessage("Правки AI-агента отклонены пользователем.")
                else:
                    self.analysis_db = AnalysisDB.from_dict(res["db_dict"])
                    self._persist_analysis_db()
                    self._refresh_analysis_views()
                    if run_res.changes_count > 0:
                        self._auto_commit(f"AI Agent: {run_res.changes_count} changes")
                    self.statusBar().showMessage(
                        f"Агент завершил работу: шагов {run_res.steps_used}, "
                        f"изменений {run_res.changes_count} (перекрыто: {run_res.shadowed_count})."
                    )
            elif run_res.success:
                self.statusBar().showMessage(f"Агент завершил анализ (шагов: {run_res.steps_used}).")
            elif run_res.cancelled:
                self.statusBar().showMessage("Запуск агента отменён; изменения откачены.")
            else:
                self.statusBar().showMessage(f"Ошибка агента: {run_res.error}")
                QMessageBox.warning(self, tr("title_ai_agent_error"), run_res.error)

        elif w_type == "compile_cpp":
            self._apply_variant_diagnostics(
                str(res.get("variant") or "cpp"), res.get("diagnostics") or [])
            if res.get("success"):
                self._register_built_hex(
                    res.get("hex_path"), generator="compile_cpp",
                    variant=str(res.get("variant") or "cpp"))
                self._auto_commit("Compile C++ to HEX")
                hex_path = str(res.get("hex_path") or "")
                self.statusBar().showMessage(
                    f"C++ скомпилирован в HEX: {Path(hex_path).name}" if hex_path
                    else "C++ скомпилирован в HEX.")
                self._refresh_project_files_if_any()
                message = (
                    "C++ скомпилирован в .HEX. Это подтверждает успешную сборку, "
                    "но само по себе не доказывает функциональную эквивалентность прошивке."
                )
                if hex_path:
                    message += f"\n\nHEX: {hex_path}"
                used, total = res.get("flash_used"), res.get("flash_size")
                if used is not None and total:
                    message += f"\n\nFlash: {used} из {total} байт."
                    boot = int(res.get("bootloader_size") or 0)
                    if used > total - boot:
                        message += (
                            f" Код заходит в область загрузчика ({boot} байт): "
                            "через бутлоадер такая прошивка не запишется."
                        )
                static_ram = res.get("ram_static_used")
                if static_ram is not None and res.get("ram_size"):
                    message += (f"\nСтатическая SRAM: {static_ram} из {res['ram_size']} байт. "
                                "Стек и динамический heap не измерены; успешная сборка не "
                                "подтверждает безопасность SRAM при выполнении.")
                QMessageBox.information(self, tr("title_compile_ok"), message)
            else:
                self.statusBar().showMessage("Ошибка компиляции C++.")
                QMessageBox.critical(
                    self,
                    "Build Error",
                    tr("msg_compile_error_hex_unused").format(res.get('error')),
                )

        elif w_type == "dump_mcu":
            tmp_path = Path(res["temp_output"]) if res.get("temp_output") else None
            tmp_eeprom = Path(res["temp_eeprom"]) if res.get("temp_eeprom") else None
            dump_res = res.get("dump") or {}
            sec_res = res.get("security")
            eeprom_res = res.get("eeprom")
            touch_warnings = list(res.get("touch_warnings") or [])
            try:
                if dump_res.get("success") and tmp_path and tmp_path.is_file():
                    saved_path, sha256 = self.pm.save_original_firmware(tmp_path)
                    self.current_mcu = str(res.get("mcu_type", self.current_mcu))
                    self._set_mcu_selector(self.current_mcu)
                    if res.get("board_id"):
                        bid = str(res["board_id"])
                        self.current_board_id = None if bid == "custom_avr" else bid
                    if res.get("f_cpu"):
                        self.current_f_cpu = int(res["f_cpu"])
                    else:
                        prof = get_mcu_profile(self.current_mcu) or {}
                        self.current_f_cpu = int(prof.get("f_cpu", self.current_f_cpu))
                    try:
                        self.pm.update_board_settings(
                            mcu_type=self.current_mcu,
                            board_id=self.current_board_id,
                            f_cpu=self.current_f_cpu,
                        )
                    except Exception:
                        pass
                    self._update_backend_status_label()
                    self.analysis_db.firmware_sha256 = sha256
                    self._persist_analysis_db()
                    self.disasm_meta = None
                    self._reload_binary_inspector()
                    lines = [f"{tr('msg_backup_ok')}\n{sha256}", f"Файл: {saved_path.name}"]
                    if isinstance(sec_res, dict) and sec_res.get("success"):
                        sinfo = sec_res.get("security_info") or {}
                        lines.append(f"Lock-биты: {sinfo.get('raw_value')} — {sinfo.get('description')}")
                        fuses = sec_res.get("fuses") or {}
                        if fuses:
                            fuse_str = ", ".join(f"{k}={v}" for k, v in fuses.items())
                            fuse_note = (
                                " (не подтверждены: загрузчик мог вернуть заглушки)"
                                if sec_res.get("fuses_unverified") else ""
                            )
                            lines.append(f"Fuse-биты{fuse_note}: {fuse_str}")
                        for w in sec_res.get("warnings") or []:
                            lines.append(f"⚠ {w}")
                    elif isinstance(sec_res, dict) and sec_res.get("error"):
                        lines.append(f"⚠ Lock/Fuse: {sec_res['error']}")
                    if isinstance(eeprom_res, dict):
                        if eeprom_res.get("success") and tmp_eeprom and tmp_eeprom.is_file():
                            ee_saved, ee_sha = self.pm.save_eeprom_dump(tmp_eeprom)
                            ee_note = "пуста (всё 0xFF)" if eeprom_res.get("is_all_ff") else f"занято {eeprom_res.get('used_bytes')} / {eeprom_res.get('total_bytes')} Б"
                            lines.append(f"EEPROM: сохранена в {ee_saved.name} ({ee_note}), SHA-256: {ee_sha[:16]}...")
                        elif eeprom_res.get("error"):
                            lines.append(f"⚠ EEPROM: {eeprom_res['error']}")
                    for w in touch_warnings + list(dump_res.get("warnings") or []):
                        lines.append(f"⚠ {w}")
                    self.statusBar().showMessage(f"Дамп считан и защищён от перезаписи: {saved_path.name}")
                    QMessageBox.information(self, "Dump OK", "\n\n".join(lines))
                    answer = QMessageBox.question(
                        self,
                        tr("title_next_step"),
                        tr("dump_disasm_prompt"),
                        QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
                        QMessageBox.StandardButton.Yes,
                    )
                    self._pending_disasm_after_dump = answer == QMessageBox.StandardButton.Yes
                    # Модальные диалоги крутят вложенный цикл событий: поток дампа уже мог
                    # завершиться, и _cleanup_worker отработал до ответа пользователя.
                    if self._pending_disasm_after_dump and self.worker is None:
                        self._pending_disasm_after_dump = False
                        QTimer.singleShot(0, self.action_disasm_verify)
                else:
                    err = str(dump_res.get("error", "Не удалось считать Flash."))
                    if isinstance(sec_res, dict) and sec_res.get("success"):
                        sinfo = sec_res.get("security_info") or {}
                        if sinfo.get("is_read_protected"):
                            err += f"\n\nLock-биты: {sinfo.get('description')}"
                        for w in sec_res.get("warnings") or []:
                            err += f"\n⚠ {w}"
                    for w in touch_warnings:
                        err += f"\n⚠ {w}"
                    self.statusBar().showMessage("Ошибка чтения прошивки с платы.")
                    QMessageBox.critical(self, tr("title_mcu_read_error"), err)
            except Exception as exc:
                QMessageBox.critical(self, tr("title_dump_save_error"), str(exc))
            finally:
                for tp in (tmp_path, tmp_eeprom):
                    if tp is not None:
                        try:
                            tp.unlink(missing_ok=True)
                        except OSError:
                            pass

        elif w_type == "flash_mcu":
            f_res = res.get("flash") or {}
            fname = str(res.get("firmware_name") or "firmware")
            mcu = str(res.get("mcu_type") or self.current_mcu)
            if f_res.get("success"):
                ver_txt = "и верифицирована" if f_res.get("verified") else "(без верификации)"
                lines = [
                    f"Прошивка «{fname}» успешно записана {ver_txt} в {mcu}!",
                    f"Записано байт: {f_res.get('bytes_written', 0)} · порт: {f_res.get('resolved_port')}",
                ]
                for w in f_res.get("warnings") or []:
                    lines.append(f"⚠ {w}")
                self.statusBar().showMessage(f"Прошивка {fname} записана в {mcu}.")
                QMessageBox.information(self, "Flash OK", "\n\n".join(lines))
            else:
                self.statusBar().showMessage("Ошибка записи прошивки во Flash.")
                QMessageBox.critical(self, tr("title_mcu_flash_error"), str(f_res.get("error", "Неизвестная ошибка.")))

        elif w_type == "ai_reconstruct":
            annotated = res.get("annotated_functions") or []
            if annotated and self.current_project_dir:
                try:
                    self.pm.save_ai_annotations(annotated)
                except Exception:
                    pass
                try:
                    self.analysis_db.import_orchestrator_annotations(annotated)
                    self._persist_analysis_db()
                    self._refresh_analysis_views()
                except Exception:
                    pass

            all_bugs = []
            for f in annotated:
                analysis = f.get("analysis", {})
                if isinstance(analysis, dict):
                    all_bugs.extend(analysis.get("vulnerabilities_and_bugs") or [])
            if all_bugs:
                self.ai_dock.set_bugs(all_bugs)

            cpp_res = res.get("reconstructed_cpp") or {}
            notes_parts = []
            if isinstance(cpp_res, dict) and cpp_res.get("reconstruction_notes"):
                notes_parts.append(str(cpp_res["reconstruction_notes"]))
            summary_txt = res.get("annotations_summary") or ""
            if summary_txt:
                notes_parts.append("=== Аннотации функций и переменных ===\n" + summary_txt)
            if notes_parts:
                self.ai_dock.set_notes("\n\n".join(notes_parts))

            if res.get("success"):
                c_code = cpp_res.get("c_code", "") if isinstance(cpp_res, dict) else ""
                done_message = "AI Реконструкция завершена!"
                if c_code:
                    backup_note = self._backup_cpp_before_replace(c_code)
                    if backup_note is None:
                        self.statusBar().showMessage(
                            "AI-код не применён: не удалось сохранить резервную копию текущего C++."
                        )
                        return
                    if backup_note:
                        done_message += f" Прежний код: {backup_note}."
                    _main_editor = self._main_cpp_editor()
                    if _main_editor is not None:
                        _main_editor.setPlainText(c_code)
                    self.ensure_main_page("arduino")
                    if self.current_project_dir:
                        try:
                            self.pm.save_reconstructed_cpp(c_code)
                        except (OSError, RuntimeError) as exc:
                            done_message += f" Не удалось сохранить reconstructed.cpp: {exc}"
                    self._request_pin_list(note=done_message, save=True)
                self._auto_commit("AI C++ reconstruction")
                self.statusBar().showMessage(done_message)
            else:
                err = str(res.get("error", "Ошибка AI-реконструкции."))
                self.statusBar().showMessage(f"Ошибка AI: {err}")
                QMessageBox.warning(self, tr("title_ai_reconstruct_error"), err)

        elif w_type == "static_analyze":
            report = res.get("report")
            db_dict = res.get("db_dict")
            if isinstance(db_dict, dict):
                self.analysis_db = AnalysisDB.from_dict(db_dict)
                self._persist_analysis_db()
            if not self.chk_overlay.isChecked():
                self.chk_overlay.blockSignals(True)
                self.chk_overlay.setChecked(True)
                self.chk_overlay.blockSignals(False)
                self._raw_asm_cache = self.asm_editor.toPlainText()
                self._overlay_enabled = True
                self.asm_editor.setReadOnly(True)
                self.cmb_verbosity.setEnabled(True)
                self.chk_substitute.setEnabled(True)
                self.chk_hide_auto.setEnabled(True)
            self._refresh_analysis_views()
            if report is not None:
                self.ai_dock.set_notes(report.format_summary())
                self.ai_dock.tabs.setCurrentIndex(0)
                if report.cancelled:
                    self.statusBar().showMessage("Статический автоанализ отменён пользователем.")
                else:
                    extras = []
                    if report.signatures_matched:
                        extras.append(f"сиг={report.signatures_matched}")
                    if report.prototypes_inferred:
                        extras.append(f"прото={report.prototypes_inferred}")
                    if report.switches_found:
                        extras.append(f"switch={report.switches_found}")
                    if report.structs_found:
                        extras.append(f"struct={report.structs_found}")
                    if report.progmem_tables_found:
                        extras.append(f"PROGMEM={report.progmem_tables_found}")
                    extra_s = f", {', '.join(extras)}" if extras else ""
                    self.statusBar().showMessage(
                        f"Автоанализ завершён за {report.elapsed_s:.2f} с: "
                        f"SFR={report.sfr_hits}, ф-ций={report.functions_renamed}"
                        f"{extra_s}, Xrefs={report.xrefs_total}, находок={report.findings_added}."
                    )
                    self._auto_commit("Static auto-analysis [auto]")

        elif w_type == "extract_signatures":
            from core.analysis.signatures import SignatureDatabase

            target = res.get("path") or ""
            loaded_msg = ""
            try:
                if target and Path(target).is_file():
                    self._signature_db = SignatureDatabase.from_json_file(
                        target, include_builtin=True)
                    loaded_msg = (
                        f"База перезагружена: {len(self._signature_db.rules)} правил "
                        "(включая встроенные) — будут применены при следующем "
                        "Автоанализе/реконструкции."
                    )
            except Exception as exc:
                loaded_msg = f"Файл базы записан, но перезагрузить его не удалось: {exc}"
            skipped = res.get("skipped") or []
            skip_text = ""
            if skipped:
                lines = [
                    f"{s.get('name', '?')}: {s.get('reason', '')}"
                    for s in skipped[:15]
                ]
                skip_text = "\nПропущено:\n" + "\n".join(lines)
            names = res.get("rule_names") or []
            names_text = ("\nПравила: " + ", ".join(names[:30])) if names else ""
            summary = (
                f"Источник: {res.get('source', '')}\n"
                f"Рассмотрено функций: {res.get('considered', 0)}\n"
                f"Извлечено правил: {res.get('rules_count', 0)}; добавлено новых: "
                f"{res.get('added', 0)}; уже было в базе: {res.get('unchanged', 0)}; "
                f"всего в файле: {res.get('total', 0)}.\n"
                f"Файл пользовательской базы: {target}\n{loaded_msg}{names_text}{skip_text}"
            )
            self.statusBar().showMessage(
                f"Сигнатуры извлечены: добавлено {res.get('added', 0)}, "
                f"всего в базе {res.get('total', 0)}.")
            QMessageBox.information(self, tr("msg_signatures_extracted"), summary)

        elif w_type == "signature_corpus":
            from core.analysis.signatures import SignatureDatabase

            target = res.get("path") or ""
            loaded_msg = ""
            try:
                if target and Path(target).is_file():
                    self._signature_db = SignatureDatabase.from_json_file(
                        target, include_builtin=True)
                    loaded_msg = (
                        f"База перезагружена: {len(self._signature_db.rules)} правил "
                        "(включая встроенные).")
            except Exception as exc:
                loaded_msg = f"Файл базы записан, но перезагрузить его не удалось: {exc}"
            missing = res.get("missing_targets") or []
            failed = [p for p in (res.get("per_sketch") or []) if not p.get("compiled")]
            notes = ""
            if missing:
                notes += "\nЦели без символа в ELF (макросы/inline): " + ", ".join(missing[:30])
            if failed:
                notes += "\nНе собралось скетчей: " + ", ".join(
                    f"{p.get('id')} ({p.get('error', '')})" for p in failed[:10])
            if res.get("cancelled"):
                notes += "\nСборка прервана пользователем — выученное сохранено частями."
            summary = (
                f"Скетчей из каталога: {res.get('entries_total', 0)}; "
                f"скомпилировано: {res.get('compiled', 0)}.\n"
                f"Извлечено правил: {res.get('rules_count', 0)} "
                f"(имён: {len(res.get('rule_names') or [])}); добавлено новых: "
                f"{res.get('added', 0)}; уже было: {res.get('unchanged', 0)}; "
                f"всего в базе: {res.get('total', 0)}.\n"
                f"Файл базы: {target}\n{loaded_msg}{notes}"
            )
            self.statusBar().showMessage(
                f"Корпус сигнатур: собрано {res.get('compiled', 0)}/"
                f"{res.get('entries_total', 0)}, добавлено правил {res.get('added', 0)}.")
            QMessageBox.information(self, tr("msg_signature_corpus_done"), summary)

        elif w_type == "check_syntax":
            _variant = str(res.get("variant") or "cpp")
            self._apply_variant_diagnostics(_variant, res.get("diagnostics") or [])
            if res.get("success"):
                warns = [d for d in (res.get("diagnostics") or []) if d.get("severity") == "warning"]
                extra = f" (предупреждений: {len(warns)})" if warns else ""
                self.statusBar().showMessage(f"✓ Синтаксис C++ корректен{extra}.")
                if warns:
                    msg = "\n".join(f"Строка {d['line']}: {d['message']}" for d in warns[:20])
                    QMessageBox.information(self, tr("title_syntax_check_ok"), tr("msg_syntax_ok_details").format(extra, msg))
            else:
                diags = res.get("diagnostics") or []
                first_err = next((d for d in diags if d.get("severity") == "error" and d.get("line", 0) > 0), None)
                _editor = self._variant_editor(_variant)
                if first_err and _editor is not None:
                    _tab = self._VARIANT_TABS.get(_variant)
                    if _tab:
                        self.ensure_main_page(_tab)
                    _editor.goto_line(int(first_err["line"]))
                err_txt = str(res.get("error") or "Ошибки синтаксиса")
                self.statusBar().showMessage("✗ Найдены ошибки синтаксиса C++.")
                QMessageBox.warning(self, tr("title_cpp_syntax_errors"), err_txt[:3000])

        elif w_type == "build_all_variants":
            self._last_build_report = res
            for _v in res.get("variants", []) or []:
                self._apply_variant_diagnostics(
                    str(_v.get("name") or ""), _v.get("diagnostics") or [])
            _summary = res.get("summary") or {}
            self.statusBar().showMessage(
                f"Сборка вариантов: OK {_summary.get('ok', 0)}/{_summary.get('total', 0)}")
            self._refresh_project_files_if_any()
            self._show_build_all_dialog(res)

        elif w_type == "run_variant":
            self._last_run_result = res
            from core.cpp_compiler import parse_gcc_diagnostics

            self._apply_variant_diagnostics(
                str(res.get("variant") or ""),
                parse_gcc_diagnostics(str(res.get("stderr") or "")))
            self.statusBar().showMessage(
                f"Хост-запуск: {'таймаут' if res.get('timed_out') else res.get('exit_code')} "
                f"({res.get('wall_s')} с)")
            self._show_run_dialog(res)

        elif w_type == "install_libraries":
            _names = ", ".join(str(n) for n in (res.get("libraries") or []))
            _tail = "\n".join(
                part for part in (str(res.get("stdout") or "").strip(),
                                  str(res.get("stderr") or "").strip()) if part)
            if res.get("success"):
                self.statusBar().showMessage(tr("dep_install_done").format(names=_names))
                QMessageBox.information(
                    self, tr("btn_dependencies"),
                    tr("dep_install_done").format(names=_names)
                    + (f"\n\n{_tail[-3000:]}" if _tail else ""))
            else:
                self.statusBar().showMessage(tr("dep_install_failed"))
                QMessageBox.critical(
                    self, tr("btn_dependencies"),
                    f"{res.get('error') or tr('dep_install_failed')}"
                    + (f"\n\n{_tail[-3000:]}" if _tail else ""))
            self._refresh_project_files_if_any()

        elif w_type == "profile_execution":
            self._last_execution_profile = res
            self._show_profiler_dialog(res)

        elif w_type == "pin_usage":
            self._apply_pin_list(res, note=str(data.get("note") or ""), save=bool(data.get("save")))

        elif w_type == "rizin_import":
            if res.get("success"):
                rep = apply_rizin_analysis(self.analysis_db, res, layer="imported")
                self._refresh_analysis_views()
                self._persist_analysis_db()
                if data.get("include_decompile"):
                    bundle = build_decompiled_bundle(res, db=self.analysis_db)
                    if bundle.strip():
                        # Сторонняя декомпиляция — собственный вариант pseudo-C
                        # (кандидат B): живёт в представлении pseudo_c, а не в
                        # native/sketch; эквивалентность не заявлена.
                        _main_editor = (getattr(self, "pseudo_c_editor", None)
                                        or self._main_cpp_editor())
                        if _main_editor is not None:
                            existing = _main_editor.toPlainText()
                            if not existing.strip():
                                _main_editor.setPlainText(bundle)
                            else:
                                _main_editor.setPlainText(existing.rstrip() + "\n\n" + bundle)
                        self.ensure_main_page("pseudo_c")
                self.statusBar().showMessage(
                    f"Rizin импортирован: ф-ций {rep.functions_registered}, имён {rep.functions_renamed}, "
                    f"переменных {rep.vars_added}, xrefs {rep.xrefs_added}."
                )
                QMessageBox.information(self, tr("title_rizin_import"), rep.format_summary())
            else:
                QMessageBox.warning(self, "Rizin", str(res.get("error") or "Ошибка анализа Rizin."))

        elif w_type == "rizin_decompile":
            if res.get("success"):
                code = str(res.get("code") or "").strip()
                if code:
                    header = f"\n// === Декомпиляция Rizin + rz-ghidra @ {res.get('address_hex')} ===\n"
                    _main_editor = (getattr(self, "pseudo_c_editor", None)
                                    or self._main_cpp_editor())
                    if _main_editor is not None:
                        existing = _main_editor.toPlainText()
                        _main_editor.setPlainText((existing.rstrip() + "\n" + header + code + "\n") if existing.strip() else (header + code + "\n"))
                    self.ensure_main_page("pseudo_c")
                    self.statusBar().showMessage(f"Декомпиляция {res.get('address_hex')} добавлена в pseudo-C (кандидат B стороннего инструмента).")
                else:
                    QMessageBox.information(self, tr("title_decompilation"), tr("msg_rzghidra_empty"))
            else:
                QMessageBox.warning(self, "Rizin / rz-ghidra", str(res.get("error") or "Ошибка декомпиляции."))

        elif w_type == "simulide_inventory":
            report = res["inventory"]
            pins = report["mcu_pins"]
            summary = (
                "Схема: " + report["path"] + "\n"
                + "Версия/параметры симуляции: "
                + json.dumps(report["circuit"], ensure_ascii=False) + "\n"
                + "Компоненты: " + json.dumps(report["component_counts"], ensure_ascii=False) + "\n"
                + "MCU и конфигурация: " + json.dumps(report["mcus"], ensure_ascii=False, indent=2)
                + "\nПодключённые контакты MCU (только явные соединения):\n"
                + json.dumps(pins, ensure_ascii=False, indent=2)
                + "\nПодсказки по наблюдению (по соединениям схемы):\n"
                + json.dumps(report["observation_hints"], ensure_ascii=False, indent=2)
                + "\n\nЭто инвентаризация файла, не значения сигналов во время симуляции."
                + ("\nПолный отчёт: " + res["report_path"] if res["report_path"] else ""))
            QInputDialog.getMultiLineText(self, "Конфигурация схемы SimulIDE", "Данные из файла схемы:",
                                         summary[:30000])

        elif w_type == "simulide_compare":
            runs = res.get("runs", [])
            self.statusBar().showMessage("Схемы SimulIDE подготовлены; сравнение вручную.")
            QMessageBox.information(
                self, tr("title_simulide_manual_compare"),
                "Созданы копии одной схемы с разными HEX:\n" +
                "\n".join(f"{r['circuit']}  →  {r['firmware']}" for r in runs) +
                "\n\nСравнение содержимого Flash (не поведения): "
                + json.dumps(res.get("flash_equal", {}), ensure_ascii=False)
                + f"\nПротокол подготовки: {res['manifest']}"
                + "\n\nОткройте каждую схему в SimulIDE, нажмите Play, сравните нужные контакты "
                "при одинаковой частоте, EEPROM, входах и времени симуляции. "
                "SR2 не предоставляет интерфейс удалённого чтения I/O: совпадение не подтверждено."
                + ("\n\n" + res["clock_warning"] if res.get("clock_warning") else "")
                + "".join("\n" + w for r in runs for w in r.get("warnings", [])))

        elif w_type == "simulide_auto_verify":
            report = res["report"]
            terminal_evidence = (f"\nРасписание после наблюдаемого маркера: {res['scenario_path']}"
                                 f"\nBaseline и граница ввода (не общая готовность): {res['readiness_path']}"
                                 f"\nПовторная проверка маркера и RXEN0 в финальном прогоне: "
                                 f"{res['final_startup_path']}"
                                 if res.get('terminal_draft') else '')
            if report.get('serial_timing'):
                timing = report['serial_timing']
                terminal_evidence += (f"\nUART TX: {timing['outside_tolerance_count']} байт вне допуска; "
                                      f"максимальная разница {timing['max_delta_ps']} пс "
                                      f"(допуск {timing['tolerance_ps']} пс)"
                                      if timing['matched'] is not None else
                                      "\nUART TX: байты различаются, времена по индексам не сопоставляются")
            post_input = report.get('serial_post_boundary_timing')
            if post_input:
                terminal_evidence += (f"\nПосле первого ввода: {post_input['outside_tolerance_count']} из "
                                      f"{post_input['compared_bytes']} пар вне допуска "
                                      f"(доп. диагностика, полный UART уже оценён)"
                                      if post_input['available'] else
                                      "\nПосле первого ввода нет сопоставимых UART TX-байтов")
            if report["mismatch_count"]:
                title = f"SimulIDE I/O: различия ({report['mismatch_count']})"
                QMessageBox.warning(self, title,
                    json.dumps(report["mismatches"][:12], ensure_ascii=False, indent=2)
                    + f"\n\nОтчёт: {res['report_path']}" + terminal_evidence)
            elif report["inconclusive"]:
                title = "SimulIDE I/O: неопределённо"
                QMessageBox.warning(self, title, "Недостаточно наблюдений/есть неопределённые каналы.\n"
                                    + f"Отчёт: {res['report_path']}" + terminal_evidence)
            else:
                title = "SimulIDE I/O: выбранные наблюдения совпали"
                observations = ("выбранные цифровые каналы и UART-ответы"
                                if "serial_matched" in report else "выбранные цифровые каналы")
                QMessageBox.information(self, title,
                    f"Два изолированных запуска выполнили один сценарий; совпали {observations}. "
                    "Это не доказательство полной эквивалентности.\n"
                    + f"Отчёт: {res['report_path']}" + terminal_evidence)
            self.statusBar().showMessage(title)

        elif w_type == "simulide_sketch_verify":
            verdict = str(res.get("verdict") or "NOT_VERIFIED")
            report_path = str(res.get("report_path") or "")
            detail = str(res.get("detail") or "")
            if verdict == "PASS":
                title = "SimulIDE: скетч — выбранные наблюдения совпали"
                QMessageBox.information(
                    self, title,
                    detail + "\n\nЭто совпадение выбранных каналов/UART на одной схеме "
                    "и сценарии, а не доказательство полной эквивалентности."
                    f"\n\nОтчёт: {report_path}")
            elif verdict == "FAIL":
                title = "SimulIDE: скетч — различия наблюдений"
                QMessageBox.warning(
                    self, title,
                    detail + f"\n\nОтчёт пары: {res.get('pair_report_path', '')}"
                    f"\nОтчёт мастера: {report_path}")
            else:
                title = "SimulIDE: скетч — не проверено (NOT_VERIFIED)"
                QMessageBox.warning(
                    self, title,
                    detail + f"\n\nОтчёт: {report_path}")
            self.statusBar().showMessage(f"Проверка скетча в SimulIDE: {verdict}")

        elif w_type == "simulide_vcd_compare":
            report = res["report"]
            mismatches = report["mismatches"]
            compared = len(report["signal_map"])
            if mismatches:
                title = "VCD: различия в наблюдаемых каналах"
                details = json.dumps(mismatches[:12], ensure_ascii=False, indent=2)
                if len(mismatches) > 12:
                    details += f"\n…ещё {len(mismatches) - 12} различий в отчёте."
                QMessageBox.warning(self, title, details + f"\n\nОтчёт: {res['path']}")
            elif report["inconclusive"]:
                title = "VCD: недостаточно данных"
                QMessageBox.warning(
                    self, title,
                    tr("msg_channels_matched_none").format(compared, res['path']))
            else:
                title = "VCD: наблюдаемые фронты совпали"
                QMessageBox.information(
                    self, title, tr("msg_channels_matched_series").format(compared, res['path']))
            self.statusBar().showMessage(title)

        elif w_type == "simulide_traces":
            report = res["report"]
            mismatches = report["mismatches"]
            if mismatches:
                title = "Трассы различаются"
                details = json.dumps(mismatches[:12], ensure_ascii=False, indent=2)
                if len(mismatches) > 12:
                    details += f"\n…ещё {len(mismatches) - 12} расхождений в отчёте."
                QMessageBox.warning(self, title, details + f"\n\nОтчёт: {res['path']}")
            elif report["inconclusive"]:
                title = "Трассы: недостаточно данных"
                QMessageBox.warning(self, title, tr("msg_no_transitions").format(res['path']))
            else:
                title = "Наблюдаемые переходы совпали"
                QMessageBox.information(self, title,
                    tr("msg_single_signal_edges").format(res['path']))
            self.statusBar().showMessage(title)

        elif w_type == "simulide_run":
            run = res["runs"][0]
            self.statusBar().showMessage("Схема передана SimulIDE; запуск симуляции не подтверждён.")
            QMessageBox.information(
                self, "SimulIDE",
                f"Схема: {run['circuit']}\nHEX: {run['firmware']}\nMCU: {run['circ_id']}"
                f"\nЧастота схемы: {run['frequency'] or 'не указана'}"
                "\n\nПроверьте загрузку прошивки в SimulIDE и нажмите Play. "
                "Это не проверка поведения или эквивалентности."
                + f"\nПротокол подготовки: {res['manifest']}"
                + ("\n\n" + res["clock_warning"] if res.get("clock_warning") else "")
                + "".join("\n" + w for w in run.get("warnings", [])))

        elif w_type == "verify_io":
            is_match = bool(res.get("is_io_match", False))
            match_pct = float(res.get("match_percent", 0.0))
            is_mock = bool(res.get("is_mock", False))
            inconclusive = bool(res.get("inconclusive", False))
            reason = str(res.get("reason", ""))

            self.ai_dock.set_v2_status(
                is_match,
                match_pct,
                is_mock=is_mock,
                inconclusive=inconclusive,
                reason=reason,
            )
            try:
                self.pm.update_verification_status(io_behavioral=is_match)
            except Exception:
                pass

            if is_mock:
                self.statusBar().showMessage(tr("msg_v2_unavailable"))
                QMessageBox.warning(self, tr("title_emulator_unavailable"), reason or tr("msg_v2_unavailable"))
            elif is_match:
                self.statusBar().showMessage(tr("msg_v2_ok"))
            else:
                self.statusBar().showMessage(
                    f"I/O Верификация: {match_pct:.1f}% ({reason or 'есть расхождения'})."
                )

        elif w_type == "arduino_evidence":
            text = str(res.get("evidence_text") or "")
            self.statusBar().showMessage(tr("status_arduino_evidence"))
            if text:
                QMessageBox.information(self, tr("tab_arduino"), text)

        elif w_type == "arduino_generate":
            code = str(res.get("ino_code") or "")
            if code:
                self._set_arduino_texts(code, str(res.get("native_code") or ""))
                self._show_arduino_tab()
            self._refresh_project_files()
            problems = res.get("problems") or []
            self.statusBar().showMessage(
                f"{tr('status_arduino_generated')} Статус: {res.get('status', '')}")
            if problems:
                QMessageBox.warning(self, tr("btn_arduino_generate"),
                                    "\n".join(str(p) for p in problems[:5]))

        elif w_type == "arduino_compile":
            self._apply_variant_diagnostics("sketch", res.get("diagnostics") or [])
            if res.get("success"):
                hex_path = res.get("hex_path") or ""
                self._register_built_hex(
                    hex_path, generator="arduino_compile", variant="sketch")
                self._refresh_project_files_if_any()
                self.statusBar().showMessage(f"{tr('status_arduino_compiled')} {hex_path}")
                QMessageBox.information(
                    self, tr("btn_arduino_compile"),
                    f"{tr('status_arduino_compiled')}\n\nHEX: {hex_path}")
            else:
                error = str(res.get("error") or "ошибка сборки")
                self.statusBar().showMessage(f"Сборка Arduino не удалась: {error[:160]}")
                QMessageBox.warning(self, tr("btn_arduino_compile"), error)

        elif w_type == "auto_reconstruct":
            code = str(res.get("ino_code") or "")
            if code:
                self._set_arduino_texts(code)
                self._show_arduino_tab()
            self._refresh_project_files()
            text = str(res.get("text") or "")
            self.statusBar().showMessage(f"Конвейер реконструкции: {res.get('verdict', '')}")
            QMessageBox.information(
                self, tr("menu_auto_reconstruct"),
                (text + f"\nОбщий вердикт: {res.get('verdict', '')}").strip())

    def _on_worker_error(self, err_msg: str):
        logging.getLogger(__name__).error("Worker error: %s", err_msg)
        self.statusBar().showMessage(f"Ошибка: {err_msg}")
        QMessageBox.critical(self, tr("title_execution_error"), err_msg)
