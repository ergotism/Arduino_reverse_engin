# gui/widgets/help_dialog.py
"""Диалог справки: руководство и вся документация из docs/ по вкладкам.

Первая вкладка — MANUAL.md («Руководство пользователя»), вторая — краткая
встроенная справка (HELP_HTML), далее — остальные документы каталога docs/
(MODULE_REFERENCE.md и пр.). Документы рендерятся лениво при первом открытии
вкладки (MODULE_REFERENCE.md велик), ссылки .md внутри текста переключают
вкладки, http(s) уходят во внешний браузер. Справа от текста каждого
документа — мини-карта (DocsOverview, аналог карты кода редактора):
длинные документы по ней листаются щелчком/перетаскиванием.
"""
from pathlib import Path
from typing import Optional

from PySide6.QtCore import QUrl
from PySide6.QtGui import QDesktopServices
from PySide6.QtWidgets import (
    QDialog,
    QHBoxLayout,
    QLineEdit,
    QPushButton,
    QTabWidget,
    QTextBrowser,
    QVBoxLayout,
    QWidget,
)

from core.docs_viewer import find_docs_dir, list_manual_documents, render_markdown_html
from core.i18n import tr
from gui.widgets.docs_overview import DocsOverview


HELP_HTML = """
<h2>Руководство пользователя MCU Reconstruction IDE</h2>
<p>Комплекс для реверс-инжиниринга прошивок микроконтроллеров с верификацией на двух уровнях.</p>

<h3>Пошаговый алгоритм работы:</h3>
<ol>
  <li><b>Создание или открытие проекта:</b> Нажмите <code>Новый проект</code> (или <code>Открыть проект</code>). Запуск IDE выполняется через <code>python main.py</code>.</li>
  <li><b>Импорт прошивки:</b> Нажмите <code>Открыть .HEX / .BIN</code> или <code>Считать с платы</code> (через <code>avrdude</code>). Оригинал сохраняется в <code>backup/</code> с флагом <i>Read-Only</i> и контрольной суммой <i>SHA-256</i>.</li>
  <li><b>Дизассемблирование и Верификация #1:</b> Нажмите <code>Дизассемблировать (Бит-в-бит)</code>. Создаётся пересобираемый листинг GNU ASM (включая многосегментные Intel HEX) и выполняется побитовая сверка. После правок ASM нажмите <code>Пересобрать ASM</code>.</li>
  <li><b>AI-Реконструкция:</b> Нажмите <code>Запустить AI-реконструкцию</code>. Внутренний AI-агент анализирует функции снизу вверх, предлагает имена, переменные, предупреждения о багах и синтезирует C/C++ код. Результаты сохраняются в <code>disasm/ai_annotations.json</code> и <code>reconstructed_src/reconstructed.cpp</code>.</li>
  <li><b>Отдельный I/O-кандидат из IR:</b> На вкладке <code>IR-скелет</code> нажмите <code>C++ для I/O…</code>. В редактор попадёт компилируемый C++ с именами распознанных аппаратных регистров, обзором статических I/O-обращений по функциям и структурированными циклами только при однозначном CFG. При открытом проекте прежний C++ сохраняется в резервную копию перед заменой. Это не восстановление исходного скетча и не доказательство сохранения времени.</li>
  <li><b>Компиляция C++:</b> Нажмите <code>Скомпилировать C++</code> (выполняется в фоне через <code>avr-g++</code> / <code>avr-gcc</code> с базовой проверкой директив <code>#include</code> / <code>.incbin</code>).</li>
  <li><b>Сравнение I/O:</b> Выберите схему и сценарий, затем запустите <code>Автотест I/O (управляемая SimulIDE)…</code> для исходного и отдельно собранного HEX. Подайте пользовательские команды через терминал после подтверждённого старта, проверьте RX, UART и VCD. Совпадение текста или успешная компиляция сами по себе не доказывают совпадение выходов и тайминга; ранний вход до включения UART — отдельная диагностика.</li>
</ol>

<hr>
<h2>Подключение локальных и облачных моделей</h2>
<ul>
  <li><b>Приватность:</b> В <code>Настройки → AI &amp; LLM</code> доступен флаг <b>Только локально</b>, жёстко блокирующий отправку данных на внешние URL.</li>
  <li><b>Ollama:</b> выберите провайдер <code>ollama</code>, укажите имя модели (например, <code>qwen2.5-coder</code> — префикс <code>ollama/</code> добавляется автоматически) и адрес <code>http://localhost:11434</code>.</li>
  <li><b>Пути к утилитам:</b> в <code>Настройки → Тулчейн</code> можно задать каталог AVR binutils/GCC, а также прямые пути к <code>avrdude</code> и <code>simavr</code>.</li>
</ul>

<hr>
<h2>Внутренний AI-агент и слои аннотаций</h2>
<ul>
  <li><b>База анализа:</b> хранится в <code>disasm/analysis_db.json</code> (атомарное сохранение, отделена от оригинала в <code>backup/</code>).</li>
  <li><b>Приоритет слоёв:</b> <code>user &gt; imported &gt; ai</code>. Внутренний AI-агент (вкладка <b>AI-Агент</b>) пишет строго в слой <code>ai</code> и не перезаписывает ваши правки. Подтвердить предложение агента в <code>user</code> можно на вкладке <b>Символы</b>.</li>
  <li><b>Undo / Redo:</b> каждый запуск агента объединяется в одну транзакцию и откатывается одним нажатием (<code>Правка → Отменить правку анализа</code>, <code>Ctrl+Alt+Z</code> / <code>Ctrl+Alt+Y</code>).</li>
  <li><b>Режим «Только чтение»:</b> скрывает и блокирует все изменяющие инструменты агента.</li>
  <li><b>Чекбокс «Аннотации»:</b> накладывает комментарии и переименования поверх ASM без изменения исходного <code>firmware.asm</code>.</li>
</ul>

<hr>
<h2>Поддержка нескольких архитектур МК и ЭБУ</h2>
<ul>
  <li>В панели инструментов выберите профиль: AVR (<code>atmega328p</code>, <code>atmega2560</code>, <code>attiny85</code>), ARM Cortex-M (<code>stm32f103c8</code>, <code>stm32f407vg</code>), RISC-V (<code>esp32c3</code>), ЭБУ TriCore (<code>tc1796_ecu</code>) и PowerPC (<code>mpc5554_ecu</code>).</li>
  <li><b>Бэкенды:</b> <code>AVRBackend</code> (полный round-trip бит-в-бит), <code>GenericObjdumpBackend</code>, <code>CapstoneBackend</code> (опционально: <code>pip install capstone</code>), <code>RizinBackend</code> и <code>GhidraHeadlessBackend</code>. Пути настраиваются в <code>Настройки → Тулчейн и железо</code>.</li>
</ul>

<hr>
<h2>Расширение архитектуры</h2>
<ul>
  <li>Добавьте профиль МК в <code>core/mcu_profiles.py</code>.</li>
  <li>Реализуйте бэкенд в <code>core/backends/</code>, унаследовав от <code>BaseBackend</code> (<code>check_tools</code>, <code>disassemble</code>, <code>assemble</code>, <code>round_trip_verify</code>).</li>
</ul>
"""


def _tab_label(title: str) -> str:
    title = " ".join(title.split())
    return title if len(title) <= 45 else title[:44] + "…"


class HelpDialog(QDialog):
    def __init__(self, parent=None, initial_doc: Optional[str] = None):
        """initial_doc — имя файла из docs/ (например, MODULE_REFERENCE.md),
        вкладку которого открыть сразу; по умолчанию — руководство (MANUAL.md)."""
        super().__init__(parent)
        self.setWindowTitle(tr("menu_help"))
        self.resize(920, 660)

        lay = QVBoxLayout(self)
        self.tabs = QTabWidget(self)
        lay.addWidget(self.tabs)

        self._docs_dir = find_docs_dir()
        documents = list_manual_documents(self._docs_dir) if self._docs_dir else []

        # Вкладки документов: браузер создаётся сразу, HTML — лениво.
        # Страница вкладки = браузер + мини-карта документа справа.
        for title, path in documents:
            browser = QTextBrowser()
            browser.setOpenLinks(False)
            browser.anchorClicked.connect(self._on_anchor_clicked)
            browser.setProperty("doc_path", str(path))
            browser.setProperty("loaded", False)
            page = self._make_doc_page(browser)
            page.setProperty("doc_path", str(path))
            self.tabs.addTab(page, _tab_label(title))

        # Краткая встроенная справка — сразу после руководства.
        brief = QTextBrowser()
        brief.setOpenLinks(False)
        brief.anchorClicked.connect(self._on_anchor_clicked)
        brief.setProperty("doc_path", "")
        brief.setProperty("loaded", True)
        brief.setHtml(HELP_HTML)
        brief_page = self._make_doc_page(brief)
        brief_page.setProperty("doc_path", "")
        brief_index = 1 if documents else 0
        self.tabs.insertTab(brief_index, brief_page, tr("help_tab_brief"))

        if not documents:
            note = QTextBrowser()
            note.setOpenLinks(False)
            note.setProperty("doc_path", "")
            note.setProperty("loaded", True)
            note.setHtml("<p>%s</p>" % tr("help_no_docs"))
            note_page = self._make_doc_page(note)
            note_page.setProperty("doc_path", "")
            self.tabs.addTab(note_page, tr("help_no_docs_tab"))

        # Поиск по текущей вкладке + кнопка папки docs.
        row = QHBoxLayout()
        self.search_edit = QLineEdit(self)
        self.search_edit.setPlaceholderText(tr("help_search_ph"))
        self.search_edit.returnPressed.connect(self._find_in_current)
        btn_find = QPushButton(tr("help_find"), self)
        btn_find.clicked.connect(self._find_in_current)
        btn_folder = QPushButton(tr("help_open_folder"), self)
        btn_folder.setEnabled(self._docs_dir is not None)
        btn_folder.clicked.connect(self._open_docs_folder)
        row.addWidget(self.search_edit)
        row.addWidget(btn_find)
        row.addWidget(btn_folder)
        lay.addLayout(row)

        self.tabs.currentChanged.connect(lambda _i: self._ensure_loaded())
        target = 0
        if initial_doc:
            wanted = Path(initial_doc).name.lower()
            for idx in range(self.tabs.count()):
                doc = self.tabs.widget(idx).property("doc_path") or ""
                if doc and Path(doc).name.lower() == wanted:
                    target = idx
                    break
        self.tabs.setCurrentIndex(target)
        self._ensure_loaded()

    # -- внутреннее -----------------------------------------------------

    def _make_doc_page(self, browser: QTextBrowser) -> QWidget:
        """Страница вкладки справки: текст документа + мини-карта справа."""
        page = QWidget(self.tabs)
        layout = QHBoxLayout(page)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(0)
        layout.addWidget(browser, 1)
        layout.addWidget(DocsOverview(browser, page))
        return page

    def current_browser(self) -> Optional[QTextBrowser]:
        widget = self.tabs.currentWidget()
        if isinstance(widget, QTextBrowser):
            return widget
        if widget is not None:
            return widget.findChild(QTextBrowser)
        return None

    def _find_in_current(self) -> None:
        browser = self.current_browser()
        needle = self.search_edit.text().strip()
        if browser is not None and needle:
            browser.find(needle)
            browser.setFocus()

    def _open_docs_folder(self) -> None:
        if self._docs_dir is not None:
            QDesktopServices.openUrl(QUrl.fromLocalFile(str(self._docs_dir)))

    def _ensure_loaded(self) -> None:
        browser = self.current_browser()
        if browser is None or browser.property("loaded"):
            return
        doc_path = browser.property("doc_path") or ""
        browser.setProperty("loaded", True)
        if not doc_path:
            return
        try:
            text = Path(doc_path).read_text(encoding="utf-8", errors="replace")
        except OSError as exc:
            browser.setText("%s: %s" % (doc_path, exc))
            return
        browser.setHtml(render_markdown_html(text))

    def _on_anchor_clicked(self, url: QUrl) -> None:
        target = url.toLocalFile() or url.path()
        if target.lower().endswith(".md"):
            name = Path(target).name.lower()
            for idx in range(self.tabs.count()):
                widget = self.tabs.widget(idx)
                doc = widget.property("doc_path") or ""
                if doc and Path(doc).name.lower() == name:
                    self.tabs.setCurrentIndex(idx)
                    self._ensure_loaded()
                    return
            return
        if url.scheme() in ("http", "https"):
            QDesktopServices.openUrl(url)
