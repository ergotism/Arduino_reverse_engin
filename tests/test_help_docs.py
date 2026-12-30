"""Справка приложения: каталог docs/, рендер Markdown и вкладки HelpDialog."""
from __future__ import annotations

import os
from pathlib import Path

import pytest

from core.docs_viewer import (
    find_docs_dir,
    list_manual_documents,
    render_markdown_html,
)


def test_list_manual_documents_manual_first():
    docs = list_manual_documents()
    assert docs, "каталог docs/ должен находиться в репозитории"
    names = [path.name for _title, path in docs]
    assert names[0] == "MANUAL.md"
    assert "MODULE_REFERENCE.md" in names
    assert "POLICY.md" in names  # действующая политика — в справке приложения
    # Заголовок вкладки — из первого `# …` документа.
    assert "MCU" in docs[0][0]
    assert all(path.is_file() for _t, path in docs)


@pytest.mark.parametrize("env_value", ["custom"])
def test_find_docs_dir_env_override(tmp_path, monkeypatch, env_value):
    custom = tmp_path / "mydocs"
    custom.mkdir()
    (custom / "MANUAL.md").write_text("# Своё руководство\n", encoding="utf-8")
    monkeypatch.setenv("MCU_IDE_DOCS_DIR", str(custom))
    assert find_docs_dir() == custom
    docs = list_manual_documents()
    assert [p.name for _t, p in docs] == ["MANUAL.md"]
    assert docs[0][0] == "Своё руководство"


def test_render_markdown_html_subset():
    md = (
        "# Заголовок `код`\n"
        "Абзац с **жирным**, *курсивом* и [ссылкой](MODULE_REFERENCE.md). "
        "<script>alert(1)</script>\n\n"
        "- один\n- два\n\n"
        "1. первый\n2. второй\n\n"
        "```bash\necho <hi>\n```\n\n"
        "| A | B |\n|---|---|\n| 1 | 2 |\n\n"
        "> цитата\n---\nконец"
    )
    rendered = render_markdown_html(md)
    assert "<h1>Заголовок <code>код</code></h1>" in rendered
    assert "<b>жирным</b>" in rendered
    assert "<i>курсивом</i>" in rendered
    assert '<a href="MODULE_REFERENCE.md">ссылкой</a>' in rendered
    assert "<script>" not in rendered  # экранирован
    assert "&lt;script&gt;" in rendered
    assert "<li>один</li>" in rendered
    assert "<ol>" in rendered and "<li>первый</li>" in rendered
    assert "<pre>" in rendered and "&lt;hi&gt;" in rendered
    assert "<th>A</th>" in rendered and "<td>2</td>" in rendered
    assert "<blockquote>" in rendered
    assert "<hr/>" in rendered


def test_render_real_manual_and_reference():
    docs = {path.name: path for _t, path in list_manual_documents()}
    manual_html = render_markdown_html(
        docs["MANUAL.md"].read_text(encoding="utf-8"))
    assert "<h2>" in manual_html
    assert "MCU Reconstruction IDE" in manual_html
    ref_html = render_markdown_html(
        docs["MODULE_REFERENCE.md"].read_text(encoding="utf-8"))
    assert "<code>" in ref_html
    assert "core.address_map" in ref_html or "address_map" in ref_html


@pytest.mark.skipif(os.environ.get("MCU_IDE_NO_QT"), reason="Qt отключён окружением")
def test_help_dialog_tabs_and_lazy_reference(tmp_path, monkeypatch):
    os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
    try:
        from PySide6.QtWidgets import QApplication
        from gui.widgets.help_dialog import HelpDialog
    except ImportError as exc:  # libGL и т.п.
        pytest.skip(f"Qt недоступен: {exc}")
    QApplication.instance() or QApplication([])

    monkeypatch.setenv("MCU_IDE_DOCS_DIR", str(Path("docs").resolve()))
    dlg = HelpDialog(initial_doc="MODULE_REFERENCE.md")
    try:
        labels = [dlg.tabs.tabText(i) for i in range(dlg.tabs.count())]
        assert any("Руководство" in label for label in labels)
        assert any("Справочник" in label for label in labels)
        # Диалог открылся сразу на справочнике (лернивая загрузка сработала).
        assert "MODULE_REFERENCE" in (
            dlg.current_browser().property("doc_path") or "")
        text = dlg.current_browser().toPlainText()
        assert "address_map" in text
        # Переход на руководство регегулирует его вкладку.
        dlg.tabs.setCurrentIndex(0)
        dlg._ensure_loaded()
        assert "MCU Reconstruction IDE" in dlg.current_browser().toPlainText()
        # Поиск по вкладке не падает.
        dlg.search_edit.setText("верификац")
        dlg._find_in_current()
    finally:
        dlg.close()
        dlg.deleteLater()


@pytest.mark.skipif(os.environ.get("MCU_IDE_NO_QT"), reason="Qt отключён окружением")
def test_help_dialog_has_docs_overview_minimap():
    """У вкладок справки есть мини-карта документа (DocsOverview):
    длинный справочник прокручивается прыжком по карте."""
    os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
    try:
        from PySide6.QtWidgets import QApplication
        from gui.widgets.docs_overview import DocsOverview
        from gui.widgets.help_dialog import HelpDialog
    except ImportError as exc:  # libGL и т.п.
        pytest.skip(f"Qt недоступен: {exc}")
    QApplication.instance() or QApplication([])

    dlg = HelpDialog(initial_doc="MODULE_REFERENCE.md")
    try:
        dlg.show()
        QApplication.processEvents()
        browser = dlg.current_browser()
        assert browser is not None
        overviews = dlg.findChildren(DocsOverview)
        assert overviews  # мини-карты созданы у вкладок
        overview = next(o for o in overviews if o.browser is browser)
        # Документ действительно длинный — карта осмысленна
        assert browser.document().size().height() > dlg.height()
        # Прыжок по карте прокручивает браузер к нужной доле документа
        scrollbar = browser.verticalScrollBar()
        scrollbar.setValue(0)
        overview._jump(overview.height() * 0.75)
        assert scrollbar.value() > 0
        # Отрисовка карты не падает
        overview.resize(overview.width(), 300)
        overview.repaint()
        QApplication.processEvents()
    finally:
        dlg.close()
        dlg.deleteLater()
