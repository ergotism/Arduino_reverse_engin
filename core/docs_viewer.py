# core/docs_viewer.py
"""Поиск документации приложения и рендер Markdown в HTML для справки.

Чистый stdlib-модуль без Qt: диалог справки (`gui/widgets/help_dialog.py`)
берёт список документов из `docs/` через `list_manual_documents()` и рендерит
их `render_markdown_html()` — подписочное подмножество Markdown (заголовки,
списки, код, таблицы, цитаты, ссылки), достаточное для MANUAL.md и
MODULE_REFERENCE.md. Каталог docs ищется: переменная MCU_IDE_DOCS_DIR →
PyInstaller (_MEIPASS) → каталог репозитория относительно этого файла →
каталог исполняемого файла → текущий каталог.
"""
from __future__ import annotations

import html
import os
import re
import sys
from pathlib import Path
from typing import List, Optional, Tuple

# Приоритетные документы: руководство первым, затем автогенерируемый справочник.
_PREFERRED_DOCS = ("MANUAL.md", "MODULE_REFERENCE.md", "ARCHITECTURE.md")


def _candidate_docs_dirs() -> List[Path]:
    dirs: List[Path] = []
    env = os.environ.get("MCU_IDE_DOCS_DIR")
    if env:
        dirs.append(Path(env).expanduser())
    meipass = getattr(sys, "_MEIPASS", None)  # PyInstaller
    if meipass:
        dirs.append(Path(meipass) / "docs")
    dirs.append(Path(__file__).resolve().parent.parent / "docs")
    try:
        dirs.append(Path(sys.executable).resolve().parent / "docs")
    except OSError:
        pass
    dirs.append(Path.cwd() / "docs")
    return dirs


def find_docs_dir() -> Optional[Path]:
    """Каталог с документацией приложения (или None, если не найден)."""
    seen: set[str] = set()
    for cand in _candidate_docs_dirs():
        key = str(cand)
        if key in seen:
            continue
        seen.add(key)
        try:
            if cand.is_dir():
                return cand
        except OSError:
            continue
    return None


def _doc_title(path: Path) -> str:
    """Заголовок документа: первая строка `# …`, иначе имя файла."""
    try:
        with path.open("r", encoding="utf-8", errors="replace") as fh:
            for line in fh:
                stripped = line.strip()
                if stripped.startswith("# "):
                    return stripped[2:].strip() or path.stem
                if stripped:
                    break
    except OSError:
        pass
    return path.stem


def list_manual_documents(docs_dir: Optional[Path] = None) -> List[Tuple[str, Path]]:
    """(название, путь) всех Markdown-документов из docs/.

    Порядок: MANUAL.md, MODULE_REFERENCE.md, ARCHITECTURE.md (если есть),
    далее остальные *.md по имени файла.
    """
    base = docs_dir or find_docs_dir()
    if base is None:
        return []
    try:
        md_files = {p.name: p for p in base.glob("*.md") if p.is_file()}
    except OSError:
        return []
    ordered: List[Path] = []
    for name in _PREFERRED_DOCS:
        if name in md_files:
            ordered.append(md_files.pop(name))
    ordered.extend(md_files[name] for name in sorted(md_files))
    return [(_doc_title(p), p) for p in ordered]


# ---------------------------------------------------------------------------
# Минимальный конвертер Markdown -> HTML (подмножество, stdlib-only)

_HEADING_RE = re.compile(r"^(#{1,6})\s+(.*)$")
_FENCE_RE = re.compile(r"^```")
_UL_RE = re.compile(r"^\s*[-*+]\s+(.*)$")
_OL_RE = re.compile(r"^\s*\d+[.)]\s+(.*)$")
_LINK_RE = re.compile(r"\[([^\]]+)\]\(([^)\s]+)\)")
_BOLD_RE = re.compile(r"\*\*([^*]+)\*\*")
_ITALIC_RE = re.compile(r"(?<!\*)\*([^*\n]+)\*(?!\*)")
_CODE_RE = re.compile(r"`([^`]+)`")
_HR_RE = re.compile(r"^([-*_])(\s*\1){2,}\s*$")


def _inline(text: str) -> str:
    """Инлайн-разметка одного фрагмента: экранирование, код, ссылки, акценты."""
    escaped = html.escape(text, quote=True)
    stashed: List[str] = []

    def _stash(match: re.Match) -> str:
        stashed.append(match.group(1))
        return "\x00%d\x00" % (len(stashed) - 1)

    escaped = _CODE_RE.sub(_stash, escaped)
    escaped = _LINK_RE.sub(r'<a href="\2">\1</a>', escaped)
    escaped = _BOLD_RE.sub(r"<b>\1</b>", escaped)
    escaped = _ITALIC_RE.sub(r"<i>\1</i>", escaped)
    for idx, code in enumerate(stashed):
        escaped = escaped.replace("\x00%d\x00" % idx, "<code>%s</code>" % code)
    return escaped


def _is_table_row(stripped: str) -> bool:
    return stripped.startswith("|") and stripped.count("|") >= 2


def _is_table_separator(stripped: str) -> bool:
    return bool(stripped) and "---" in stripped and \
        set(stripped) <= set("|: -")


def _split_row(stripped: str) -> List[str]:
    cells = [c.strip() for c in stripped.strip("|").split("|")]
    return cells


def render_markdown_html(text: str) -> str:
    """Рендерит подмножество Markdown в HTML, пригодный для QTextBrowser."""
    lines = text.splitlines()
    out: List[str] = []
    idx, total = 0, len(lines)

    def _starts_block(pos: int) -> bool:
        s = lines[pos].strip()
        return (
            not s
            or bool(_HEADING_RE.match(s))
            or bool(_FENCE_RE.match(s))
            or bool(_HR_RE.match(s))
            or s.startswith(">")
            or bool(_UL_RE.match(lines[pos]))
            or bool(_OL_RE.match(lines[pos]))
            or _is_table_row(s)
        )

    while idx < total:
        line = lines[idx]
        stripped = line.strip()

        if _FENCE_RE.match(stripped):
            idx += 1
            buf: List[str] = []
            while idx < total and not _FENCE_RE.match(lines[idx].strip()):
                buf.append(lines[idx])
                idx += 1
            idx += 1  # закрывающий ``` или EOF
            out.append("<pre>" + html.escape("\n".join(buf)) + "</pre>")
            continue

        heading = _HEADING_RE.match(stripped)
        if heading:
            level = len(heading.group(1))
            out.append("<h%d>%s</h%d>" % (level, _inline(heading.group(2).strip()), level))
            idx += 1
            continue

        if _HR_RE.match(stripped):
            out.append("<hr/>")
            idx += 1
            continue

        if stripped.startswith(">"):
            buf = []
            while idx < total and lines[idx].strip().startswith(">"):
                buf.append(re.sub(r"^\s*>\s?", "", lines[idx]))
                idx += 1
            out.append("<blockquote>%s</blockquote>"
                       % "<br/>".join(_inline(b.strip()) for b in buf))
            continue

        if _is_table_row(stripped) and idx + 1 < total \
                and _is_table_separator(lines[idx + 1].strip()):
            headers = _split_row(stripped)
            idx += 2
            rows: List[List[str]] = []
            while idx < total and _is_table_row(lines[idx].strip()):
                rows.append(_split_row(lines[idx].strip()))
                idx += 1
            parts = ['<table border="1" cellspacing="0" cellpadding="4">']
            parts.append("<tr>" + "".join(
                "<th>%s</th>" % _inline(h) for h in headers) + "</tr>")
            for row in rows:
                parts.append("<tr>" + "".join(
                    "<td>%s</td>" % _inline(c) for c in row) + "</tr>")
            parts.append("</table>")
            out.append("".join(parts))
            continue

        if _UL_RE.match(line):
            items = []
            while idx < total and _UL_RE.match(lines[idx]):
                items.append(_UL_RE.match(lines[idx]).group(1))
                idx += 1
            out.append("<ul>" + "".join(
                "<li>%s</li>" % _inline(it.strip()) for it in items) + "</ul>")
            continue

        if _OL_RE.match(line):
            items = []
            while idx < total and _OL_RE.match(lines[idx]):
                items.append(_OL_RE.match(lines[idx]).group(1))
                idx += 1
            out.append("<ol>" + "".join(
                "<li>%s</li>" % _inline(it.strip()) for it in items) + "</ol>")
            continue

        if not stripped:
            idx += 1
            continue

        buf = [line]
        idx += 1
        while idx < total and not _starts_block(idx):
            buf.append(lines[idx])
            idx += 1
        out.append("<p>%s</p>" % "<br/>".join(_inline(b.strip()) for b in buf))

    return "\n".join(out)
