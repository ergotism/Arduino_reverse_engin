"""Генератор справочника модулей (docs/MODULE_REFERENCE.md).

Проходит AST по main.py, core/, gui/ и tools/ и собирает детерминированный
Markdown: по каждому модулю — докстринг модуля, константы верхнего уровня,
классы с методами и функции с сигнатурами и первыми абзацами докстрингов.
Без дат и абсолютных путей: вывод байт-в-байт воспроизводим.

Использование:
    python tools/gen_module_docs.py            # переписать docs/MODULE_REFERENCE.md
    python tools/gen_module_docs.py --check    # только проверить свежесть (CI)
    python tools/gen_module_docs.py --out PATH # записать в другой файл
"""
from __future__ import annotations

import argparse
import ast
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
OUT_DEFAULT = ROOT / "docs" / "MODULE_REFERENCE.md"
SCAN_DIRS = ("core", "gui", "tools")
SCAN_FILES = ("main.py",)

_MAX_MODULE_DOC_LINES = 40
_MAX_DOC_CHARS = 600


def _doc_first_paragraph(node: ast.AST) -> str:
    doc = ast.get_docstring(node) or ""
    para = doc.strip().split("\n\n", 1)[0].strip()
    para = " ".join(para.split())
    if len(para) > _MAX_DOC_CHARS:
        para = para[:_MAX_DOC_CHARS].rsplit(" ", 1)[0] + "…"
    return para


def _signature(node) -> str:
    args = ast.unparse(node.args)
    ret = f" -> {ast.unparse(node.returns)}" if node.returns is not None else ""
    return f"{node.name}({args}){ret}"


def _stable_repr(value) -> str:
    """repr литерала без зависимости от порядка хэшей (PYTHONHASHSEED)."""
    if isinstance(value, (set, frozenset)):
        inner = ", ".join(sorted(repr(v) for v in value))
        return "{" + inner + "}" if inner else "set()"
    if isinstance(value, dict):
        inner = ", ".join(f"{_stable_repr(k)}: {_stable_repr(v)}"
                          for k, v in sorted(value.items(), key=lambda kv: repr(kv[0])))
        return "{" + inner + "}"
    if isinstance(value, (list, tuple)):
        inner = ", ".join(_stable_repr(v) for v in value)
        if isinstance(value, tuple):
            if len(value) == 1:
                inner += ","
            return "(" + inner + ")"
        return "[" + inner + "]"
    return repr(value)


def _literal_name_value(node) -> tuple[str, str] | None:
    """(ИМЯ, литерал) для UPPER_CASE констант верхнего уровня, иначе None."""
    targets: list[str] = []
    value_node = None
    if isinstance(node, ast.Assign):
        value_node = node.value
        for t in node.targets:
            if isinstance(t, ast.Name):
                targets.append(t.id)
    elif isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name):
        targets.append(node.target.id)
        value_node = node.value
    names = [t for t in targets if t.isupper() and len(t) > 1]
    if not names or value_node is None:
        return None
    try:
        value = ast.literal_eval(value_node)
    except (ValueError, SyntaxError):
        return None
    text = _stable_repr(value)
    if len(text) > 80:
        text = text[:77] + "…"
    return names[0], text


def _render_function(node, out: list[str], *, heading: str) -> None:
    out.append(f"{heading} `{_signature(node)}`")
    doc = _doc_first_paragraph(node)
    if doc:
        out.append("")
        out.append(doc)
    out.append("")


def _render_class(node: ast.ClassDef, out: list[str]) -> None:
    bases = ", ".join(ast.unparse(b) for b in node.bases)
    suffix = f"({bases})" if bases else ""
    out.append(f"### Класс `{node.name}{suffix}`")
    doc = _doc_first_paragraph(node)
    if doc:
        out.append("")
        out.append(doc)
    out.append("")
    for child in node.body:
        if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef)):
            _render_function(child, out, heading="#### Метод")
        elif isinstance(child, ast.ClassDef):
            out.append(f"#### Вложенный класс `{child.name}`")
            inner = _doc_first_paragraph(child)
            if inner:
                out.append("")
                out.append(inner)
            out.append("")


def render_module(rel_path: str, source: str) -> list[str]:
    tree = ast.parse(source)
    out: list[str] = [f"## `{rel_path}`", ""]
    module_doc = ast.get_docstring(tree) or ""
    if module_doc.strip():
        out.append("> Модуль:")
        for line in module_doc.strip().splitlines()[:_MAX_MODULE_DOC_LINES]:
            out.append(f"> {line}".rstrip())
        out.append("")
    constants: list[tuple[str, str]] = []
    body: list[str] = []
    for node in tree.body:
        if isinstance(node, ast.ClassDef):
            _render_class(node, body)
        elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            _render_function(node, body, heading="### Функция")
        else:
            pair = _literal_name_value(node)
            if pair:
                constants.append(pair)
    if constants:
        out.append("Константы модуля: " + ", ".join(f"`{n} = {v}`" for n, v in constants))
        out.append("")
    out.extend(body)
    return out


def collect_sources() -> list[tuple[str, str]]:
    """[(путь_от_корня_с_точками, исходник)] по всему дереву приложения."""
    found: list[Path] = []
    for name in SCAN_FILES:
        p = ROOT / name
        if p.is_file():
            found.append(p)
    for dirname in SCAN_DIRS:
        found.extend(sorted((ROOT / dirname).rglob("*.py")))
    items: list[tuple[str, str]] = []
    for path in found:
        if "__pycache__" in path.parts:
            continue
        rel = path.relative_to(ROOT).as_posix()
        dotted = rel[:-3].replace("/", ".") if rel.endswith(".py") else rel
        if dotted.endswith(".__init__"):
            dotted = dotted[: -len(".__init__")]
        try:
            source = path.read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError):
            continue
        items.append((dotted, source))
    items.sort(key=lambda item: item[0])
    return items


def generate() -> str:
    items = collect_sources()
    lines: list[str] = [
        "# Справочник модулей MCU Reconstruction IDE",
        "",
        "<!-- Сгенерировано tools/gen_module_docs.py. Не править вручную: "
        "после изменения кода выполните `python tools/gen_module_docs.py` и закоммитьте результат. -->",
        "",
        f"Покрытие: `main.py`, пакеты `core/`, `gui/`, `tools/` — модулей: {len(items)}. "
        "По каждому модулю: докстринг, константы верхнего уровня, классы с методами "
        "и функции с сигнатурами. Человеческое руководство — в [мануале](MANUAL.md); "
        "здесь — только структура кода, без интерпретаций.",
        "",
    ]
    for dotted, source in items:
        try:
            lines.extend(render_module(dotted, source))
        except SyntaxError:
            lines.append(f"## `{dotted}`")
            lines.append("")
            lines.append("> Не парсится интерпретатором (синтаксическая ошибка) — см. файл модуля.")
            lines.append("")
    text = "\n".join(lines)
    return text if text.endswith("\n") else text + "\n"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Генератор справочника модулей")
    parser.add_argument("--out", type=Path, default=OUT_DEFAULT,
                        help=f"куда писать (по умолчанию {OUT_DEFAULT.relative_to(ROOT)})")
    parser.add_argument("--check", action="store_true",
                        help="не писать файл; выйти с кодом 1, если справочник устарел")
    args = parser.parse_args(argv)
    text = generate()
    if args.check:
        current = args.out.read_text(encoding="utf-8") if args.out.is_file() else None
        if current == text:
            print(f"OK: {args.out.relative_to(ROOT)} актуален")
            return 0
        print(f"УСТАРЕЛ: {args.out.relative_to(ROOT)} — выполните: python tools/gen_module_docs.py",
              file=sys.stderr)
        return 1
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(text, encoding="utf-8")
    print(f"Записан {args.out} ({len(text.splitlines())} строк)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
