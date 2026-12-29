# core/analysis/readable_cpp.py
"""Презентационный слой читаемости для C++-выходов генераторов.

Движки (`ir_native_cpp`, `arduino_semantic`, `heuristic_cpp`, DREAD/SMT)
не меняются: строгий лифтер по-прежнему эмитит SSA-версии
(`v_0x0104_r24`, join-переменные, версию флага C), транслитерация —
регистрово-флаговую бухгалтерию (`rN`, `_t`, `_C`, `_Z`...). Этот модуль
превращает уже сгенерированный код в читаемый на границах вывода
(файлы представлений pseudo-C/native/sketch):

- SSA-версии одного регистра сворачиваются в одну локальную переменную
  (join-копии становятся самосприсваиваниями и отбрасываются; порядок
  присваиваний в тексте тот же, поэтому значение переменной в точке
  чтения равно версии, которую читал исходный лифтер);
- транслитерация проходит ту же чистку, что псевдо-C (env-подстановка
  темпов/флагов), но с восстановлением объявлений выживших темпов —
  выход остаётся компилируемым;
- недостижимый код после безусловных `return`/`goto` (до следующей
  помеченной goto-цели) вырезается;
- флаговые темпы переименовываются в слова (`_C` → `carry`, `_t` → `tmp`);
- тело переиндентируется по глубине скобок, комментарии «только флаги»
  и пустые строки убираются.

Преобразования чисто текстовые и консервативные; функция идемпотентна
на уже читаемом коде (повторный проход не меняет текст), что нужно
конвейеру, где один и тот же код проходит слой дважды (внутренние тела → скетч).
"""
from __future__ import annotations

import re
from typing import Optional

from core.analysis.arduino_semantic import (
    cleanup_decompiled_lines,
    cleanup_translit_lines,
)

__all__ = [
    "readable_cpp_code",
    "readable_section",
    "readable_body_lines",
    "is_translit_body",
]

# v_0xADDR_rN / j_0xADDR_rN / v_0xADDR_C / in_rN
_VERSION_RE = re.compile(
    r"\b(?:v_0x[0-9A-Fa-f]+|j_0x[0-9A-Fa-f]+)_(?:r(\d+)|(C))\b|\bin_r(\d+)\b")
_DECL_NAME_RE = re.compile(
    r"^(\s*(?:static\s+)?(?:u?int8_t|u?int16_t|u?int32_t|int|unsigned|bool|char|long)"
    r"\s+)([A-Za-z_]\w*)(\s*(?:=\s*[^;]*)?;\s*(?:/\*.*?\*/)?\s*)$")
_FLAG_COMMENT_RE = re.compile(r"^\s*/\*.*только флаги.*\*/\s*$")
_LABEL_RE = re.compile(r"^\s*(L_[\w]+):\s*$")
_GOTO_RE = re.compile(r"\bgoto\s+(L_[\w]+)\s*;")
_RETURN_RE = re.compile(r"^return\b[^;]*;\s*$")
_GOTO_ONLY_RE = re.compile(r"^goto\s+L_[\w]+\s*;\s*$")

_FLAG_RENAMES = {
    "_C": "carry", "_Z": "flag_z", "_N": "flag_n", "_V": "flag_v",
    "_S": "flag_s", "_H": "flag_h", "_T": "flag_t", "_I": "flag_i",
    "_t": "tmp", "_c": "low_tmp", "_w": "wide",
}
_TEMP_TYPES = {
    "carry": "uint8_t", "flag_z": "uint8_t", "flag_n": "uint8_t",
    "flag_v": "uint8_t", "flag_s": "uint8_t", "flag_h": "uint8_t",
    "flag_t": "uint8_t", "flag_i": "uint8_t", "tmp": "uint8_t",
    "low_tmp": "uint8_t", "wide": "uint16_t",
}


def _brace_delta(line: str, in_block: bool) -> tuple[int, bool]:
    """Чистый вклад скобок строки (пропуск комментариев и литералов)."""
    delta = 0
    i = 0
    state = "block" if in_block else None
    while i < len(line):
        ch = line[i]
        nxt = line[i + 1] if i + 1 < len(line) else ""
        if state == "block":
            if ch == "*" and nxt == "/":
                state = None
                i += 2
                continue
            i += 1
            continue
        if state in ("str", "char"):
            quote = '"' if state == "str" else "'"
            if ch == "\\":
                i += 2
                continue
            if ch == quote:
                state = None
            i += 1
            continue
        if ch == "/" and nxt == "*":
            state = "block"
            i += 2
            continue
        if ch == "/" and nxt == "/":
            break
        if ch == '"':
            state = "str"
        elif ch == "'":
            state = "char"
        elif ch == "{":
            delta += 1
        elif ch == "}":
            delta -= 1
        i += 1
    return delta, state == "block"


def _brace_end(code: str, open_idx: int) -> int:
    """Индекс закрывающей ``}`` для ``{`` в open_idx (как в sketch_ready)."""
    depth = 0
    i = open_idx
    n = len(code)
    state = None
    while i < n:
        ch = code[i]
        nxt = code[i + 1] if i + 1 < n else ""
        if state == "line":
            if ch == "\n":
                state = None
        elif state == "block":
            if ch == "*" and nxt == "/":
                state = None
                i += 1
        elif state in ("str", "char"):
            quote = '"' if state == "str" else "'"
            if ch == "\\":
                i += 1
            elif ch == quote:
                state = None
        elif ch == "/" and nxt == "/":
            state = "line"
            i += 1
        elif ch == "/" and nxt == "*":
            state = "block"
            i += 1
        elif ch == '"':
            state = "str"
        elif ch == "'":
            state = "char"
        elif ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth == 0:
                return i
        i += 1
    return n - 1


def is_translit_body(lines: list[str]) -> bool:
    """Тело транслитерации (rN-объявления / флаговые темпы), а не strict-лифта."""
    text = "\n".join(lines)
    return bool(
        re.search(r"\bu?int8_t _t\b", text)
        or re.search(r"\bu?int8_t r\d+ = 0;", text)
        or "__sem_stack" in text
        or re.search(r"\b_C\s*=", text)
    )


def _has_versions(lines: list[str], sig: str) -> bool:
    return bool(_VERSION_RE.search(sig) or _VERSION_RE.search("\n".join(lines)))


def _coalesce_ssa(lines: list[str], sig: str) -> tuple[str, list[str]]:
    """Все версии регистра (v_/j_/in_) → одно каноническое имя на регистр.

    Каноника: ``in_rN``, если входная версия встречается (параметр
    semantic-режима или локаль лифтера `= 0`), иначе синтетическая
    ``v_0x0000_rN`` — её понимает последующая чистка/переименование
    (→ arg/tN). Флаг C → ``carry``. Дубли объявлений после замены
    схлопываются в одно; локальные объявления параметров убираются
    (параметр уже объявлен в сигнатуре).
    """
    joined = sig + "\n" + "\n".join(lines)
    in_regs = {int(m) for m in re.findall(r"\bin_r(\d+)\b", joined)}

    def canonical(reg: int) -> str:
        # r1 — нулевой регистр ABI: обобщение его в in_r1 ломается о
        # seed-подстановку чистки (`in_r1 = in_r1` → `0 = 0`); синтетическая
        # версия инициализируется нулём объявлением и безопасна.
        if reg == 1:
            return "v_0x0000_r1"
        return f"in_r{reg}" if reg in in_regs else f"v_0x0000_r{reg}"

    def repl(m: re.Match) -> str:
        reg_text = m.group(1) or m.group(3)
        if m.group(2) == "C" and reg_text is None:
            return "carry"
        return canonical(int(reg_text))

    sig = _VERSION_RE.sub(repl, sig)
    lines = [_VERSION_RE.sub(repl, ln) for ln in lines]

    paren = sig[sig.find("("):] if "(" in sig else ""
    param_names = set(re.findall(r"\b([A-Za-z_]\w*)\s*(?:,|\)|$)", paren))
    canonicals = {canonical(r) for r in in_regs}
    canonicals |= {f"v_0x0000_r{int(r)}" for r in
                   re.findall(r"\bv_0x0000_r(\d+)\b", "\n".join(lines))}
    canonicals.add("carry")
    declared: set[str] = set()
    out: list[str] = []
    for ln in lines:
        dm = _DECL_NAME_RE.match(ln)
        if dm and dm.group(2) in canonicals:
            name = dm.group(2)
            if name in param_names or name in declared:
                continue
            declared.add(name)
        out.append(ln)
    return sig, out


_LOCAL_TEMP_RE = re.compile(
    r"(?:r\d+|in_r\d+|v_0x[0-9A-Fa-f]+_\w+|j_0x[0-9A-Fa-f]+_\w+|t\d+|"
    r"arg(?:_hi|_r\d+)?|carry|tmp|low_tmp|wide|flag_[a-z]|_[CTZNSVHIctw]|[a-z])")


def _is_side_effecting(ln: str) -> bool:
    """Строка с наблюдаемым эффектом (вызов, запись не в локальный темп)."""
    stripped = ln.strip()
    if _GOTO_ONLY_RE.match(stripped) or _RETURN_RE.match(stripped):
        return False
    ln = re.sub(r"/\*.*?\*/", "", ln)
    ln = ln.split("//", 1)[0]
    no_casts = re.sub(r"\(\s*(?:u?int\d+_t|int|unsigned(?:\s+int)?|void|char)"
                      r"(?:\s*\*)?\s*\)", "", ln)
    if re.search(r"\b[A-Za-z_]\w*\s*\(", no_casts):
        return True
    m = re.match(r"\s*(?:\+\+|--)?([A-Za-z_]\w*)", ln)
    if m and re.search(r"(?:\+\+|--|[+\-*/%&|^]?=)", ln):
        return not _LOCAL_TEMP_RE.fullmatch(m.group(1))
    return False


def _drop_unreachable(lines: list[str]) -> list[str]:
    """Вырезать локально мёртвые строки между безусловным return/goto и
    следующей меткой / побочно-эффектной строкой.

    Тела ветвей switch после `return` (они достижимы через диспетчер,
    который транслитерация/лифтер не перенесли) НЕ вырезаются:
    возобновление — у любой метки на той же глубине и у первой строки
    с побочным эффектом (запись в SFR/глобалку, вызов). Чистка ниже
    уберёт только сами неиспользуемые метки и локальные хвосты.
    """
    if not lines:
        return lines
    if not any(_RETURN_RE.match(ln.strip()) or _GOTO_ONLY_RE.match(ln.strip())
               for ln in lines):
        return lines
    out: list[str] = []
    depth = 0
    dead = False
    dead_depth = 0
    in_block = False
    for ln in lines:
        stripped = ln.strip()
        delta, in_block = _brace_delta(ln, in_block)
        if dead:
            if depth == dead_depth and (_LABEL_RE.match(ln)
                                        or _is_side_effecting(ln)):
                dead = False
                out.append(ln)
                depth += delta
                continue
            depth += delta
            if depth < 0:
                depth = 0
            continue
        out.append(ln)
        if depth == 0 and (_RETURN_RE.match(stripped) or _GOTO_ONLY_RE.match(stripped)):
            dead = True
            dead_depth = 0
        depth += delta
        if depth < 0:
            depth = 0
    return out


_SELF_OP_RE = re.compile(
    r"^(\s*)([A-Za-z_]\w*)\s*=\s*(?:\(uint8_t\))?\(\s*\2\s*([+\-^&])\s*\2\s*\);\s*$")


def _fold_self_ops(lines: list[str]) -> list[str]:
    """`x = (uint8_t)(x ^ x)` → `x = 0;`, `x = (x & x)` → убрать (clr/само-ops)."""
    out: list[str] = []
    for ln in lines:
        m = _SELF_OP_RE.match(ln)
        if m:
            indent, name, op = m.groups()
            if op == "&":
                continue
            if op in ("^", "-"):
                out.append(f"{indent}{name} = 0;")
                continue
        out.append(ln)
    return out


def _rename_flag_temps(sig: str, lines: list[str]) -> tuple[str, list[str]]:
    text = sig + "\n" + "\n".join(lines)
    mapping: dict[str, str] = {}
    for old, new in _FLAG_RENAMES.items():
        if re.search(rf"\b{re.escape(old)}\b", text) \
                and not re.search(rf"\b{re.escape(new)}\b", text):
            mapping[old] = new
    if not mapping:
        return sig, lines
    ordered = sorted(mapping, key=len, reverse=True)

    def subst(s: str) -> str:
        for old in ordered:
            s = re.sub(rf"\b{re.escape(old)}\b", mapping[old], s)
        return s

    return subst(sig), [subst(ln) for ln in lines]


def _ensure_temp_decls(lines: list[str], sig: str) -> list[str]:
    """Объявления темпов (carry/tmp/...), на которые ссылается тело, но
    чьё объявление снесла чистка (drop_temp_decls)."""
    text = sig + "\n" + "\n".join(lines)
    declared = set(re.findall(
        r"\b(?:u?int8_t|u?int16_t|u?int32_t|int|unsigned|bool|char|long)\s+"
        r"([A-Za-z_]\w*)", text))
    missing = [name for name in _TEMP_TYPES
               if re.search(rf"\b{re.escape(name)}\b", text) and name not in declared]
    if not missing:
        return lines
    decls = [f"  {_TEMP_TYPES[n]} {n} = 0;" for n in missing]
    # после ведущих объявлений/комментариев тела, но до первого оператора
    insert_at = 0
    for i, ln in enumerate(lines):
        if _DECL_NAME_RE.match(ln) or not ln.strip() \
                or ln.strip().startswith("//") or ln.strip().startswith("/*"):
            insert_at = i + 1
            continue
        break
    return lines[:insert_at] + decls + lines[insert_at:]


def _ensure_zero_init(lines: list[str]) -> list[str]:
    """Голые объявления темпов → `= 0` (семантика лифтера/транслитерации:
    все их объявления были с нулевой инициализацией)."""
    out = []
    for ln in lines:
        m = re.match(
            r"^(\s*(?:static\s+)?u?int(?:8|16|32)_t\s+[A-Za-z_]\w*);"
            r"(\s*(?:/\*.*?\*/)?\s*)$", ln)
        out.append(f"{m.group(1)} = 0;{m.group(2)}" if m else ln)
    return out


def _reindent(lines: list[str]) -> list[str]:
    """Переиндент тела по глубине скобок: операторы на 4 отступ + 4*глубина,
    метки — на уровень охватывающего блока, case — на уровень switch+1."""
    out: list[str] = []
    depth = 0
    in_block = False
    for raw in lines:
        stripped = raw.strip()
        if not stripped:
            out.append("")
            continue
        delta, in_block = _brace_delta(raw, in_block)
        if stripped.startswith("}"):
            line_depth = max(depth - 1, 0)
        elif re.match(r"(?:case\b|default\s*:)", stripped) and depth >= 1:
            line_depth = depth - 1
        else:
            line_depth = depth
        if _LABEL_RE.match(raw):
            indent = "    " * line_depth + "  "
        else:
            indent = "    " * (line_depth + 1)
        out.append(indent + stripped)
        depth = max(depth + delta, 0)
    # схлопнуть подряд пустые
    deduped: list[str] = []
    for ln in out:
        if not ln and deduped and not deduped[-1]:
            continue
        deduped.append(ln)
    while deduped and not deduped[0]:
        deduped.pop(0)
    while deduped and not deduped[-1]:
        deduped.pop()
    return deduped


def readable_body_lines(lines: list[str], sig: str = "") -> tuple[str, list[str]]:
    """Читаемое тело одной функции: (новая сигнатура, строки тела без скобок)."""
    lines = list(lines)
    translit = is_translit_body(lines)
    if not translit and _has_versions(lines, sig):
        sig, lines = _coalesce_ssa(lines, sig)
        lines = _drop_unreachable(lines)
    if translit:
        lines = cleanup_translit_lines(
            lines, drop_temp_decls=True, drop_sem_stack=True)
        lines = _drop_unreachable(lines)
    lines = [ln for ln in lines if not _FLAG_COMMENT_RE.match(ln)]
    lines = _fold_self_ops(lines)
    _pre_cleanup = list(lines)
    sig, lines = cleanup_decompiled_lines(lines, sig=sig)
    # Страховка: cleanup_decompiled_lines работает по телу изолированно и
    # может принять присваивания внешним (file-scope) переменным за мёртвые
    # темпы и срезать тело целиком — это симптом фрагмента (setup/loop после
    # сплита монолита), а не настоящей чистки. Операторы исчезли все → откат.
    _decl_any_re = re.compile(
        r"^\s*(?:static\s+)?(?:u?int8_t|u?int16_t|u?int32_t|int|unsigned|bool|char|long)\b[^;]*;\s*$")

    def _stmt_count(xs: list[str]) -> int:
        n = 0
        for x in xs:
            s = x.strip()
            if not s or s.startswith("//") or s.startswith("/*") or s.endswith(":") \
                    or s in ("{", "}"):
                continue
            if _decl_any_re.match(x):
                continue
            n += 1
        return n

    if _stmt_count(_pre_cleanup) > 0 and _stmt_count(lines) == 0:
        lines = _pre_cleanup
    lines = [ln for ln in lines if not _FLAG_COMMENT_RE.match(ln)]
    lines = _fold_self_ops(lines)
    sig, lines = _rename_flag_temps(sig, lines)
    lines = _ensure_temp_decls(lines, sig)
    lines = _ensure_zero_init(lines)
    lines = _drop_unreachable(lines)
    lines = _reindent(lines)
    return sig, lines


_SECTION_SIG_RE = re.compile(
    r"^(\s*(?:static\s+)?[\w:\*]+\s+[A-Za-z_]\w*\s*\([^)]*\)|ISR\s*\([^)]+\))\s*$")


def readable_section(text: str) -> str:
    """Читаемая версия одной секции-функции heuristic/merged-трека.

    Заголовочные комментарии секции сохраняются дословно; при любой
    нераспознанной форме возвращается исходный текст (чистка не имеет
    права ломать трек).
    """
    lines = text.splitlines()
    sig_idx = next((i for i, ln in enumerate(lines) if _SECTION_SIG_RE.match(ln)), None)
    if sig_idx is None:
        return text
    open_idx = next((i for i in range(sig_idx + 1, len(lines))
                     if lines[i].strip() == "{"), None)
    close_idx = next((i for i in range(len(lines) - 1, sig_idx, -1)
                      if lines[i].strip() == "}"), None)
    if open_idx is None or close_idx is None or close_idx <= open_idx:
        return text
    sig = lines[sig_idx].strip()
    new_sig, body = readable_body_lines(lines[open_idx + 1:close_idx], sig)
    return "\n".join(
        lines[:sig_idx] + [new_sig, "{"] + body + ["}"] + lines[close_idx + 1:])


_FUNC_RE = re.compile(
    r"(?m)^(?P<sig>(?:static\s+)?[\w:\*]+\s+[A-Za-z_]\w*\s*\([^)]*\)"
    r"|ISR\s*\([^)]+\))"
    r"(?P<trail>[ \t]*(?://[^\n]*)?)$")


def _rename_proto_params_line(ln: str) -> str:
    """in_rN → arg/arg_hi/arg_rN в строке прототипа (как _rename_proto_params)."""
    if "(" not in ln or "fn_0x" not in ln:
        return ln
    ln = re.sub(r"\bin_r25\b", "arg_hi", ln)
    ln = re.sub(r"\bin_r24\b", "arg", ln)
    return re.sub(r"\bin_r(\d+)\b", r"arg_r\1", ln)


def readable_cpp_code(code: str) -> str:
    """Читаемая версия целого C++-файла (strict/heuristic/merged/скетч).

    Текст вне функций (пролог, глобалы, прототипы) сохраняется; прототипы
    только получают те же имена параметров, что и тела. Идемпотентна.
    """
    if not code or "{" not in code:
        return code
    parts: list[str] = []
    pos = 0
    changed = False
    for m in _FUNC_RE.finditer(code):
        if m.start() < pos:
            continue
        # открыть скобку: следующий непустой/некомментный символ — '{'
        j = m.end()
        while j < len(code) and code[j] in " \t\r\n":
            j += 1
        if j >= len(code) or code[j] != "{":
            continue  # прототип или объявление — не трогаем здесь
        close_idx = _brace_end(code, j)
        body_lines = code[j + 1:close_idx].splitlines()
        sig = m.group("sig").strip()
        new_sig, body = readable_body_lines(body_lines, sig)
        parts.append(code[pos:m.start()])
        trail = m.group("trail") or ""
        parts.append(f"{new_sig}{trail}\n{{\n" + "\n".join(body) + "\n}")
        pos = close_idx + 1
        changed = True
    if not changed:
        return code
    parts.append(code[pos:])
    text = "".join(parts)
    # прототипы — теми же именами параметров, что в телах
    text = "\n".join(_rename_proto_params_line(ln) for ln in text.splitlines()) + "\n"
    text = _sync_prototypes_and_calls(text)
    text = _ensure_includes(text)
    text = re.sub(r"\n{3,}", "\n\n", text)
    return text if text.endswith("\n") else text + "\n"


_DEF_SIG_RE = re.compile(
    r"\b([A-Za-z_]\w*)\s*\(([^)]*)\)\s*(?:\n\s*)?\{")
_PROTO_SYNC_RE = re.compile(
    r"^(\s*static\s+[\w:\*]+\s+)([A-Za-z_]\w*)\s*\(([^)]*)\)\s*;\s*$")


def _sync_prototypes_and_calls(text: str) -> str:
    """Параметры прототипов = параметрам определений; вызовы void-функций без аргументов.

    Транслитерация местами передаёт аргументы вызываемой функции с
    сигнатурой `(void)` (регистровый вызов моделируется шире callee) —
    такой файл не компилируется. Выравниваем по определению (оно в
    файле единственное); семантику callee это не меняет — его тело
    аргумент и так не читает.
    """
    defs: dict[str, str] = {}
    for m in re.finditer(r"(?m)^(static\s+[\w:\*]+\s+)([A-Za-z_]\w*)\s*\(([^)]*)\)\s*$", text):
        name, params = m.group(2), m.group(3).strip()
        # определение — если дальше следует '{' (прототип заканчивается ';')
        tail = text[m.end():m.end() + 4]
        if "{" in tail:
            defs[name] = params
    if not defs:
        return text
    out: list[str] = []
    for ln in text.splitlines():
        pm = _PROTO_SYNC_RE.match(ln)
        if pm and pm.group(2) in defs:
            ln = f"{pm.group(1)}{pm.group(2)}({defs[pm.group(2)]}) ;".replace(") ;", ");")
            out.append(ln)
            continue
        if _FUNC_RE.match(ln) or _PROTO_SYNC_RE.match(ln):
            out.append(ln)
            continue
        for name, params in defs.items():
            if params in ("", "void"):
                ln = re.sub(rf"\b{re.escape(name)}\(([^()]*)\)",
                            lambda mm: f"{name}()" if mm.group(1).strip() not in ("", "void")
                            else mm.group(0), ln)
                # не трогать определение на той же строке (sig уже пропущена выше)
                ln = re.sub(rf"\b{re.escape(name)}\(void\)(\s*)\{{", rf"{name}(void)\1{{", ln)
        out.append(ln)
    return "\n".join(out) + "\n"


def _ensure_includes(text: str) -> str:
    """pgm_read_byte без pgmspace.h и SFR-имена без avr/io.h — добавить include."""
    wanted: list[str] = []
    if re.search(r"\bpgm_read_byte\s*\(", text) and "avr/pgmspace.h" not in text:
        wanted.append("#include <avr/pgmspace.h>")
    if re.search(r"\b(?:sei|cli)\s*\(", text) and "avr/interrupt.h" not in text \
            and "Arduino.h" not in text:
        wanted.append("#include <avr/interrupt.h>")
    if "avr/io.h" not in text and "Arduino.h" not in text:
        names = set(re.findall(r"\b[A-Z][A-Z0-9_]{2,}\b", text)) - {
            "PROGMEM", "F_CPU", "ISR", "GUESS", "TODO", "UNVERIFIED",
            "RECONSTRUCTION_STATUS", "SKETCH_READY", "SKETCH_VERIFIED",
            "SKETCH_NOT_READY", "MHZ", "UL", "TRUE", "FALSE"}
        # SFR-имена вида PORTB/TCCR1A/OCR2A/UDR0 — есть хотя бы один
        if any(re.fullmatch(r"(?:PORT|PIN|DDR)[A-Z]|(?:TCCR|TCNT|OCR|TIMSK|UBRR|UDR|SPCR|SPDR|TWCR|TWBR|TWSR|EECR|EEDR|EEAR|ADCSRA|ADMUX|ACSR|MCUCR|WDTCSR|EIMSK|EICRA|GTCCR|ASSR|OSCCAL)[0-9A-Z]*|SREG|SP|SPH|SPL|RAMPZ|EIND", n)
               for n in names):
            wanted.append("#include <avr/io.h>")
    if not wanted:
        return text
    lines = text.splitlines()
    first_inc = next((i for i, ln in enumerate(lines) if ln.startswith("#include")), None)
    if first_inc is None:
        at = 0
        while at < len(lines) and (lines[at].startswith("//") or not lines[at].strip()):
            at += 1
        lines[at:at] = wanted
    else:
        j = first_inc
        while j + 1 < len(lines) and lines[j + 1].startswith("#include"):
            j += 1
        lines[j + 1:j + 1] = wanted
    return "\n".join(lines) + "\n"
