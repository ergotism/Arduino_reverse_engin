# core/analysis/pseudo_c.py
"""План v2: псевдо-C представление для ЧТЕНИЯ прошивки.

База — эвристический трек (те же тела, но с именами объектов ``ticks`` /
``table`` и свёрнутым кадром ISR), а не сырой вывод лифтера. Поверх тел —
проходы читаемости: инлайн одноразовых темпов лифтера, переименование
переменных (``v_0x00E4_r24`` → ``t0``, phi-переменные → ``i``/``j``),
вырезание регистровой «флаговой бухгалтерии» транслитераций с
подстановкой выражений в условия переходов, сворачивание обратных
``goto``-циклов в ``do { ... } while (...);``, ISR — обёртками
``ISR(...)``. Это представление для понимания, не продукт сборки:
статусы тел сохранены (✓ strict_lift · ⚠ транслитерация · ? нет тела).
"""
from __future__ import annotations

import re
from typing import Any, Optional

from core.analysis.heuristic_cpp import build_heuristic_cpp
from core.analysis.ir_native_cpp import STATUS_FALLBACK, STATUS_OK

PSEUDO_MARKER = "// PSEUDO-C: для чтения, НЕ собирать и НЕ прошивать"

_MARK = {STATUS_OK: "✓", "native_partial": "⚠", STATUS_FALLBACK: "?"}

_TEMP_VARS = ("_t", "_c", "_w")
_FLAG_VARS = ("_C", "_Z", "_N", "_V", "_S", "_H", "_T", "_I")
_SIG_RE = re.compile(r"^static\s+[\w:\*]+\s+fn_0x[0-9A-Fa-f]+\s*\([^)]*\)\s*$", re.M)
_GOTO_RE = re.compile(r"\bgoto\s+(L_[\w]+)\s*;")
_LABEL_RE = re.compile(r"^\s*(L_[\w]+):\s*(?:/\*.*\*/)?\s*$")
_DECL_RE = re.compile(
    r"^\s*(?:static\s+)?(u?int8_t|u?int16_t|u?int32_t|int|unsigned|bool|char|long)"
    r"\s+([A-Za-z_]\w*)\s*(?:=\s*([^;]+))?;\s*$")
_ASSIGN_ONLY_RE = re.compile(r"^([A-Za-z_]\w*)\s*=\s*(.+);$")
_TODO_RE = re.compile(r"TODO\(native\):\s*(.*?)@\s*(0x[0-9A-Fa-f]+)")
_GENERIC_NAME_RE = re.compile(r"^(sub_|fn_0x|loc_|unk_|FUN_)", re.I)


def _status_map(lift_result: Any, heuristic: Any) -> dict[int, str]:
    out: dict[int, str] = {}
    for st in getattr(lift_result, "statuses", []) or []:
        try:
            out[int(str(st.get("entry")), 0)] = str(st.get("status") or STATUS_FALLBACK)
        except (TypeError, ValueError, AttributeError):
            continue
    for entry, tech in (getattr(heuristic, "provenance", {}) or {}).items():
        if entry not in out:
            out[entry] = STATUS_OK if tech == "strict_lift" else "native_partial"
    return out


def _brace_body(section: str) -> tuple[str, list[str]]:
    """(сигнатура, строки тела без внешних скобок) из текста секции heuristic."""
    m = _SIG_RE.search(section)
    sig = m.group(0).strip() if m else ""
    open_idx = section.find("{", m.end() if m else 0)
    if open_idx < 0:
        return sig, []
    depth = 0
    for i in range(open_idx, len(section)):
        if section[i] == "{":
            depth += 1
        elif section[i] == "}":
            depth -= 1
            if depth == 0:
                body = section[open_idx + 1:i].splitlines()
                while body and not body[0].strip():
                    body.pop(0)
                while body and not body[-1].strip():
                    body.pop()
                return sig, body
    return sig, section[open_idx + 1:].splitlines()


def _subst_word(line: str, var: str, expr: str) -> str:
    return re.sub(rf"\b{re.escape(var)}\b", lambda _m: expr, line)


def _regs_in(expr: str) -> set[str]:
    return set(re.findall(r"\br\d{1,2}\b", expr))


def _clean_translit(lines: list[str]) -> list[str]:
    """Убрать флаговую бухгалтерию: подставить темпы/флаги в использования."""
    env: dict[str, str] = {}
    staged: list[str] = []
    for raw in lines:
        line = raw
        stripped = line.strip()
        m = _DECL_RE.match(line)
        if m and m.group(2) in _TEMP_VARS + _FLAG_VARS:
            continue  # декларации темпов выкинем; нужные флаги вернутся ниже
        am = re.match(r"^\s*([A-Za-z_]\w*)\s*=\s*(.+);\s*$", line)
        if am and am.group(1) in _TEMP_VARS:
            var, expr = am.group(1), am.group(2).strip()
            for tname, texpr in env.items():
                expr = _subst_word(expr, tname, texpr)
            env[var] = expr
            continue
        if am and am.group(1) in _FLAG_VARS:
            var, expr = am.group(1), am.group(2).strip()
            for tname in _TEMP_VARS + _FLAG_VARS:
                if tname in env and tname != var:
                    expr = _subst_word(expr, tname, f"({env[tname]})")
            env[var] = expr
            prefix = line[:line.index("=") + 1]
            staged.append(f"{prefix} {expr};")  # временно: может понадобиться при инвалидации
            continue
        # обычная строка: подставить валидные env-выражения
        new_line = line
        for var in _TEMP_VARS + _FLAG_VARS:
            if var in env:
                new_line = _subst_word(new_line, var, f"({env[var]})")
        # упрощение ((x) == 0) -> (x) == 0 и (uint8_t)(0) -> 0 для x^x
        new_line = re.sub(r"\(\(([^()]*(?:\([^()]*\))[^()]*)\) == 0\)", r"(\1) == 0", new_line)
        new_line = re.sub(r"\(\s*([A-Za-z_]\w*)\s*\^\s*\1\s*\)", "0", new_line)
        staged.append(new_line)
        if am:
            lhs = am.group(1)
            for var in list(env):
                if lhs in _regs_in(env[var]):
                    del env[var]
    # нужны только флаги, реально используемые не-флаговыми строками
    # (с транзитивным замыканием по правым частям нужных присваиваний)
    def flag_of(ln: str) -> Optional[str]:
        am = re.match(r"^\s*([A-Za-z_]\w*)\s*=", ln)
        return am.group(1) if am and am.group(1) in _FLAG_VARS else None

    needed: set[str] = set()
    for ln in staged:
        if flag_of(ln) is None:
            for var in _FLAG_VARS:
                if re.search(rf"\b{var}\b", ln):
                    needed.add(var)
    changed = True
    while changed:
        changed = False
        for ln in staged:
            fv = flag_of(ln)
            if fv is not None and fv in needed:
                for var in _FLAG_VARS:
                    if var != fv and var not in needed and re.search(rf"\b{var}\b", ln):
                        needed.add(var)
                        changed = True
    out = []
    for ln in staged:
        fv = flag_of(ln)
        if fv is not None and fv not in needed:
            continue
        # байтовая идиома: (uint8_t)(x - 0xFF) == x + 1; ноль без каста
        if "(uint8_t)" in ln:
            ln = re.sub(r"-\s*0xFF\b", "+ 1", ln)
        ln = ln.replace("((uint8_t)0)", "0")
        out.append(ln)
    return out


def _inline_single_use(lines: list[str]) -> list[str]:
    """Инлайн присваиваний темпам v_*, используемым ровно один раз после записи."""
    # декларации темпов с `= 0` инициализацией не считаем присваиванием,
    # иначе у каждого темпа формально две записи (decl + реальная)
    stripped_lines = []
    for ln in lines:
        dm = re.match(r"^(\s*(?:static\s+)?[\w:]+\s+((?:v_0x[0-9A-Fa-f]+|j_0x[0-9A-Fa-f]+)_r\d+|in_r\d+))\s*=\s*0\s*;\s*$", ln)
        stripped_lines.append(f"{dm.group(1)};" if dm else ln)
    lines = stripped_lines
    for _round in range(60):
        # найти кандидатов: первое присваивание var = expr; (не объявление с типом — тоже ок)
        changed = False
        for idx, line in enumerate(lines):
            m = re.match(r"^\s*(?:[\w:]+\s+)?(v_0x[0-9A-Fa-f]+_r\d+|in_r\d+)\s*=\s*(.+);\s*$", line)
            if not m:
                continue
            var, expr = m.group(1), m.group(2).strip()
            if any(op in expr for op in ("++", "--")) or ":=" in expr:
                continue
            uses = [j for j in range(idx + 1, len(lines)) if re.search(rf"\b{re.escape(var)}\b", lines[j])]
            assigns = [j for j, ln in enumerate(lines)
                       if re.match(rf"^\s*(?:[\w:]+\s+)?{re.escape(var)}\s*=", ln)]
            if len(uses) != 1 or len(assigns) != 1:
                continue
            use_idx = uses[0]
            # между записью и использованием не должно быть меток (join-точек)
            if any(_LABEL_RE.match(lines[k]) for k in range(idx + 1, use_idx)):
                continue
            lines[use_idx] = _subst_word(lines[use_idx], var, f"({expr})")
            del lines[idx]
            changed = True
            break
        if not changed:
            break
    # декларации темпов, которые после инлайна нигде не встречаются, — выкинуть
    out = []
    for idx, ln in enumerate(lines):
        dm = _DECL_RE.match(ln)
        if dm and re.match(r"(v_0x|j_0x|in_r)", dm.group(2)):
            var = dm.group(2)
            if not any(re.search(rf"\b{re.escape(var)}\b", other)
                       for j, other in enumerate(lines) if j != idx):
                continue
        out.append(ln)
    return out


def _rename_vars(lines: list[str], sig: str) -> tuple[str, list[str]]:
    """Переименовать параметры in_rN и темпы лифтера в читаемые имена."""
    mapping: dict[str, str] = {}

    def reg_of(var: str) -> Optional[str]:
        m = re.search(r"_(r\d+)$", var)
        return m.group(1) if m else None

    # параметры из сигнатуры: in_r24 -> arg, in_r25 -> arg_hi, прочие argN
    for p in re.findall(r"\b(in_r\d+)\b", sig):
        reg = reg_of(p)
        mapping[p] = {"r24": "arg", "r25": "arg_hi"}.get(reg or "", f"arg_{reg}")
    phi_groups: dict[str, str] = {}
    phi_names = iter(["i", "j", "k", "m", "n"])
    t_counter = 0
    for line in lines:
        for var in re.findall(r"\b(v_0x[0-9A-Fa-f]+_r\d+|j_0x[0-9A-Fa-f]+_r\d+|in_r\d+)\b", line):
            if var in mapping:
                continue
            if var.startswith("j_"):
                reg = reg_of(var) or "?"
                if reg not in phi_groups:
                    phi_groups[reg] = next(phi_names, f"i_{len(phi_groups)}")
                mapping[var] = phi_groups[reg]
            elif var.startswith("in_r"):
                mapping[var] = "arg" if reg_of(var) == "r24" else f"arg_{reg_of(var)}"
            else:
                mapping[var] = f"t{t_counter}"
                t_counter += 1
    if not mapping:
        return sig, lines
    for old in sorted(mapping, key=len, reverse=True):
        sig = _subst_word(sig, old, mapping[old])
        lines = [_subst_word(ln, old, mapping[old]) for ln in lines]
    # после переименования: дубли объявлений одной буквы и самоприсваивания
    seen_decl: set[str] = set()
    out: list[str] = []
    for ln in lines:
        dm = _DECL_RE.match(ln)
        if dm and dm.group(2) in mapping.values():
            if dm.group(2) in seen_decl:
                continue
            seen_decl.add(dm.group(2))
        sm = re.match(r"^\s*([A-Za-z_]\w*)\s*=\s*\(?\s*\1\s*\)?\s*;\s*$", ln)
        if sm:
            continue
        out.append(ln)
    return sig, out


def _drop_unreferenced_labels(lines: list[str]) -> list[str]:
    targets = set()
    for ln in lines:
        targets.update(_GOTO_RE.findall(ln))
    out = []
    for ln in lines:
        m = _LABEL_RE.match(ln)
        if m and m.group(1) not in targets:
            continue
        out.append(ln)
    return out


def _fold_backward_loops(lines: list[str]) -> list[str]:
    """`L: ... if (c) goto L;` -> `L: do { ... } while (c);` (простые случаи)."""
    for _round in range(20):
        changed = False
        label_at = {}
        for i, ln in enumerate(lines):
            m = _LABEL_RE.match(ln)
            if m:
                label_at[m.group(1)] = i
        for gi in range(len(lines) - 1, -1, -1):
            gm = re.search(r"\bif\s*\((.+)\)\s*goto\s+(L_[\w]+)\s*;\s*$", lines[gi].strip())
            if not gm:
                continue
            cond, label = gm.group(1), gm.group(2)
            li = label_at.get(label)
            if li is None or li >= gi:
                continue
            segment = lines[li + 1:gi]
            # внутри сегмента не должно быть других goto; метки допустимы
            # (внешний forward-goto на такую метку останется валиден)
            if any(_GOTO_RE.search(s) for s in segment):
                continue
            body = [("  " + s if s.strip() else s) for s in segment]
            indent = lines[li][:len(lines[li]) - len(lines[li].lstrip())]
            lines[li:gi + 1] = [
                f"{indent}{label}:",
                f"{indent}do {{",
                *body,
                f"{indent}}} while ({cond});",
            ]
            changed = True
            break
        if not changed:
            break
    return lines


def _cleanup_body(lines: list[str], *, translit: bool) -> list[str]:
    if translit:
        lines = _clean_translit(lines)
    else:
        lines = _inline_single_use(lines)
    lines = _fold_backward_loops(lines)
    lines = _drop_unreferenced_labels(lines)
    # подряд идущие одинаковые return -> один
    out: list[str] = []
    for ln in lines:
        if out and ln.strip().startswith("return") and out[-1].strip() == ln.strip():
            continue
        out.append(ln)
    # схлопнуть пустые строки >1 подряд
    res: list[str] = []
    for ln in out:
        if not ln.strip() and res and not res[-1].strip():
            continue
        # финальная полировка для обоих треков: байтовые идиомы и лишние скобки
        if "(uint8_t)" in ln:
            ln = re.sub(r"-\s*0xFF\b", "+ 1", ln)
        ln = ln.replace("((uint8_t)0)", "0")
        ln = re.sub(r"\(\(([A-Za-z_]\w*)\)\)", r"(\1)", ln)
        res.append(ln)
    return res


def _display_name(program: Any, entry: int) -> str:
    fn = (getattr(program, "functions", None) or {}).get(entry)
    name = str(getattr(fn, "name", "") or "")
    if name and not _GENERIC_NAME_RE.match(name):
        return name
    return f"fn_0x{entry:04X}"


def build_pseudo_c(program: Any, lift_result: Any = None, heuristic: Any = None) -> str:
    """Читаемое псевдо-C по heuristic-телам (+ статусы строгого лифтера)."""
    if heuristic is None:
        heuristic = build_heuristic_cpp(program, f_cpu=int(getattr(program, "f_cpu", 0) or 0))
    statuses = _status_map(lift_result, heuristic)
    sections: dict[int, str] = getattr(heuristic, "sections", {}) or {}
    provenance: dict[int, str] = getattr(heuristic, "provenance", {}) or {}

    lines = [
        "// Псевдо-C (план v2): читаемое представление прошивки — тела эвристического",
        "// трека (строгие тела как есть, остальное — транслитерация с убранной",
        "// регистрово-флаговой бухгалтерией). Имена объектов (ticks, table) — догадки GUESS.",
        PSEUDO_MARKER,
        "// Статусы тел: ✓ strict_lift · ⚠ транслитерация (UNVERIFIED) · ? тело не поднято.",
        "",
    ]
    # глобальные объекты догадок — из объявления heuristic-трека
    seen_globals: set[str] = set()
    for hline in (getattr(heuristic, "code", "") or "").splitlines():
        if "GUESS progmem_table" in hline or "GUESS sram_counter" in hline:
            decl = hline.strip()
            if decl not in seen_globals:
                seen_globals.add(decl)
                lines.append(decl)
    if seen_globals:
        lines.append("")

    vectors = {v.handler: v.name for v in getattr(program, "vectors", []) or []
               if getattr(v, "handler", None) is not None}
    functions = getattr(program, "functions", None) or {}
    rename_fn: dict[int, str] = {}
    for entry in functions:
        disp = _display_name(program, entry)
        if disp != f"fn_0x{entry:04X}":
            rename_fn[entry] = disp

    title_at: dict[int, str] = {}
    for entry in sorted(functions):
        fn = functions[entry]
        status = statuses.get(entry, STATUS_FALLBACK)
        mark = _MARK.get(status, "?")
        tech = provenance.get(entry, "")
        section = sections.get(entry, "")
        sig, body = _brace_body(section) if section else ("", [])
        is_isr = bool(getattr(fn, "is_isr", False))
        disp = rename_fn.get(entry, f"fn_0x{entry:04X}")
        title_at[entry] = disp
        lines.append(f"/* ── {disp} @ 0x{entry:04X} — {tech or status} {mark} ── */")
        if not body and not sig:
            lines.append("{")
            lines.append(f"    /* ? тело не поднято ни строгим, ни эвристическим треком */")
            lines.append("}")
            lines.append("")
            continue
        translit = tech != "strict_lift"
        body = _cleanup_body(body, translit=translit)
        if is_isr:
            # seed-присваивания регистров из параметров у настоящего ISR нет;
            # возвраты тела тоже не нужны
            body = [ln for ln in body
                    if not re.match(r"^\s*r\d+\s*=\s*in_r\d+\s*;\s*$", ln)
                    and not re.match(r"^\s*return\b[^;]*;\s*$", ln)]
            vec = vectors.get(entry)
            if vec:
                lines.append(f"ISR({vec}_vect)")
            else:
                lines.append(f"void {disp}(void)  /* ISR без известного вектора */")
            lines.append("{")
            lines += body
            lines.append("}")
        else:
            # сигнатура: убрать static, переименовать параметры и имя функции
            clean_sig = re.sub(r"^static\s+", "", sig.strip())
            clean_sig = re.sub(r"\bfn_0x[0-9A-Fa-f]+\b", disp, clean_sig) if entry in rename_fn else clean_sig
            clean_sig, body = _rename_vars(body, clean_sig)
            lines.append(clean_sig)
            lines.append("{")
            lines += body
            lines.append("}")
        lines.append("")
    # переименования функций в вызовах — после сборки тел
    if rename_fn:
        text = "\n".join(lines)
        for entry, disp in rename_fn.items():
            text = re.sub(rf"\bfn_0x{entry:04X}\b", disp, text)
        lines = text.splitlines()
    if not functions:
        lines.append("/* функций нет */")
    return "\n".join(lines) + "\n"
