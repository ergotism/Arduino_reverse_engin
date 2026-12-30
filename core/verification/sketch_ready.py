"""Готовый Arduino-скетч из merged-тел + метки готовности.

Скетч собирается из тел merged-трека, а не из evidence в вакууме:
``setup()`` — тело reset (+ пре-цикловая часть main), ``loop()`` — тело
main (бесконечный цикл как есть), ISR — обёртки ``ISR(...)`` вокруг тел.
Метки: ``SKETCH_NOT_READY`` (нет тел / TODO / не собирается хостом),
``SKETCH_READY`` (все тела на месте, хост-синтаксис чист, TODO нет),
``SKETCH_VERIFIED`` (дополнительно DREAD PASS и каждая функция закрыта
SMT по блокам либо DREAD-2 сравнением). Бюджет flash/SRAM без avr-тулкита
не проверяется и честно помечается UNKNOWN, а не выдумывается.
"""
from __future__ import annotations

import re
from typing import Any, Optional

from core.verification.dread import host_syntax_check

LABEL_READY = "SKETCH_READY"
LABEL_VERIFIED = "SKETCH_VERIFIED"
LABEL_NOT_READY = "SKETCH_NOT_READY"

_FN_SIG_RE = re.compile(
    r"^(?P<sig>static\s+[\w:\*]+\s+fn_0x(?P<addr>[0-9A-Fa-f]+)\s*\((?P<params>[^)]*)\))\s*$", re.M)
_DECL_RE = re.compile(
    r"^\s*(?:static\s+)?(?:u?int8_t|u?int16_t|u?int32_t|int|unsigned|bool|char|long)\b[^;]*;\s*$")
_INF_LOOP_RE = re.compile(r"^\s*(?:for\s*\(\s*;\s*;\s*\)|while\s*\(\s*(?:1|true)\s*\))\s*\{?")
_RETURN_RE = re.compile(r"^return\b.*;\s*$")
_PROTO_RE = re.compile(r"^\s*static\s+[\w:\*]+\s+fn_0x([0-9A-Fa-f]+)\s*\([^)]*\)\s*;\s*$")
# метка, на которую есть goto в теле (петля диспетчеризации main)
_LOOP_TARGET_RE = re.compile(r"^\s*(L_[\w]+):\s*$")


def _brace_end(code: str, open_idx: int) -> int:
    """Индекс закрывающей ``}`` для ``{`` в open_idx (пропуск комментариев/строк)."""
    depth = 0
    i = open_idx
    n = len(code)
    state = None  # None | 'line' | 'block' | 'str' | 'char'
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


def _split_functions(code: str) -> tuple[str, dict[int, dict[str, Any]]]:
    """(пролог, {addr: {sig, params, body, section}}) по определениям fn_0x*."""
    functions: dict[int, dict[str, Any]] = {}
    prologue_end = len(code)
    for m in _FN_SIG_RE.finditer(code):
        addr = int(m.group("addr"), 16)
        open_idx = code.find("{", m.end())
        if open_idx < 0:
            continue
        close_idx = _brace_end(code, open_idx)
        start = m.start()
        # комментарии-шапка секции над сигнатурой (непрерывный блок //)
        lines_before = code[:start].splitlines(keepends=True)
        header = ""
        idx = len(lines_before) - 1
        collected = []
        while idx >= 0 and lines_before[idx].strip().startswith("//"):
            collected.append(lines_before[idx])
            idx -= 1
        if collected:
            header = "".join(reversed(collected))
            start = len(code[:start]) - len(header)
        functions[addr] = {
            "sig": m.group("sig"), "params": m.group("params").strip(),
            "body": code[open_idx + 1:close_idx],
            "section": code[start:close_idx + 1],
            "header": header,
        }
        prologue_end = min(prologue_end, start)
    return code[:prologue_end], functions


def _depths(lines: list[str]) -> list[int]:
    """Глубина вложенности скобок перед каждой строкой (внутри тела — 0)."""
    out = []
    depth = 0
    for line in lines:
        out.append(depth)
        depth += line.count("{") - line.count("}")
    return out


def _clean_body(body: str, *, drop_calls: set[int] = frozenset()) -> str:
    """Убрать top-level return и вызовы drop_calls; закрыть хвостовую метку ``;``."""
    lines = body.splitlines()
    depths = _depths(lines)
    kept = []
    for line, depth in zip(lines, depths):
        stripped = line.strip()
        if depth == 0 and _RETURN_RE.match(stripped):
            continue
        if depth == 0 and drop_calls:
            hit = False
            for addr in drop_calls:
                if re.search(rf"\bfn_0x{addr:04X}\s*\(", line) and stripped.endswith(";"):
                    hit = True
                    break
            if hit:
                continue
        kept.append(line)
    text = "\n".join(kept).strip("\n")
    meaningful = [ln.rstrip() for ln in text.splitlines() if ln.strip()]
    if meaningful and meaningful[-1].endswith(":"):
        text = text.rstrip() + "\n  ;\n"
    return text


def _ensure_labels(text: str) -> str:
    """Дописать заглушки меток для всех goto-целей без определения в тексте.

    После сплитов setup/loop и чистки тел часть определений может остаться
    в другой части; без заглушки скетч не компилируется («label used but
    not defined»). Заглушка в конце тела честна комментарием: переход
    ведёт к концу фрагмента, семантика цели вне фрагмента не перенесена.
    """
    targets: list[str] = []
    for m in re.finditer(r"\bgoto\s+(L_[\w]+)\s*;", text):
        if m.group(1) not in targets:
            targets.append(m.group(1))
    defined = set(re.findall(r"(?m)^\s*(L_[\w]+):", text))
    missing = [t for t in targets if t not in defined]
    if not missing:
        return text
    stubs = "\n".join(
        f"  {t}: ; /* цель вне перенесённого фрагмента тела */" for t in missing)
    return text.rstrip("\n") + "\n" + stubs + "\n"


def _loop_anchor_labels(body_lines: list[str], start: int) -> int | None:
    """Индекс бесконечной петли: for(;;)/while(1)/метка с goto на себя/диспетчер.

    Метка диспетчера main (`L: ... goto L;` в хвосте ветвей switch) —
    тоже бесконечная петля: код после неё в том же теле недостижим
    иначе как через неё; якорь такой метки даёт честный сплит
    setup=pre-loop / loop=хвост, даже если for(;;) в теле нет.
    """
    depths = _depths(body_lines)
    goto_targets = set(re.findall(r"\bgoto\s+(L_[\w]+)\s*;", "\n".join(body_lines)))
    for j in range(start, len(body_lines)):
        ln = body_lines[j]
        if depths[j] != 0:
            continue
        if _INF_LOOP_RE.match(ln):
            return j
        lm = _LOOP_TARGET_RE.match(ln)
        if lm and lm.group(1) in goto_targets:
            k = j + 1
            while k < len(body_lines) and (not body_lines[k].strip()
                                           or body_lines[k].strip().startswith("//")
                                           or body_lines[k].strip().startswith("/*")):
                k += 1
            if k < len(body_lines) and depths[k] == 0 \
                    and re.fullmatch(rf"goto\s+{re.escape(lm.group(1))}\s*;",
                                     body_lines[k].strip()):
                return j
            # диспетчер: метка, куда ветки возвращаются goto — петля тела
            if ln.strip()[:-1] in goto_targets:
                return j
    return None


def _split_main(body: str) -> tuple[str, str, str]:
    """(decls, pre_loop, loop_part): верхние объявления и тело по бесконечному циклу."""
    lines = body.splitlines()
    depths = _depths(lines)
    decls: list[str] = []
    rest_start = 0
    li = 0
    while li < len(lines):
        stripped = lines[li].strip()
        # Метку в начале тела НЕ пропускать: она — цель goto из остального
        # тела; пропуск терял определение («label used but not defined»).
        if not stripped or stripped.startswith("//") or stripped.startswith("/*"):
            li += 1
            continue
        if _DECL_RE.match(lines[li]):
            decls.append(lines[li])
            li += 1
            continue
        break
    rest_start = li
    loop_idx = _loop_anchor_labels(lines, rest_start)
    if loop_idx is None:
        pre = "\n".join(lines[rest_start:])
        return "\n".join(decls), pre, ""
    pre = "\n".join(lines[rest_start:loop_idx])
    loop_part = "\n".join(lines[loop_idx:])
    return "\n".join(decls), pre, loop_part


def _has_inf_loop(body: str) -> bool:
    lines = body.splitlines()
    depths = _depths(lines)
    return any(d == 0 and _INF_LOOP_RE.match(ln) for ln, d in zip(lines, depths))


def _find_main_addr(program, functions: dict, reset_addr: Optional[int]) -> Optional[int]:
    """main = функция, вызываемая из reset хвостом, либо по имени.

    Среди вызываемых из reset предпочитаем тело с бесконечным циклом
    (Arduino main: init(); for(;;) loop();) — первый вызов в reset чаще
    всего служебный хелпер (memcpy и т.п.), а не main.
    """
    if reset_addr is not None and reset_addr in functions:
        body = functions[reset_addr]["body"]
        called: list[int] = []
        for m in re.finditer(r"\bfn_0x([0-9A-Fa-f]+)\s*\(", body):
            addr = int(m.group(1), 16)
            if addr in functions and addr != reset_addr and addr not in called:
                called.append(addr)
        if called:
            with_loop = [a for a in called if _has_inf_loop(functions[a]["body"])]
            if with_loop:
                return with_loop[0]
            return called[0]
    for addr, fn in sorted(program.functions.items()):
        if "main" in str(fn.name).lower() and addr in functions:
            return addr
    return None


def _fmt_addr_list(addrs: list[int], limit: int = 8) -> str:
    """Адреса функций компактно: первые `limit` + счётчик остальных.

    Полный список на 90 функций в шапке скетча — шум: причина должна
    называть масштаб и примеры, полный перечень остаётся в поле
    unverified_functions результата.
    """
    shown = ", ".join(f"0x{a:04X}" for a in addrs[:limit])
    if len(addrs) > limit:
        shown += f" … и ещё {len(addrs) - limit}"
    return shown


def _short_skip_reason(text: str) -> str:
    """Категория причины пропуска DREAD-2 (для группировки в шапке)."""
    t = str(text)
    if "вызывает другие функции" in t:
        return "не листовые (вызывают другие функции)"
    if t.startswith("ширина возврата"):
        return "ширина возврата вне 1/2"
    if "TODO" in t:
        return "TODO в теле"
    if "нет тела/сигнатуры" in t:
        return "нет тела в кандидате"
    if "нет ret" in t:
        return "нет ret в IR"
    return t[:48]


def _dread_block_reasons(dread_report: Optional[dict]) -> list[str]:
    """Конкретные гейты, из-за которых DREAD != PASS (для шапки скетча).

    Глобальный вердикт DREAD складывается из трёх гейтов (DREAD-2 все
    PASS + мутации решены + coverage >= порога); общая фраза
    «DREAD=NOT_VERIFIED» пользователю не говорит, что именно блокирует,
    а DREAD-2 в пилоте сравнивает только листовые функции — причины
    пропуска остальных стоит называть группами.
    """
    if not dread_report:
        return ["DREAD не запускался — VERIFIED недоступен"]
    verdict = dread_report.get("verdict")
    d2 = dread_report.get("dread2") or {}
    d3 = dread_report.get("dread3") or {}
    parts = [f"DREAD={verdict or 'NOT_VERIFIED'}"]
    fn_counts: dict[str, int] = {}
    for f in (d2.get("functions") or {}).values():
        v = str(f.get("verdict") or "?")
        fn_counts[v] = fn_counts.get(v, 0) + 1
    if fn_counts:
        parts.append("DREAD-2: " + ", ".join(
            f"{k}={fn_counts[k]}" for k in sorted(fn_counts)))
    if d3:
        parts.append(f"DREAD-3 мутанты убито {d3.get('killed', '?')}"
                     f"/{d3.get('evaluated', '?')} (unknown {d3.get('unknown', '?')})")
    cov = dread_report.get("coverage_ratio")
    thr = (dread_report.get("thresholds") or {}).get("coverage")
    if isinstance(cov, (int, float)):
        parts.append(f"coverage {cov:.2f}"
                     + (f" < порога {thr}" if thr and cov < thr else ""))
    if d2.get("reason"):
        parts.append(str(d2["reason"])[:110])
    out = ["; ".join(parts) + " — VERIFIED недоступен"]
    skipped = d2.get("skipped") or {}
    if skipped:
        groups: dict[str, int] = {}
        for r in skipped.values():
            key = _short_skip_reason(str(r))
            groups[key] = groups.get(key, 0) + 1
        grouped = ", ".join(f"{k} ×{n}" for k, n in
                             sorted(groups.items(), key=lambda kv: -kv[1]))
        out.append(f"DREAD-2 не сравнивал функции ({len(skipped)}): {grouped}")
    return out


def _smt_verified_functions(smt_blocks: Optional[list]) -> set[int]:
    """Функции, у которых все не-UNKNOWN блоки SMT-PROVEN и есть хоть один PROVEN."""
    by_entry: dict[int, list[str]] = {}
    for b in smt_blocks or []:
        try:
            entry = int(str(b["entry"]), 0)
            by_entry.setdefault(entry, []).append(str(b["status"]))
        except (KeyError, TypeError, ValueError):
            continue
    out = set()
    for entry, statuses in by_entry.items():
        if "SMT_PROVEN" in statuses and all(s != "SMT_REFUTED" for s in statuses):
            out.add(entry)
    return out


def _strip_self_loop_tail(body: str) -> str:
    """Убрать хвостовую бесконечную петлю ``L: goto L;`` из тела loop()."""
    lines = body.splitlines()
    while lines and not lines[-1].strip():
        lines.pop()
    if not lines:
        return body
    m = re.fullmatch(r"goto\s+(L_[\w]+)\s*;", lines[-1].strip())
    if m:
        label = m.group(1)
        for i in range(len(lines) - 2, max(-1, len(lines) - 6), -1):
            if re.match(rf"^\s*{re.escape(label)}:\s*$", lines[i]):
                lines = lines[:i]
                while lines and not lines[-1].strip():
                    lines.pop()
                break
    return "\n".join(lines)


_SPLIT_DECL_RE = re.compile(
    r"^\s*(?P<type>(?:static\s+)?(?:u?int8_t|u?int16_t|u?int32_t|int|unsigned|bool|char|long))"
    r"\s+(?P<name>[A-Za-z_]\w*)\s*(?:=\s*[^;]+)?;\s*$")


def _split_setup_loop(decls_text: str, pre_loop: str, loop_part: str) -> tuple[str, str, list[str]]:
    """Разделить объявления монолита между setup() и loop().

    Локальная переменная main, присваиваемая в pre-loop части и читаемая
    в loop()-части, не может жить локальной в обеих функциях (значение
    setup-присваивания терялось): она выносится в file-scope global.
    Остальные объявления остаются локальными той функции, где читаются.
    Возвращает (setup_text, loop_text, строки глобалок).
    """
    parsed: list[tuple[str, Optional[str], Optional[str]]] = []
    for ln in (decls_text or "").splitlines():
        if not ln.strip():
            continue
        m = _SPLIT_DECL_RE.match(ln)
        parsed.append((ln, m.group("type"), m.group("name")) if m else (ln, None, None))

    def _assigned(text: str) -> set[str]:
        return set(re.findall(
            r"(?m)^\s*(?:\+\+|--)?([A-Za-z_]\w*)\s*(?:\+\+|--|[+\-*/%&|^]?=(?!=))", text))

    def _mentioned(text: str, name: str) -> bool:
        return re.search(rf"\b{re.escape(name)}\b", text) is not None

    assigned_pre = _assigned(pre_loop)
    # бесконечный цикл встречается в loop_part ДО первой ветки (хвост
    # goto-пузыря) — весь хвост целиком дублировать нельзя: loop()-часть
    # берём как есть (включая объявления инициализации), а setup()
    # получает только pre-loop + объявления; значения раздельных
    # инициализаций в setup не теряются — они в loop как есть.
    has_loop_anchor = bool(_loop_anchor_labels(loop_part.splitlines(), 0) is not None)
    setup_decls: list[str] = []
    loop_decls: list[str] = []
    globals_lines: list[str] = []
    if loop_part.strip() and not has_loop_anchor:
        # хвоста с петлёй нет: это НЕ loop()-якорь — тело целиком pre-loop
        # (loop_part сюда попадает только при уже разрезанном теле).
        # Возвращаем combined как setup; вызывающий код сам решает,
        # куда девать loop-часть (пусто) — setup_text содержит всё тело.
        combined = "\n".join(x for x in (decls_text + "\n" + pre_loop + "\n" + loop_part).splitlines() if x.strip())
        return combined, "", globals_lines
    for ln, typ, name in parsed:
        if name is None or typ is None:
            setup_decls.append(ln)
            continue
        in_pre = _mentioned(pre_loop, name)
        in_loop = _mentioned(loop_part, name)
        if in_loop and name in assigned_pre:
            typ_clean = typ.removeprefix("static ").strip()
            globals_lines.append(
                f"static {typ_clean} {name};"
                "  /* локальная main: setup() инициализирует, loop() читает */")
            continue
        if in_pre:
            setup_decls.append(ln)
        if in_loop:
            loop_decls.append(ln)
        if not in_pre and not in_loop:
            setup_decls.append(ln)
    # Unparsed decl lines (комментарии/макросы) — только в setup; парсибельные
    # loop-only объявления идут в loop, setup-only — в setup; ОБЩИЕ локальные
    # темпы (перезаписываются в loop до чтения) дублировать нельзя — их
    # предпочитаем иметь в loop (loop() исполняется бесконечно, setup — раз).
    setup_text = "\n".join(x for x in (setup_decls + ([pre_loop] if pre_loop.strip() else [])) if x.strip())
    loop_text = "\n".join(x for x in (loop_decls + ([loop_part] if loop_part.strip() else [])) if x.strip())
    # Общие локалы в обеих сторонах при общем значении — дубли недопустимы:
    # имена, уходящие в глобалку, уже исключены; остальные общие темпы
    # присутствуют и в setup, и в loop — это РАЗНЫЕ функции, дубли внутри
    # одного тела недопустимы только там (ниже). Здесь оставляем как есть.
    return setup_text, loop_text, globals_lines


def _dedup_decls_in_text(text: str) -> str:
    """Убрать повторные объявления одного имени внутри одного тела.

    Счётчик скобок — по телам функций: глобальное объявление не блокирует
    локальное с тем же именем; объявление локальной переменной внутри
    своей функции не даёт второго объявления той же функции.
    """
    seen: set[str] = set()
    out: list[str] = []
    depth = 0
    in_block_fb = False
    for ln in text.splitlines():
        m = _SPLIT_DECL_RE.match(ln)
        if m and depth >= 1:
            name = m.group("name")
            if name in seen:
                continue
            seen.add(name)
        out.append(ln)
        delta = ln.count("{") - ln.count("}")
        if ln.strip() == "{" and depth == 0:
            seen = set()
        depth = max(0, depth + delta)
        if depth == 0:
            seen = set()
        _ = in_block_fb
    return "\n".join(out)


def build_ready_sketch(program, merged_code: str, provenance: dict,
                       dread_report: Optional[dict] = None,
                       smt_blocks: Optional[list] = None, *,
                       check_host: bool = True,
                       classification: Any = None) -> dict[str, Any]:
    """Собирает скетч из merged-тел и выносит метку готовности.

    Если передана классификация (user_code), setup()/loop() берутся из
    пользовательских тел setup/loop напрямую — reset и main ядра в merged
    могут отсутствовать (фильтр/heuristic их исключил).
    """
    reasons: list[str] = []
    prologue, functions = _split_functions(merged_code)

    cls_setup = getattr(classification, "setup_addr", None) if classification else None
    cls_loop = getattr(classification, "loop_addr", None) if classification else None
    cls_user: Optional[set[int]] = (set(classification.user)
                                    if classification is not None else None)
    use_user_entries = (cls_user is not None and cls_setup in functions
                        and cls_loop in functions)

    reset_addr = next((a for a, fn in sorted(program.functions.items()) if fn.is_reset), None)
    if reset_addr is None or reset_addr not in functions:
        if not use_user_entries:
            reasons.append("нет тела reset (setup не из чего собрать)")
        reset_addr = None
    isr_addrs = {a for a, fn in program.functions.items()
                 if fn.is_isr and a in functions
                 and (cls_user is None or a in cls_user)}
    main_addr = (_find_main_addr(program, functions, reset_addr)
                 if not use_user_entries
                 else getattr(classification, "main_addr", None))
    if "TODO(native)" in merged_code:
        reasons.append("в телах есть TODO(native)")

    # Читаемая презентация тел ДО сплита setup/loop: сплит по сырым
    # SSA-именам выносил бы в глобалки переменные вида v_0x00E0_r28.
    # ISR-тела не трогаем: ниже для них seed/in_r-проверки по сырому виду.
    try:
        from core.analysis.readable_cpp import readable_body_lines

        for _addr, _info in functions.items():
            if _addr in isr_addrs:
                continue
            _sig, _body = readable_body_lines(
                _info["body"].splitlines(), _info["sig"])
            _info["sig"] = _sig
            _info["body"] = "\n".join(_body)
            _info["section"] = (
                _info.get("header", "") + _sig + "\n{\n" + _info["body"] + "\n}")
    except Exception:
        pass  # презентация не имеет права ломать сборку скетча
    shared_globals: list[str] = []

    # Код собираем всегда, когда есть тело reset: причины выше и ниже
    # только понижают метку (NOT_READY), но не опустошают скетч —
    # полуфабрикат с честной меткой полезнее пустого файла.
    code = ""
    buildable = use_user_entries or reset_addr is not None
    setup_label = f"reset @0x{reset_addr:04X}" if reset_addr is not None else "?"
    if buildable:
        vector_by_handler = {v.handler: v.name for v in program.vectors if v.handler is not None}
        if use_user_entries:
            transformed = {a for a in (cls_setup, cls_loop) if a is not None} | isr_addrs
        else:
            transformed = {a for a in (reset_addr, main_addr) if a is not None} | isr_addrs

        # Пролог: без ведущих status-комментариев и прототипов трансформированных тел.
        pro_lines = []
        seen_include = False
        for line in prologue.splitlines():
            if not seen_include and line.strip().startswith("//"):
                continue
            if line.strip().startswith("#include"):
                seen_include = True
            proto = _PROTO_RE.match(line)
            if proto and int(proto.group(1), 16) in transformed:
                continue
            pro_lines.append(line)
        prologue_text = "\n".join(pro_lines).strip("\n")

        parts: list[str] = []

        def add_helper(addr: int) -> None:
            parts.append(functions[addr]["section"].rstrip())

        helper_addrs = sorted(a for a in functions if a not in transformed)
        for addr in helper_addrs:
            add_helper(addr)

        # ISR-обёртки.
        isr_blocks: list[str] = []
        used_isr_macro = False
        for addr in sorted(isr_addrs):
            raw_body = functions[addr]["body"]
            # транслитерация ISR сеет локальные регистры из in_rXX-параметров;
            # у настоящего ISR аргументов нет — seed-присваивания убираем.
            raw_body = re.sub(r"^\s*(r\d+)\s*=\s*(in_\1|arg\w*)\s*;\s*$", "", raw_body, flags=re.M)
            if re.search(r"\bin_r\d+\b", raw_body):
                reasons.append(f"тело ISR @0x{addr:04X} ссылается на параметры in_r* — "
                               "нельзя честно завернуть в ISR(...)")
                continue
            # читаемая презентация сырого ISR-тела (прежний путь оставался
            # на транслитерации rN/_t: readable слой выключен для ISR выше)
            try:
                from core.analysis.readable_cpp import readable_body_lines

                _rsig, _rbody = readable_body_lines(
                    raw_body.splitlines(), functions[addr]["sig"])
                raw_body = "\n".join(_rbody)
            except Exception:
                pass
            body = _clean_body(raw_body)
            vec = vector_by_handler.get(addr)
            if vec:
                used_isr_macro = True
                isr_blocks.append(
                    f"/* ISR @0x{addr:04X} ({vec}) — тело merged-трека */\n"
                    f"ISR({vec}_vect)\n{{\n{body}\n}}")
            else:
                isr_blocks.append(
                    f"/* ISR @0x{addr:04X}: вектор неизвестен — оставлена обычной функцией */\n"
                    + functions[addr]["section"].rstrip())

        if use_user_entries:
            # setup()/loop() — тела пользовательских функций как есть:
            # рантайм Arduino (init/reset) при сборке в IDE сделает работу за нас.
            # setup()/loop() объявлены void — seed-присваивания из параметров
            # транслитерации (r24 = arg;) в них не компилируются; убираем
            # так же, как для ISR выше («222»: r24 = arg в setup()).
            def _strip_seeds(txt: str) -> str:
                return re.sub(r"^\s*(r\d+)\s*=\s*(in_\1|arg\w*)\s*;\s*$", "", txt, flags=re.M)

            if cls_setup == cls_loop:
                decls, pre_loop, loop_part = _split_main(
                    _strip_seeds(functions[cls_setup]["body"]))
                setup_joined, loop_joined, shared_globals = _split_setup_loop(
                    decls, pre_loop, loop_part)
                # _clean_body срезает return на глубине 0 — в setup-joined
                # return из исходного тела НЕ должен съедать хвост:
                # setup_text берём дословно (return здесь означает конец
                # pre-loop части монолита, не функции).
                setup_text = setup_joined
                if loop_part.strip():
                    loop_body = _clean_body(loop_joined)
                else:
                    loop_body = _clean_body(_strip_seeds(functions[cls_setup]["body"]))
                loop_label = (f"монолитный main @0x{cls_setup:04X} "
                              "(setup+loop в одной пользовательской функции)")
                setup_label = f"pre-loop часть @0x{cls_setup:04X}"
            else:
                setup_text = _strip_self_loop_tail(
                    _clean_body(_strip_seeds(functions[cls_setup]["body"])))
                loop_body = _strip_self_loop_tail(
                    _clean_body(_strip_seeds(functions[cls_loop]["body"])))
                loop_label = f"loop @0x{cls_loop:04X}"
                setup_label = f"setup @0x{cls_setup:04X}"
        elif main_addr is not None and main_addr != reset_addr:
            # setup(): reset без хвостового вызова main + pre-loop часть main.
            # Общие локалы reset-pre и main-decls: пересечение — глобалки;
            # pre-loop часть main добавляется БЕЗ объявлений в обеих
            # ветках (прежняя схема задваивала объявления в setup и loop).
            main_info = functions[main_addr]
            decls, pre_loop, loop_part = _split_main(main_info["body"])
            reset_decls, reset_pre, _reset_loop = _split_main(functions[reset_addr]["body"])
            _sd, _ld, shared_globals = _split_setup_loop(decls, pre_loop, loop_part)
            setup_chunks = [_clean_body(functions[reset_addr]["body"], drop_calls={main_addr})]
            if pre_loop.strip():
                pre_clean = _clean_body(pre_loop)
                if pre_clean.strip():
                    setup_chunks.append(
                        "  /* pre-loop часть main @0x{:04X} (инициализация до бесконечного цикла) */\n{}"
                        .format(main_addr, pre_clean))
            setup_text = "\n".join(setup_chunks)
            if loop_part.strip():
                loop_body = _ld
            else:
                loop_body = main_info["body"].strip("\n")
                # хвост перед бесконечным циклом сам не несёт объявлений,
                # loop-часть — только операторы: прибрать _clean_body
                loop_body = _clean_body(loop_body)
            loop_label = f"main @0x{main_addr:04X}"
        else:
            # Отдельного тела main нет: хвост reset после инициализации —
            # это и есть loop() (Arduino-core инлайнит main в reset).
            decls, pre_loop, loop_part = _split_main(functions[reset_addr]["body"])
            _sd, _ld, shared_globals = _split_setup_loop(decls, pre_loop, loop_part)
            setup_text = _clean_body(pre_loop)
            if loop_part.strip():
                loop_body = _ld
            else:
                loop_body = ""
                reasons.append(
                    "не найдено ни тела main, ни бесконечного цикла в хвосте "
                    "reset — loop() пуст")
            loop_body = _clean_body(loop_body)
            loop_label = (f"хвост reset @0x{reset_addr:04X} "
                          "(отдельное тело main не найдено)")

        macro_block = ""
        if used_isr_macro:
            macro_block = (
                "#ifndef ISR\n"
                "#define ISR(vec) static void sketch_isr_##vec(void)\n"
                "#endif\n\n")

        sketch_label = LABEL_READY  # уточнится ниже по верификации/хост-сборке
        globals_block = ""
        if shared_globals:
            globals_block = ("// Локальные переменные main, общие для setup() и loop().\n"
                             + "\n".join(shared_globals) + "\n")
        body_text = "\n\n".join(
            x for x in (prologue_text, macro_block.strip("\n"), globals_block.strip("\n"),
                        "\n\n".join(parts), "\n\n".join(isr_blocks)) if x.strip())
        setup_text = _ensure_labels(setup_text)
        loop_body = _ensure_labels(loop_body)
        code = (
            "// Скетч собран из тел merged-трека; метка готовности — ниже.\n"
            + body_text
            + f"\n\n/* setup(): {setup_label} */\nvoid setup(void)\n{{\n{setup_text}\n}}\n"
            + f"\n/* loop(): {loop_label} */\nvoid loop(void)\n{{\n{loop_body}\n}}\n"
        )
        _ = sketch_label

    # --- верификация по функциям -------------------------------------------------
    if cls_user is not None and smt_blocks:
        # SMT-блоки ядра/библиотек не должны ни закрывать, ни топить
        # пользовательский скетч (REFUTED в чужом коде — не отказ этого скетча).
        def _block_entry(b: Any) -> Optional[int]:
            try:
                return int(str(b.get("entry")), 0) if isinstance(b, dict) else None
            except (TypeError, ValueError):
                return None
        smt_blocks = [b for b in smt_blocks if _block_entry(b) in cls_user]
    smt_ok = _smt_verified_functions(smt_blocks)
    dread2_fns = ((dread_report or {}).get("dread2") or {}).get("functions") or {}
    verified: set[int] = set()
    unverified: list[int] = []
    for addr in sorted(functions):
        prov = provenance.get(addr, provenance.get(f"0x{addr:04X}", ""))
        d2 = dread2_fns.get(f"0x{addr:04X}") or {}
        if (prov == "strict_lift" and addr in smt_ok) or d2.get("verdict") == "PASS":
            verified.add(addr)
        else:
            unverified.append(addr)
    smt_refuted = any(str(b.get("status")) == "SMT_REFUTED"
                      for b in (smt_blocks or []) if isinstance(b, dict))
    dread_verdict = (dread_report or {}).get("verdict")

    host_ok: Optional[bool] = None
    host_out = ""
    if code and check_host and not reasons:
        host_ok, host_out = host_syntax_check(code)
        if host_ok is False:
            first_err = next((ln.strip() for ln in host_out.splitlines()
                              if "error:" in ln), host_out.strip().splitlines()[0] if host_out.strip() else "?")
            reasons.append(f"хост-сборка (g++ -fsyntax-only) не проходит: {first_err[:220]}")

    if reasons:
        label = LABEL_NOT_READY
    elif dread_verdict == "PASS" and not unverified and not smt_refuted:
        label = LABEL_VERIFIED
    else:
        label = LABEL_READY
        if unverified:
            reasons.append(
                f"функции без SMT/DREAD-2 закрытия ({len(unverified)}): "
                + _fmt_addr_list(unverified))
        if smt_refuted:
            reasons.append("есть SMT_REFUTED блоки")
    if dread_verdict != "PASS":
        # детали именно тех гейтов, которые держат глобальный вердикт
        reasons.extend(_dread_block_reasons(dread_report))

    notes: list[str] = []
    if classification is not None:
        if cls_user:
            notes.append(
                f"пользовательский код: {len(cls_user)} функций; тел ядра/"
                f"библиотек/загрузчика исключено {len(classification.excluded_addrs)} "
                "(подробно — code_map; полный вывод — ASM и --full-code)")
        for _d in (getattr(classification, "diagnostics", None) or [])[:3]:
            notes.append(f"классификация кода: {_d}")
    if host_ok is None:
        notes.append("хост-сборка не проверена (нет g++ в среде)")
    notes.append("бюджет flash/SRAM и сборка arduino-cli в этой среде не проверены (нет avr-тулкита)")
    if smt_blocks is None:
        notes.append("SMT по блокам не запускался — функция не может быть VERIFIED по SMT")

    if code:
        if use_user_entries:
            second = ("// setup()/loop() — пользовательские функции скетча; "
                      "ISR(...)=их обработчики; ядро подключает Arduino IDE.")
        else:
            second = "// setup()=reset, loop()=main-тело, ISR(...)=тела merged-трека."
        header = [
            f"// {label}: готовый скетч из тел merged-трека.",
            second,
        ]
        def _one_line(s: str) -> str:
            # причины могут содержать вывод g++ с переводами строк и путями —
            # каждая строка заголовка обязана оставаться одним комментарием
            return " ".join(str(s).split())[:300]

        for r in reasons:
            header.append(f"// НЕПОДТВЕРЖДЕНО/ОГРАНИЧЕНИЕ: {_one_line(r)}")
        for nt in notes:
            header.append(f"// СРЕДА: {_one_line(nt)}")
        first = code.splitlines()[0] if code.splitlines() else ""
        if first.startswith("// Скетч собран"):
            code = "\n".join(header) + "\n" + "\n".join(code.splitlines()[1:]) + "\n"
        else:
            code = "\n".join(header) + "\n" + code

    # финальный readable-проход по всему файлу: прототипы/вызовы/инклуды
    # выровнять, дубли объявлений в setup/loop убрать, goto-хвосты (если
    # остались) оставить как есть — диспетчеризацию мы не выдумываем.
    if code:
        try:
            from core.analysis.readable_cpp import readable_cpp_code as _rcc

            code = _dedup_decls_in_text(code)
            code = _rcc(code)
            code = _dedup_decls_in_text(code)
        except Exception:
            pass

    return {
        "label": label,
        "code": code,
        "reasons": reasons,
        "notes": notes,
        "verified_functions": [f"0x{a:04X}" for a in sorted(verified)],
        "unverified_functions": [f"0x{a:04X}" for a in unverified],
        "host_syntax": host_ok,
        "reset": (f"0x{reset_addr:04X}" if reset_addr is not None
                  else (f"0x{cls_setup:04X}" if cls_setup is not None else None)),
        "main": (f"0x{main_addr:04X}" if main_addr is not None
                 else (f"0x{cls_loop:04X}" if cls_loop is not None else None)),
        "setup": f"0x{cls_setup:04X}" if cls_setup is not None else None,
        "loop": f"0x{cls_loop:04X}" if cls_loop is not None else None,
        "user_code": (classification.summary()
                      if classification is not None else None),
        "isrs": [f"0x{a:04X}" for a in sorted(isr_addrs)],
    }
