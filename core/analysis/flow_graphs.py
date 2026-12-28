# core/analysis/flow_graphs.py
"""Графы реформы R6: вызовы, прерывания и блок-схема алгоритма функции.

Чистые данные поверх `IRProgram` (без Qt и без ASM-текста): существующий
`GraphWidget` умеет рисовать `GraphData`, поэтому эти билдеры отдают тот же
тип — GUI просто переключает источник данных (Call / Interrupts / CFG).

- Граф вызовов: корень reset + все функции, рёбра — прямые вызовы и
  разрешённые IR косвенные цели; рекурсивные функции помечены.
- Граф прерываний: корень — вектор (`vecN NAME`), узел — обработчик,
  дальше транзитивные вызовы обработчика. Пустой вектор (reti-заглушка)
  честно показан без обработчика.
- Блок-схема функции: базовые блоки CFG внутри одной функции с типами
  рёбер (fallthrough/branch/skip/call/return) и обратными рёбрами циклов.

Ни один граф не утверждает достижимость недостижимого кода: источники —
множества функций и рёбра IR, уже проверенные reachability-анализом.
"""
from __future__ import annotations

from typing import Any

from core.analysis.call_graph import GraphData, GraphEdge, GraphNode, layout_layered_graph
from core.analysis.ir_program import IRProgram, successor_addresses

_BRANCH_MNEMS = frozenset({
    "brbs", "brbc", "breq", "brne", "brcs", "brcc", "brlo", "brsh", "brmi", "brpl",
    "brvs", "brvc", "brlt", "brge", "brhs", "brhc",
    "sbrc", "sbrs", "sbic", "sbis", "cpse",
})
_JUMP_MNEMS = frozenset({"rjmp", "jmp", "ijmp", "eijmp"})
_CALL_MNEMS = frozenset({"rcall", "call", "icall", "eicall"})
_RETURN_MNEMS = frozenset({"ret", "reti"})


def _addr_hex(address: int) -> str:
    return f"0x{address:04X}"


def _node_id(entry: int) -> str:
    return f"fn_{entry:04X}"


def _function_nodes_and_edges(program: IRProgram) -> tuple[dict[str, GraphNode], list[GraphEdge]]:
    nodes: dict[str, GraphNode] = {}
    edges: list[GraphEdge] = []
    for entry, function in sorted(program.functions.items()):
        role = "entry" if function.is_reset else ("isr" if function.is_isr else "function")
        subtitle = _addr_hex(entry)
        if function.is_isr:
            subtitle += " ISR"
        if entry in program.functions and _is_recursive(program, entry):
            subtitle += " ↺ рекурсия"
        nodes[_node_id(entry)] = GraphNode(
            node_id=_node_id(entry),
            title=function.name[:28],
            subtitle=subtitle,
            body_lines=[f"{len(function.addresses)} инстр."],
            address_hex=_addr_hex(entry),
            role=role,
        )
    for entry, function in sorted(program.functions.items()):
        for callee in sorted(program.callees_of(entry)):
            if callee in program.functions and callee != entry:
                edges.append(GraphEdge(src=_node_id(entry), dst=_node_id(callee), kind="call"))
            elif callee == entry:
                edges.append(GraphEdge(src=_node_id(entry), dst=_node_id(entry), kind="call", weight=0))
    return nodes, edges


def _is_recursive(program: IRProgram, entry: int) -> bool:
    """Прямая/непрямая рекурсия через достижимые вызовы из entry (bounded DFS)."""
    seen: set[int] = set()
    stack = list(program.callees_of(entry))
    while stack:
        current = stack.pop()
        if current == entry:
            return True
        if current in seen or current not in program.functions:
            continue
        seen.add(current)
        stack.extend(program.callees_of(current))
    return False


def build_ir_call_graph(program: IRProgram) -> GraphData:
    """Граф вызовов из IR (в отличие от ASM-графа не зависит от AnalysisDB)."""
    nodes, edges = _function_nodes_and_edges(program)
    graph = GraphData(kind="call-ir", title=f"Граф вызовов · {program.mcu_type}")
    graph.nodes = nodes
    graph.edges = edges
    return layout_layered_graph(graph)


def build_interrupt_graph(program: IRProgram) -> GraphData:
    """Вектор прерывания → обработчик → транзитивные вызовы."""
    graph = GraphData(kind="interrupt", title=f"Прерывания · {program.mcu_type}")
    nodes, _all_edges = _function_nodes_and_edges(program)
    for node_id, node in list(nodes.items()):
        if node.role == "isr":
            graph.nodes[node_id] = node
    for vector in program.vectors:
        vector_id = f"vec_{vector.number}_{vector.name}"
        graph.nodes[vector_id] = GraphNode(
            node_id=vector_id,
            title=f"#{vector.number} {vector.name}"[:28],
            subtitle=_addr_hex(vector.address),
            body_lines=["нет обработчика (reti)" if vector.handler is None else "обрабатывает ниже"],
            address_hex=_addr_hex(vector.address),
            role="entry",
        )
        if vector.handler is not None and _node_id(vector.handler) in nodes:
            if _node_id(vector.handler) not in graph.nodes:
                graph.nodes[_node_id(vector.handler)] = nodes[_node_id(vector.handler)]
            graph.edges.append(GraphEdge(src=vector_id, dst=_node_id(vector.handler), kind="isr"))
    # Транзитивные вызовы от каждого обработчика (только уже входящие узлы).
    wanted = set(graph.nodes)
    for entry, function in sorted(program.functions.items()):
        if not function.is_isr:
            continue
        for callee in program.callees_of(entry):
            if _node_id(callee) in nodes and _node_id(callee) not in wanted:
                graph.nodes[_node_id(callee)] = nodes[_node_id(callee)]
                wanted.add(_node_id(callee))
    edges_by_pair = {(e.src, e.dst) for e in graph.edges}
    for entry, function in sorted(program.functions.items()):
        if _node_id(entry) not in graph.nodes:
            continue
        for callee in sorted(program.callees_of(entry)):
            if (_node_id(entry), _node_id(callee)) not in edges_by_pair and _node_id(callee) in graph.nodes:
                graph.edges.append(GraphEdge(src=_node_id(entry), dst=_node_id(callee), kind="call"))
                edges_by_pair.add((_node_id(entry), _node_id(callee)))
    return layout_layered_graph(graph)


def _edge_kind(program: IRProgram, function: Any, address: int, successor: int) -> str:
    record = program.records.get(address) or {}
    mnemonic = str(record.get("mnemonic", "")).lower()
    size = int(record.get("size_bytes") or 2)
    if mnemonic in _RETURN_MNEMS:
        return "return"
    if mnemonic in _CALL_MNEMS:
        return "call" if successor != address + size else "return-site"
    if mnemonic in _JUMP_MNEMS:
        return "jump"
    if mnemonic in _BRANCH_MNEMS:
        return "branch" if successor != address + size else "fallthrough"
    if successor == address + size:
        return "fallthrough"
    return "jump"


def build_cfg_blocks(program: IRProgram, entry: int) -> dict[str, Any]:
    """Базовые блоки и рёбра CFG одной функции (данные блок-схемы)."""
    function = program.functions.get(entry)
    if function is None:
        raise ValueError(f"Функции по адресу {_addr_hex(entry)} нет в IR-программе")
    body = list(function.addresses)
    body_set = set(body)
    if not body:
        return {"entry": _addr_hex(entry), "name": function.name, "blocks": [], "edges": []}

    leaders = {body[0]}
    for address in body:
        record = program.records.get(address) or {}
        mnemonic = str(record.get("mnemonic", "")).lower()
        size = int(record.get("size_bytes") or 2)
        for successor in successor_addresses(address, program.records, program.flash, function.indirect):
            if successor in body_set and successor != address + size:
                leaders.add(successor)
        if mnemonic in _RETURN_MNEMS | _JUMP_MNEMS:
            following = address + size
            if following in body_set:
                leaders.add(following)
        if mnemonic in _BRANCH_MNEMS | _CALL_MNEMS:
            following = address + size
            if following in body_set:
                leaders.add(following)

    ordered_leaders = sorted(leaders)
    blocks: list[dict[str, Any]] = []
    block_by_start: dict[int, dict[str, Any]] = {}
    for index, start in enumerate(ordered_leaders):
        end_bound = ordered_leaders[index + 1] if index + 1 < len(ordered_leaders) else None
        instructions: list[dict[str, Any]] = []
        address = start
        while address in body_set:
            if end_bound is not None and address >= end_bound:
                break
            record = program.records.get(address) or {}
            instructions.append({
                "address": _addr_hex(address),
                "mnemonic": str(record.get("mnemonic", "?")),
                "operands": list(record.get("operands", [])),
            })
            next_address = address + int(record.get("size_bytes") or 2)
            if next_address == address:
                break
            address = next_address
            record_mn = str(record.get("mnemonic", "")).lower()
            if record_mn in _RETURN_MNEMS | _JUMP_MNEMS:
                break
        block = {
            "id": f"block_{start:04X}",
            "start": _addr_hex(start),
            "end": str(instructions[-1]["address"]) if instructions else _addr_hex(start),
            "instructions": instructions,
            "title": _block_title(instructions),
        }
        blocks.append(block)
        block_by_start[start] = block

    edges: list[dict[str, Any]] = []
    for block in blocks:
        if not block["instructions"]:
            continue
        last_address = int(block["instructions"][-1]["address"], 16)
        record = program.records.get(last_address) or {}
        for successor in successor_addresses(last_address, program.records, program.flash, function.indirect):
            if successor not in block_by_start:
                edge = {"src": block["id"], "dst": None, "kind": _edge_kind(program, function, last_address, successor),
                        "dst_address": _addr_hex(successor), "target": "outside"}
            else:
                edge = {"src": block["id"], "dst": block_by_start[successor]["id"],
                        "kind": _edge_kind(program, function, last_address, successor),
                        "dst_address": _addr_hex(successor), "target": "block"}
            edges.append(edge)

    # Обратные рёбра (циклы): цель — блок с меньшим стартом внутри функции.
    starts = {b["id"]: int(b["start"], 16) for b in blocks}
    for edge in edges:
        if edge.get("dst") and starts.get(edge["dst"], 1 << 30) <= starts.get(edge["src"], -1):
            edge["is_back_edge"] = True
            edge["kind"] = "loop"

    return {
        "entry": _addr_hex(entry),
        "name": function.name,
        "is_isr": function.is_isr,
        "blocks": blocks,
        "edges": edges,
        "loop_edges": [e for e in edges if e.get("is_back_edge")],
    }


def _block_title(instructions: list[dict[str, Any]]) -> str:
    if not instructions:
        return "(пусто)"
    first = instructions[0]
    printable = " ".join([first["mnemonic"], *first.get("operands", [])]).strip()
    if len(instructions) > 1:
        printable += f"  … ({len(instructions)} инстр.)"
    return printable[:40]


def build_cfg_graph(program: IRProgram, entry: int) -> GraphData:
    """Блок-схема функции как GraphData для существующего GraphWidget."""
    cfg = build_cfg_blocks(program, entry)
    graph = GraphData(kind="cfg-ir", title=f"Блок-схема · {cfg['name']} ({cfg['entry']})")
    for block in cfg["blocks"]:
        body = [f"{ins['address']}: {ins['mnemonic']} {' '.join(ins.get('operands', []))}".rstrip()
                for ins in block["instructions"][:12]]
        if len(block["instructions"]) > 12:
            body.append(f"… ещё {len(block['instructions']) - 12}")
        graph.nodes[block["id"]] = GraphNode(
            node_id=block["id"],
            title=str(block["title"])[:28],
            subtitle=f"{block['start']}..{block['end']}",
            body_lines=body,
            address_hex=block["start"],
            role="entry" if block["start"] == cfg["entry"] else "function",
        )
    for edge in cfg["edges"]:
        if edge.get("dst"):
            graph.edges.append(GraphEdge(src=edge["src"], dst=edge["dst"],
                                         kind="loop" if edge.get("is_back_edge") else edge.get("kind", "jump")))
    return layout_layered_graph(graph)
