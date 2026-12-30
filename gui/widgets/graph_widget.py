# gui/widgets/graph_widget.py
"""Интерактивный виджет графа вызовов (Call Graph) и CFG базовых блоков (Stage 6D)."""

from __future__ import annotations

import math
import re
from pathlib import Path
from typing import List, Optional, Tuple

from PySide6.QtCore import QPointF, QRectF, Qt, Signal
from PySide6.QtGui import QBrush, QColor, QFont, QImage, QPainter, QPainterPath, QPen, QWheelEvent
from PySide6.QtWidgets import (
    QCheckBox,
    QComboBox,
    QFileDialog,
    QGraphicsItem,
    QGraphicsPathItem,
    QGraphicsRectItem,
    QGraphicsScene,
    QGraphicsSimpleTextItem,
    QGraphicsView,
    QHBoxLayout,
    QLabel,
    QMessageBox,
    QPushButton,
    QSizePolicy,
    QVBoxLayout,
    QWidget,
)

from core.analysis.analysis_db import AnalysisDB
from core.analysis.call_graph import (
    GraphData,
    GraphEdge,
    GraphNode,
    build_call_graph,
    build_cfg_from_asm,
    filter_call_graph_neighborhood,
)
from gui.theme_manager import get_editor_palette
from core.i18n import tr


class _GraphView(QGraphicsView):
    """QGraphicsView с плавным масштабированием колёсиком мыши и перетаскиванием."""

    def __init__(self, scene: QGraphicsScene, parent: Optional[QWidget] = None):
        super().__init__(scene, parent)
        self.setRenderHint(QPainter.RenderHint.Antialiasing, True)
        self.setRenderHint(QPainter.RenderHint.TextAntialiasing, True)
        self.setDragMode(QGraphicsView.DragMode.ScrollHandDrag)
        self.setTransformationAnchor(QGraphicsView.ViewportAnchor.AnchorUnderMouse)
        self.setResizeAnchor(QGraphicsView.ViewportAnchor.AnchorViewCenter)

    def wheelEvent(self, event: QWheelEvent) -> None:
        delta = event.angleDelta().y()
        if delta == 0:
            return
        factor = 1.15 if delta > 0 else (1.0 / 1.15)
        self.apply_zoom(factor)

    def apply_zoom(self, factor: float) -> None:
        # Clamp the absolute view scale, not a separate multiplier. fitInView() can
        # make a large graph start far below 1.0; a relative 4.5x cap made it
        # impossible to zoom that graph back to readable size.
        current = abs(float(self.transform().m11())) or 1.0
        new_scale = current * factor
        if 0.015 <= new_scale <= 30.0:
            self.scale(factor, factor)

    def reset_zoom(self) -> None:
        self.resetTransform()


class _NodeItem(QGraphicsRectItem):
    """Интерактивный прямоугольный узел графа с двойным кликом."""

    def __init__(
        self,
        node: GraphNode,
        on_activate,
        on_select,
    ):
        super().__init__(0, 0, node.width, node.height)
        self.node = node
        self._on_activate = on_activate
        self._on_select = on_select
        self.setPos(node.x, node.y)
        self.setFlag(QGraphicsItem.GraphicsItemFlag.ItemIsSelectable, True)
        self.setCursor(Qt.CursorShape.PointingHandCursor)
        self.setZValue(2)
        self.setToolTip(f"{node.title}\n{node.subtitle}" if node.subtitle else node.title)

    def mousePressEvent(self, event) -> None:
        super().mousePressEvent(event)
        if self._on_select:
            self._on_select(self.node.node_id)

    def mouseDoubleClickEvent(self, event) -> None:
        super().mouseDoubleClickEvent(event)
        if self._on_activate and self.node.address_hex:
            self._on_activate(self.node.address_hex)


class GraphWidget(QWidget):
    """Панель интерактивного графа вызовов (Call Graph) и CFG функции."""

    address_selected = Signal(str)

    def __init__(self, parent: Optional[QWidget] = None, *, theme_name: str = "dark"):
        super().__init__(parent)
        self._db: Optional[AnalysisDB] = None
        self._raw_asm: str = ""
        self._theme = theme_name
        self._pal = get_editor_palette(theme_name)
        self._full_call_graph: Optional[GraphData] = None
        self._current_graph: GraphData = GraphData()
        self._edge_items: List[Tuple[GraphEdge, QGraphicsPathItem]] = []
        self._node_items: dict[str, _NodeItem] = {}
        self._selected_node_id: str = ""
        self._data_dirty = False

        self.setMinimumWidth(260)
        lay = QVBoxLayout(self)
        lay.setContentsMargins(4, 4, 4, 4)
        lay.setSpacing(4)

        _btn_css = "padding: 2px 6px; font-size: 11px;"
        bar1 = QHBoxLayout()
        bar1.setSpacing(4)
        self.cmb_mode = QComboBox()
        self.cmb_mode.addItem("Call Graph", "call")
        self.cmb_mode.addItem("CFG функции", "cfg")
        self.cmb_mode.addItem("Вызовы (IR)", "call_ir")
        self.cmb_mode.addItem("Прерывания (IR)", "interrupt")
        self.cmb_mode.addItem("Блок-схема (IR)", "cfg_ir")
        self.cmb_mode.currentIndexChanged.connect(self._on_controls_changed)

        self.cmb_func = QComboBox()
        self.cmb_func.setMinimumWidth(90)
        self.cmb_func.setSizeAdjustPolicy(QComboBox.SizeAdjustPolicy.AdjustToMinimumContentsLengthWithIcon)
        self.cmb_func.setMinimumContentsLength(10)
        self.cmb_func.setEditable(True)
        self.cmb_func.setInsertPolicy(QComboBox.InsertPolicy.NoInsert)
        self.cmb_func.currentIndexChanged.connect(self._on_controls_changed)

        bar1.addWidget(self.cmb_mode)
        bar1.addWidget(QLabel("Ф-ция:"))
        bar1.addWidget(self.cmb_func, 1)
        lay.addLayout(bar1)

        bar2 = QHBoxLayout()
        bar2.setSpacing(4)
        self.cmb_depth = QComboBox()
        self.cmb_depth.addItem("Весь", 0)
        self.cmb_depth.addItem("Глуб. 1", 1)
        self.cmb_depth.addItem("Глуб. 2", 2)
        self.cmb_depth.addItem("Глуб. 3", 3)
        self.cmb_depth.setCurrentIndex(2)
        self.cmb_depth.setToolTip("Глубина окрестности выбранной функции в Call Graph")
        self.cmb_depth.currentIndexChanged.connect(self._on_controls_changed)

        self.chk_hide_iso = QCheckBox("Без один.")
        self.chk_hide_iso.setToolTip("Скрыть изолированные функции без вызовов")
        self.chk_hide_iso.setChecked(True)
        self.chk_hide_iso.stateChanged.connect(self._rebuild_and_render)

        self.btn_refresh = QPushButton("Обнов.")
        self.btn_refresh.setStyleSheet(_btn_css)
        self.btn_refresh.setToolTip("Перестроить граф")
        self.btn_refresh.clicked.connect(self._rebuild_and_render)
        self.btn_focus = QPushButton("Окрестность")
        self.btn_focus.setStyleSheet(_btn_css)
        self.btn_focus.setToolTip("Оставить только соседей выбранной функции (глубина 1)")
        self.btn_focus.clicked.connect(self.focus_selected)
        self.btn_fit = QPushButton("Вписать")
        self.btn_fit.setStyleSheet(_btn_css)
        self.btn_fit.clicked.connect(self.fit_graph)
        self.btn_zoom_out = QPushButton("−")
        self.btn_zoom_out.setStyleSheet(_btn_css)
        self.btn_zoom_out.setToolTip("Уменьшить граф")
        self.btn_zoom_out.clicked.connect(lambda: self.view.apply_zoom(1.0 / 1.2))
        self.btn_zoom_in = QPushButton("+")
        self.btn_zoom_in.setStyleSheet(_btn_css)
        self.btn_zoom_in.setToolTip("Увеличить граф")
        self.btn_zoom_in.clicked.connect(lambda: self.view.apply_zoom(1.2))
        self.btn_dot = QPushButton(".dot")
        self.btn_dot.setStyleSheet(_btn_css)
        self.btn_dot.setToolTip("Экспортировать в Graphviz DOT")
        self.btn_dot.clicked.connect(self.export_dot)
        self.btn_png = QPushButton("PNG")
        self.btn_png.setStyleSheet(_btn_css)
        self.btn_png.setToolTip("Сохранить изображение графа")
        self.btn_png.clicked.connect(self.export_png)

        bar2.addWidget(self.cmb_depth)
        bar2.addWidget(self.chk_hide_iso)
        bar2.addStretch()
        bar2.addWidget(self.btn_zoom_out)
        bar2.addWidget(self.btn_zoom_in)
        bar2.addWidget(self.btn_refresh)
        bar2.addWidget(self.btn_focus)
        bar2.addWidget(self.btn_fit)
        bar2.addWidget(self.btn_dot)
        bar2.addWidget(self.btn_png)
        lay.addLayout(bar2)

        self.scene = QGraphicsScene(self)
        self.view = _GraphView(self.scene, self)
        lay.addWidget(self.view, 1)

        self.lbl_status = QLabel("Граф пуст. Выполните дизассемблирование и автоанализ.")
        self.lbl_status.setWordWrap(True)
        self.lbl_status.setSizePolicy(QSizePolicy.Policy.Ignored, QSizePolicy.Policy.Preferred)
        lay.addWidget(self.lbl_status)

        self.apply_theme(theme_name)

    def apply_theme(self, theme_name: str) -> None:
        self._theme = theme_name
        self._pal = get_editor_palette(theme_name)
        self.scene.setBackgroundBrush(QBrush(QColor(self._pal["editor_bg"])))
        self.lbl_status.setStyleSheet(f"font-size: 11px; color: {self._pal['text_muted']};")
        self._render_graph(self._current_graph)

    def set_data(self, db: Optional[AnalysisDB], raw_asm: str) -> None:
        self._db = db
        self._raw_asm = raw_asm or ""
        self._data_dirty = True
        # The graph tab starts hidden. Constructing its scene for every analysis
        # update wastes time and memory when the user never opens the graph.
        if self.isVisible():
            self._refresh_data()

    def showEvent(self, event) -> None:
        super().showEvent(event)
        if self._data_dirty:
            self._refresh_data()

    def _refresh_data(self) -> None:
        self._data_dirty = False
        self._populate_func_combo()
        self._rebuild_and_render()

    def show_function_cfg(self, func_name_or_addr: str) -> None:
        """Переключает виджет в режим CFG для указанной функции."""
        if self._data_dirty:
            self._refresh_data()
        self.cmb_mode.blockSignals(True)
        self.cmb_mode.setCurrentIndex(1)
        self.cmb_mode.blockSignals(False)
        self.cmb_func.blockSignals(True)
        idx = self.cmb_func.findData(func_name_or_addr)
        if idx < 0:
            for i in range(self.cmb_func.count()):
                if func_name_or_addr in self.cmb_func.itemText(i):
                    idx = i
                    break
        if idx >= 0:
            self.cmb_func.setCurrentIndex(idx)
        else:
            self.cmb_func.setEditText(func_name_or_addr)
        self.cmb_func.blockSignals(False)
        self._on_controls_changed()

    def _populate_func_combo(self) -> None:
        prev = self.cmb_func.currentData() or self.cmb_func.currentText()
        self.cmb_func.blockSignals(True)
        self.cmb_func.clear()
        self.cmb_func.addItem("(все функции)", "")
        if self._db is not None:
            for ah, fn in sorted(self._db.functions.items(), key=lambda kv: kv[1].address):
                rn = self._db.resolve_function_name(ah)
                eff = str(rn.get("name") or fn.original_name) if isinstance(rn, dict) else fn.original_name
                self.cmb_func.addItem(f"{eff} ({ah})", ah)
        if prev:
            idx = self.cmb_func.findData(prev)
            if idx >= 0:
                self.cmb_func.setCurrentIndex(idx)
        self.cmb_func.blockSignals(False)

    def _rebuild_and_render(self) -> None:
        self._full_call_graph = None
        if self._db is not None:
            self._full_call_graph = build_call_graph(
                self._db, self._raw_asm, hide_isolated=self.chk_hide_iso.isChecked()
            )
            # Если скрытие одиночных оставило пусто, покажем все
            if not self._full_call_graph.nodes and self._db.functions:
                self._full_call_graph = build_call_graph(self._db, self._raw_asm, hide_isolated=False)
        self._on_controls_changed()

    def _ir_program(self):
        """IR-программа для IR-режимов графа (кэш по ASM+MCU)."""
        cache_key = (hash(self._raw_asm or ""), str(getattr(self._db, "mcu_type", "") or ""))
        if getattr(self, "_ir_cache_key", None) == cache_key:
            return getattr(self, "_ir_cache_program", None)
        program = None
        if self._raw_asm.strip() and self._db is not None:
            try:
                from core.analysis.ir_program import build_ir_program
                from core.mcu_profiles import get_mcu_profile
                raw_mcu = str(getattr(self._db, "mcu_type", "") or "").strip()
                mcu = raw_mcu.lower() or "atmega328p"
                if not get_mcu_profile(mcu):
                    # db может хранить FQBN/имя платы/регистр отличный от канонического
                    # ключа профиля (например, "ATmega2560" или "arduino:avr:mega").
                    m = re.search(r"(atmega\d+p?|attiny\d+)", mcu)
                    if m and get_mcu_profile(m.group(1)):
                        mcu = m.group(1)
                profile = get_mcu_profile(mcu) or {}
                f_cpu = int(profile.get("f_cpu", 16_000_000))
                names = {}
                for ah, fn in self._db.functions.items():
                    try:
                        names[int(ah, 16)] = str(fn.original_name)
                    except (TypeError, ValueError):
                        continue
                program = build_ir_program(self._raw_asm, mcu_type=mcu, f_cpu=f_cpu,
                                           function_names=names or None)
            except Exception:
                program = None
        self._ir_cache_key = cache_key
        self._ir_cache_program = program
        return program

    def _on_controls_changed(self) -> None:
        mode = str(self.cmb_mode.currentData() or "call")
        is_call = mode == "call"
        self.cmb_depth.setVisible(is_call)
        self.chk_hide_iso.setVisible(is_call)

        sel_data = str(self.cmb_func.currentData() or "").strip()
        sel_text = self.cmb_func.currentText().strip()
        target = sel_data or ("" if sel_text == "(все функции)" else sel_text.split(" (")[0])

        self._empty_reason = ""
        if mode in ("call_ir", "interrupt", "cfg_ir"):
            gd = self._ir_graph(mode, target)
        elif is_call:
            base = self._full_call_graph or GraphData(kind="call")
            depth = int(self.cmb_depth.currentData() or 0)
            if target and target in base.nodes and depth > 0:
                gd = filter_call_graph_neighborhood(base, target, depth=depth)
            else:
                gd = base
        else:
            if not target and self._db and self._db.functions:
                # По умолчанию — точка входа программы, а не первая функция по
                # адресу: ею часто оказывается таблица векторов sub_0000,
                # чей CFG по построению без внутренних рёбер.
                preferred = ("reset_handler", "main", "setup", "loop")
                chosen = None
                for ah, fn in self._db.functions.items():
                    rn = self._db.resolve_function_name(ah)
                    eff = str(rn.get("name") or fn.original_name) if isinstance(rn, dict) else fn.original_name
                    if eff in preferred or fn.original_name in preferred:
                        chosen = ah
                        break
                if chosen is None:
                    entries = [f for f in self._db.functions.values() if f.is_entry and f.address != 0]
                    if entries:
                        chosen = min(entries, key=lambda f: f.address).address_hex
                if chosen is None:
                    sized = [f for f in self._db.functions.values() if f.size]
                    if sized:
                        chosen = max(sized, key=lambda f: f.size).address_hex
                if chosen is None:
                    chosen = min(self._db.functions.values(), key=lambda f: f.address).address_hex
                target = chosen
            gd = build_cfg_from_asm(self._raw_asm, target, db=self._db) if target else GraphData(kind="cfg")

        self._current_graph = gd
        self._selected_node_id = ""
        self._render_graph(gd)
        self.fit_graph()

    def _ir_graph(self, mode: str, target: str) -> GraphData:
        """IR-режимы из IR-программы; пустой граф с честным статусом при недоступности."""
        program = self._ir_program()
        if program is None:
            if not (self._raw_asm or "").strip():
                detail = "нет ASM: сначала выполните дизассемблирование прошивки"
            elif self._db is None:
                detail = "нет AnalysisDB: сначала выполните анализ"
            else:
                detail = ("профиль MCU не найден или архитектура не AVR "
                          f"(mcu_type={getattr(self._db, 'mcu_type', '')!r})")
            self._empty_reason = f"IR недоступна: {detail}."
            return GraphData(kind=mode)
        try:
            from core.analysis.flow_graphs import (
                build_cfg_graph, build_interrupt_graph, build_ir_call_graph,
            )
            if mode == "interrupt":
                gd = build_interrupt_graph(program)
            elif mode == "call_ir":
                gd = build_ir_call_graph(program)
            else:  # cfg_ir: цель — имя или адрес из комбо/строки функции
                entry = None
                text = (target or "").strip()
                if text:
                    for addr, fn in program.functions.items():
                        if fn.name == text or f"0x{addr:04X}".lower() == text.lower() or text.lower() in fn.name.lower():
                            entry = addr
                            break
                    if entry is None:
                        try:
                            parsed_addr = int(text, 16)
                        except ValueError:
                            parsed_addr = None
                        if parsed_addr is not None:
                            for cand in (parsed_addr, parsed_addr * 2, parsed_addr // 2):
                                if cand in program.functions:
                                    entry = cand
                                    break
                if entry is None or entry not in program.functions:
                    if program.reset_address in program.functions:
                        entry = program.reset_address
                    elif program.functions:
                        entry = min(program.functions)
                gd = build_cfg_graph(program, entry) if entry is not None else GraphData(kind=mode)
            if not gd.nodes:
                problems = "; ".join(list(getattr(program, "problems", []) or [])[:2])
                self._empty_reason = (
                    f"IR-программа без функций "
                    f"(функций={len(program.functions)}, векторов={len(program.vectors)}"
                    + (f"; {problems}" if problems else "") + ")."
                )
            return gd
        except Exception as exc:
            self._empty_reason = f"IR-граф не построен: {exc}"
            return GraphData(kind=mode)

    def _role_border_color(self, role: str) -> str:
        return {
            "entry": self._pal["accent"],
            "isr": self._pal["hl_warning"],
            "library": self._pal["text_muted"],
            "user": self._pal["hl_number"],
            "bb": self._pal["hl_label"],
            "normal": self._pal["accent_text"],
        }.get(role, self._pal["border_strong"])

    def _render_graph(self, gd: GraphData) -> None:
        self.scene.clear()
        self._edge_items.clear()
        self._node_items.clear()
        if not gd.nodes:
            self.lbl_status.setText(getattr(self, "_empty_reason", "") or "Нет узлов для отображения.")
            return

        title_font = QFont("Consolas", 10, QFont.Weight.Bold)
        sub_font = QFont("Consolas", 9)
        body_font = QFont("Consolas", 9)

        # 1) Рёбра — маршруты с треками считаются одним проходом (см. _compute_edge_routes)
        routes = self._compute_edge_routes(gd)
        for ed, route in zip(gd.edges, routes):
            if route is None:
                continue
            points, tip, angle = route
            path = QPainterPath()
            path.moveTo(points[0])
            for pt in points[1:]:
                path.lineTo(pt)
            # Стрелка
            arrow_len = 8.0
            p1 = QPointF(tip.x() - arrow_len * math.cos(angle - 0.45), tip.y() - arrow_len * math.sin(angle - 0.45))
            p2 = QPointF(tip.x() - arrow_len * math.cos(angle + 0.45), tip.y() - arrow_len * math.sin(angle + 0.45))
            path.moveTo(tip)
            path.lineTo(p1)
            path.moveTo(tip)
            path.lineTo(p2)

            pitem = self.scene.addPath(path, self._edge_pen(ed, highlighted=False))
            pitem.setZValue(1)
            self._edge_items.append((ed, pitem))

        # 2) Узлы
        surf_bg = QColor(self._pal["surface_hover"])
        fg_col = QColor(self._pal["text"])
        muted_col = QColor(self._pal["text_muted"])

        for nd in gd.nodes.values():
            rect = _NodeItem(nd, self._activate_addr, self._select_node)
            rect.setBrush(QBrush(surf_bg))
            rect.setPen(QPen(QColor(self._role_border_color(nd.role)), 2.0))
            self.scene.addItem(rect)
            self._node_items[nd.node_id] = rect

            t = QGraphicsSimpleTextItem(nd.title, rect)
            t.setFont(title_font)
            t.setBrush(QBrush(fg_col))
            t.setPos(8, 6)

            y_cur = 22.0
            if nd.subtitle:
                st = QGraphicsSimpleTextItem(nd.subtitle, rect)
                st.setFont(sub_font)
                st.setBrush(QBrush(muted_col))
                st.setPos(8, y_cur)
                y_cur += 14.0

            for bl in nd.body_lines:
                bi = QGraphicsSimpleTextItem(bl, rect)
                bi.setFont(body_font)
                bi.setBrush(QBrush(fg_col))
                bi.setPos(8, y_cur)
                y_cur += 15.0

        br = self.scene.itemsBoundingRect().adjusted(-60, -60, 60, 60)
        self.scene.setSceneRect(br)
        trunc = " (усечено до лимита)" if gd.truncated else ""
        self.lbl_status.setText(
            f"{gd.title} — узлов: {len(gd.nodes)}, рёбер: {len(gd.edges)}{trunc}. "
            "Двойной клик по узлу → переход в ASM."
        )

    def _edge_pen(self, ed: GraphEdge, *, highlighted: bool) -> QPen:
        col_hex = {
            "true": self._pal["hl_number"],
            "false": self._pal["hl_warning"],
            "uncond": self._pal["text_muted"],
            "call": self._pal["accent_text"],
        }.get(ed.kind, self._pal["text_muted"])
        col = QColor(col_hex)
        if not highlighted and self._selected_node_id:
            col.setAlpha(110)
        pen = QPen(col, 3.2 if highlighted else 2.0)
        pen.setCapStyle(Qt.PenCapStyle.RoundCap)
        if ed.is_back_edge:
            pen.setStyle(Qt.PenStyle.DashLine)
        return pen

    def _compute_edge_routes(self, gd: GraphData) -> list:
        """Маршруты всех рёбер под прямым углом, по одному на ребро gd.edges
        (None — ребро с отсутствующим узлом): (points, tip, angle).

        Прямые рёбра (цель ниже): выход из источника в СВОЮ дорожку канала под
        его рядом, вертикаль по свободной от блоков дорожке между колонками
        (для соседних рядов — сразу в центр цели), вход в цель через СВОЮ
        дорожку канала над её рядом. Дорожки распределяются по числу рёбер в
        канале с сохранением порядка следования, поэтому горизонтали не
        слипаются, связи не проходят сквозь блоки и пересекаются минимально.
        Обратные рёбра/self-loop — ортогональными полосами справа за пределами
        всех блоков."""
        nodes = gd.nodes
        routes: list = [None] * len(gd.edges)
        if not nodes:
            return routes
        bands = sorted({(round(n.y, 1), round(n.y + n.height, 1)) for n in nodes.values()})
        band_of: dict[str, int] = {}
        for nid, n in nodes.items():
            band_of[nid] = next((i for i, (top, _b) in enumerate(bands) if abs(n.y - top) < 0.6), 0)

        def gap_y(band_i: int, frac: float) -> float:
            """Y в канале ПОСЛЕ ряда band_i (между band_i и band_i+1)."""
            b0 = bands[band_i][1]
            t1 = bands[band_i + 1][0]
            return b0 + (t1 - b0) * frac

        def cx(n: GraphNode) -> float:
            return n.x + n.width / 2.0

        def finish(idx: int, pts: list, tip: QPointF, angle: float) -> None:
            deduped = []
            for pt in pts:
                if not deduped or abs(pt.x() - deduped[-1].x()) > 0.01 or abs(pt.y() - deduped[-1].y()) > 0.01:
                    deduped.append(pt)
            routes[idx] = (deduped, tip, angle)

        global_left = min(n.x for n in nodes.values()) - 40.0
        global_right = max(n.x + n.width for n in nodes.values()) + 40.0
        back_lanes: dict[str, int] = {}

        def next_lane(src_id: str) -> int:
            lane = back_lanes.get(src_id, 0)
            back_lanes[src_id] = lane + 1
            return lane

        forward: list = []   # (idx, u, v) цель строго ниже
        same_row: list = []  # (idx, u, v) один ряд
        for idx, ed in enumerate(gd.edges):
            u = nodes.get(ed.src)
            v = nodes.get(ed.dst)
            if u is None or v is None:
                continue
            if u.node_id == v.node_id:  # self-loop справа от узла
                lane = next_lane(u.node_id)
                rx = u.x + u.width + 26.0 + lane * 20.0
                p0 = QPointF(u.x + u.width, u.y + u.height * 0.3)
                p3 = QPointF(v.x + v.width, v.y + v.height * 0.7)
                finish(idx, [p0, QPointF(rx, p0.y()), QPointF(rx, p3.y()), p3], p3, math.pi)
            elif ed.is_back_edge or band_of[v.node_id] < band_of[u.node_id]:
                lane = next_lane(u.node_id)
                rx = global_right + 30.0 + lane * 20.0
                p0 = QPointF(u.x + u.width, u.y + u.height * 0.5)
                p3 = QPointF(v.x + v.width, v.y + v.height * 0.5)
                finish(idx, [p0, QPointF(rx, p0.y()), QPointF(rx, p3.y()), p3], p3, math.pi)
            elif band_of[v.node_id] == band_of[u.node_id]:
                same_row.append((idx, u, v))
            else:
                forward.append((idx, u, v))

        # Дорожки выхода: канал под рядом источника, порядок — по центру цели
        exit_y: dict[int, float] = {}
        by_src_band: dict[int, list] = {}
        for idx, u, v in forward:
            by_src_band.setdefault(band_of[u.node_id], []).append((idx, u, v))
        for band_i, items in by_src_band.items():
            items.sort(key=lambda it: (cx(it[2]), it[2].node_id, it[0]))
            n = len(items)
            for k, (idx, u, _v) in enumerate(items):
                if band_i + 1 < len(bands):
                    exit_y[idx] = gap_y(band_i, (k + 1) / (n + 1))
                else:
                    exit_y[idx] = u.y + u.height + 24.0 + k * 16.0

        # Дорожки входа: канал над рядом цели, порядок — по центру источника
        entry_y: dict[int, float] = {}
        by_dst_band: dict[int, list] = {}
        for idx, u, v in forward:
            by_dst_band.setdefault(band_of[v.node_id], []).append((idx, u, v))
        for band_i, items in by_dst_band.items():
            items.sort(key=lambda it: (cx(it[1]), it[1].node_id, it[0]))
            n = len(items)
            for k, (idx, _u, v) in enumerate(items):
                if band_i >= 1:
                    entry_y[idx] = gap_y(band_i - 1, (k + 1) / (n + 1))
                else:
                    entry_y[idx] = v.y - 24.0 - (n - k) * 16.0

        # Вертикальные дорожки для длинных рёбер: свободные от блоков интервалы x
        track_x: dict[int, float] = {}
        long_edges = [(i, u, v) for i, u, v in forward
                      if band_of[v.node_id] > band_of[u.node_id] + 1]
        if long_edges:
            chosen: dict[int, tuple] = {}
            for idx, u, v in long_edges:
                forbidden = sorted(
                    (n.x - 8.0, n.x + n.width + 8.0)
                    for n in nodes.values()
                    if band_of[u.node_id] < band_of[n.node_id] < band_of[v.node_id]
                )
                free: list = []
                cur = global_left
                for lo, hi in forbidden:
                    if lo > cur:
                        free.append((cur, lo))
                    cur = max(cur, hi)
                if cur < global_right:
                    free.append((cur, global_right))
                if not free:
                    free = [(global_left, global_right)]
                target = cx(v)
                interval = min(free, key=lambda iv: 0.0 if iv[0] <= target <= iv[1]
                               else min(abs(target - iv[0]), abs(target - iv[1])))
                chosen[idx] = interval
            by_interval: dict[tuple, list] = {}
            for idx, u, v in long_edges:
                by_interval.setdefault(chosen[idx], []).append((idx, u, v))
            for (lo, hi), items in by_interval.items():
                items.sort(key=lambda it: (cx(it[2]), it[2].node_id, it[0]))
                n = len(items)
                usable_lo, usable_hi = lo + 10.0, hi - 10.0
                if usable_hi < usable_lo:
                    usable_lo = usable_hi = (lo + hi) / 2.0
                for k, (idx, _u, v) in enumerate(items):
                    if n == 1:
                        track_x[idx] = min(max(cx(v), usable_lo), usable_hi)
                    else:
                        track_x[idx] = usable_lo + (usable_hi - usable_lo) * k / (n - 1)

        for idx, u, v in forward:
            p0 = QPointF(cx(u), u.y + u.height)
            p3 = QPointF(cx(v), v.y)
            if band_of[v.node_id] == band_of[u.node_id] + 1:
                ey = entry_y[idx]
                finish(idx, [p0, QPointF(p0.x(), ey), QPointF(p3.x(), ey), p3], p3, math.pi / 2.0)
            else:
                ex_y, en_y, tx = exit_y[idx], entry_y[idx], track_x[idx]
                finish(idx, [p0, QPointF(p0.x(), ex_y), QPointF(tx, ex_y),
                             QPointF(tx, en_y), QPointF(p3.x(), en_y), p3], p3, math.pi / 2.0)

        # Тот же ряд: обход снизу по своей дорожке в канале под рядом
        by_band_same: dict[int, list] = {}
        for idx, u, v in same_row:
            by_band_same.setdefault(band_of[u.node_id], []).append((idx, u, v))
        for band_i, items in by_band_same.items():
            items.sort(key=lambda it: (min(cx(it[1]), cx(it[2])), it[0]))
            n = len(items)
            for k, (idx, u, v) in enumerate(items):
                if band_i + 1 < len(bands):
                    ty = gap_y(band_i, (k + 1) / (n + 1))
                else:
                    ty = max(u.y + u.height, v.y + v.height) + 28.0 + k * 16.0
                p0 = QPointF(cx(u), u.y + u.height)
                p3 = QPointF(cx(v), v.y + v.height)
                finish(idx, [p0, QPointF(p0.x(), ty), QPointF(p3.x(), ty), p3], p3, -math.pi / 2.0)
        return routes

    def focus_selected(self) -> None:
        if not self._selected_node_id or self._current_graph.kind != "call":
            return
        idx = self.cmb_func.findData(self._selected_node_id)
        if idx < 0:
            return
        self.cmb_func.blockSignals(True)
        self.cmb_func.setCurrentIndex(idx)
        self.cmb_func.blockSignals(False)
        self.cmb_depth.setCurrentIndex(self.cmb_depth.findData(1))
        self._on_controls_changed()

    def _select_node(self, node_id: str) -> None:
        self._selected_node_id = "" if self._selected_node_id == node_id else node_id
        neighbors = {self._selected_node_id}
        for ed in self._current_graph.edges:
            if ed.src == self._selected_node_id:
                neighbors.add(ed.dst)
            if ed.dst == self._selected_node_id:
                neighbors.add(ed.src)
        for nid, item in self._node_items.items():
            item.setOpacity(1.0 if not self._selected_node_id or nid in neighbors else 0.32)
        for ed, pitem in self._edge_items:
            hl = bool(self._selected_node_id) and (ed.src == self._selected_node_id or ed.dst == self._selected_node_id)
            pitem.setPen(self._edge_pen(ed, highlighted=hl))

    def _activate_addr(self, addr_hex: str) -> None:
        self.address_selected.emit(addr_hex)

    def fit_graph(self) -> None:
        if self.scene.items():
            self.view.reset_zoom()
            self.view.fitInView(self.scene.sceneRect(), Qt.AspectRatioMode.KeepAspectRatio)

    def export_dot(self) -> None:
        if not self._current_graph.nodes:
            return
        path, _ = QFileDialog.getSaveFileName(self, "Экспорт графа в DOT", "graph.dot", "Graphviz DOT (*.dot);;All (*.*)")
        if not path:
            return
        try:
            Path(path).write_text(self._current_graph.to_dot(), encoding="utf-8")
        except OSError as exc:
            QMessageBox.critical(self, tr("title_dot_save_error"), str(exc))

    def export_png(self) -> None:
        if not self._current_graph.nodes:
            return
        path, _ = QFileDialog.getSaveFileName(self, "Экспорт графа в PNG", "graph.png", "PNG (*.png);;All (*.*)")
        if not path:
            return
        rect: QRectF = self.scene.sceneRect()
        w = max(100, min(4096, int(rect.width())))
        h = max(100, min(4096, int(rect.height())))
        img = QImage(w, h, QImage.Format.Format_ARGB32)
        img.fill(QColor(self._pal["editor_bg"]))
        painter = QPainter(img)
        try:
            painter.setRenderHint(QPainter.RenderHint.Antialiasing, True)
            self.scene.render(painter, QRectF(0, 0, w, h), rect)
        finally:
            painter.end()
        if not img.save(path, "PNG"):
            QMessageBox.critical(self, tr("title_png_save_error"), tr("msg_save_failed_named").format(path))
