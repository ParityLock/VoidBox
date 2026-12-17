"""Interactive Any.Run-style Behavior Map tab built on PyQt5 QGraphicsView."""

from __future__ import annotations

import json
from typing import Any, Callable, Optional

from PyQt5.QtCore import QPointF, QRectF, Qt
from PyQt5.QtGui import QBrush, QColor, QFont, QPainter, QPainterPath, QPen, QWheelEvent
from PyQt5.QtWidgets import (
    QGraphicsItem,
    QGraphicsPathItem,
    QGraphicsScene,
    QGraphicsSimpleTextItem,
    QGraphicsView,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QPlainTextEdit,
    QPushButton,
    QSplitter,
    QVBoxLayout,
    QWidget,
)

from voidbox.gui.theme import PALETTE

_NODE_W = 228.0
_NODE_H = 66.0

_KIND_COLORS: dict[str, str] = {
    "target": "#3b82f6",
    "process": "#60a5fa",
    "file": "#22c55e",
    "registry": "#f59e0b",
    "network": "#06b6d4",
    "dns": "#14b8a6",
    "clipboard": "#f97316",
    "yara": "#a855f7",
    "killswitch": "#ef4444",
}

_SEV_COLORS: dict[str, str] = {
    "CRITICAL": "#ef4444",
    "HIGH": "#f87171",
    "MEDIUM": "#f59e0b",
    "LOW": "#60a5fa",
    "GOOD": "#22c55e",
    "INFO": "#475569",
}


class _GraphEdgeItem(QGraphicsPathItem):
    """Curved Bezier edge that tracks movable source/target nodes."""

    def __init__(self, source: "_GraphNodeItem", target: "_GraphNodeItem", label: str, severity: str) -> None:
        super().__init__()
        self.source_node = source
        self.target_node = target
        self.severity = severity.upper()
        self.setZValue(0)

        color = QColor(_SEV_COLORS.get(self.severity, PALETTE.get("muted", "#8b95a7")))
        if self.severity not in ("CRITICAL", "HIGH", "MEDIUM"):
            color = QColor(PALETTE.get("muted", "#8b95a7"))
        pen = QPen(color, 1.8)
        self.setPen(pen)

        self.label_item = QGraphicsSimpleTextItem(label, self)
        self.label_item.setBrush(QBrush(QColor(PALETTE.get("muted", "#8b95a7"))))
        self.label_item.setFont(QFont("Consolas", 8))

        source.attach_edge(self)
        target.attach_edge(self)
        self.refresh_path()

    def refresh_path(self) -> None:
        sp = self.source_node.pos()
        tp = self.target_node.pos()
        sx = sp.x() + _NODE_W
        sy = sp.y() + _NODE_H / 2.0
        tx = tp.x()
        ty = tp.y() + _NODE_H / 2.0
        dx = max(45.0, abs(tx - sx) * 0.5)

        path = QPainterPath(QPointF(sx, sy))
        path.cubicTo(QPointF(sx + dx, sy), QPointF(tx - dx, ty), QPointF(tx, ty))
        self.setPath(path)

        mid_x = (sx + tx) / 2.0 - self.label_item.boundingRect().width() / 2.0
        mid_y = (sy + ty) / 2.0 - 14.0
        self.label_item.setPos(mid_x, mid_y)


class _GraphNodeItem(QGraphicsItem):
    """Draggable, selectable behavioral node card rendered in QGraphicsScene."""

    def __init__(self, node_data: dict[str, Any], on_select: Callable[[dict[str, Any]], None]) -> None:
        super().__init__()
        self.node_data = node_data
        self._on_select = on_select
        self._edges: list[_GraphEdgeItem] = []

        self.setFlags(
            QGraphicsItem.ItemIsMovable
            | QGraphicsItem.ItemIsSelectable
            | QGraphicsItem.ItemSendsGeometryChanges
        )
        self.setZValue(2)
        self.setCursor(Qt.OpenHandCursor)
        self.setPos(float(node_data.get("x", 0.0)), float(node_data.get("y", 0.0)))

    def attach_edge(self, edge: _GraphEdgeItem) -> None:
        self._edges.append(edge)

    def boundingRect(self) -> QRectF:  # noqa: N802
        return QRectF(-2.0, -2.0, _NODE_W + 4.0, _NODE_H + 4.0)

    def paint(self, painter: QPainter, _option, _widget=None) -> None:  # noqa: N802
        painter.setRenderHint(QPainter.Antialiasing, True)
        rect = QRectF(0.0, 0.0, _NODE_W, _NODE_H)

        kind = str(self.node_data.get("kind", "process"))
        sev = str(self.node_data.get("severity", "INFO")).upper()
        kind_hex = _KIND_COLORS.get(kind, "#60a5fa")
        stroke_hex = _SEV_COLORS.get(sev, kind_hex) if sev in ("CRITICAL", "HIGH", "MEDIUM") else kind_hex

        bg = QColor(PALETTE.get("surface", "#151a23"))
        text_col = QColor(PALETTE.get("text", "#e6e9ef"))
        muted_col = QColor(PALETTE.get("muted", "#8b95a7"))
        stroke_col = QColor(stroke_hex)

        pen_w = 2.8 if self.isSelected() else 1.6
        painter.setBrush(QBrush(bg))
        painter.setPen(QPen(stroke_col, pen_w))
        painter.drawRoundedRect(rect, 8.0, 8.0)

        # Left color bar
        painter.setBrush(QBrush(stroke_col))
        painter.setPen(Qt.NoPen)
        painter.drawRoundedRect(QRectF(0.0, 0.0, 5.5, _NODE_H), 3.0, 3.0)

        # Badge (kind + MITRE)
        mitre = str(self.node_data.get("mitre", "")).strip()
        badge_txt = kind.upper() + (f" | {mitre}" if mitre else "")
        painter.setPen(QColor(kind_hex))
        painter.setFont(QFont("Consolas", 7, QFont.Bold))
        painter.drawText(QRectF(13.0, 5.0, _NODE_W - 18.0, 15.0), Qt.AlignLeft | Qt.AlignVCenter, badge_txt)

        # Title
        painter.setPen(text_col)
        painter.setFont(QFont("Segoe UI", 9, QFont.DemiBold))
        painter.drawText(
            QRectF(13.0, 21.0, _NODE_W - 18.0, 20.0),
            Qt.AlignLeft | Qt.AlignVCenter,
            str(self.node_data.get("label", "")),
        )

        # Subtitle
        painter.setPen(muted_col)
        painter.setFont(QFont("Consolas", 8))
        painter.drawText(
            QRectF(13.0, 42.0, _NODE_W - 18.0, 18.0),
            Qt.AlignLeft | Qt.AlignVCenter,
            str(self.node_data.get("subtitle", "")),
        )

    def itemChange(self, change, value):  # noqa: N802
        if change == QGraphicsItem.ItemPositionHasChanged:
            for edge in self._edges:
                edge.refresh_path()
        elif change == QGraphicsItem.ItemSelectedHasChanged and bool(value):
            self._on_select(self.node_data)
        return super().itemChange(change, value)


class _ZoomableGraphicsView(QGraphicsView):
    """QGraphicsView with smooth mouse-wheel zoom and hand-drag panning."""

    def __init__(self, scene: QGraphicsScene, parent: Optional[QWidget] = None) -> None:
        super().__init__(scene, parent)
        self.setRenderHints(QPainter.Antialiasing | QPainter.TextAntialiasing | QPainter.SmoothPixmapTransform)
        self.setDragMode(QGraphicsView.ScrollHandDrag)
        self.setTransformationAnchor(QGraphicsView.AnchorUnderMouse)
        self.setViewportUpdateMode(QGraphicsView.SmartViewportUpdate)
        self.on_user_zoom: Optional[Callable[[], None]] = None

    def wheelEvent(self, event: QWheelEvent) -> None:  # noqa: N802
        factor = 1.15 if event.angleDelta().y() > 0 else 1.0 / 1.15
        cur_scale = self.transform().m11()
        if (cur_scale > 2.5 and factor > 1.0) or (cur_scale < 0.2 and factor < 1.0):
            return
        self.scale(factor, factor)
        if self.on_user_zoom is not None:
            self.on_user_zoom()


class BehaviorMapWidget(QWidget):
    """Complete Behavior Map tab: toolbar, interactive QGraphicsView canvas, and detail inspector."""

    def __init__(
        self,
        on_refresh_requested: Optional[Callable[[], None]] = None,
        on_open_html_requested: Optional[Callable[[], None]] = None,
        parent: Optional[QWidget] = None,
    ) -> None:
        super().__init__(parent)
        self._on_refresh = on_refresh_requested
        self._on_open_html = on_open_html_requested
        self._graph_data: Optional[dict[str, Any]] = None
        self._node_items: dict[str, _GraphNodeItem] = {}
        self._edge_keys: set[tuple[str, str, str]] = set()
        self._loaded_session_id: str = ""
        self._user_zoomed: bool = False

        root = QVBoxLayout(self)
        root.setContentsMargins(8, 8, 8, 8)
        root.setSpacing(8)

        # Toolbar
        bar = QHBoxLayout()
        bar.setSpacing(6)
        self.search_edit = QLineEdit()
        self.search_edit.setPlaceholderText("Filter nodes (process, file, domain, YARA, MITRE)...")
        self.search_edit.setClearButtonEnabled(True)
        self.search_edit.textChanged.connect(self._apply_search_filter)
        bar.addWidget(self.search_edit, 1)

        self.stats_label = QLabel("0 nodes | 0 edges")
        self.stats_label.setObjectName("MutedLabel")
        bar.addWidget(self.stats_label)

        self.btn_fit = QPushButton("Fit View")
        self.btn_fit.setProperty("compact", True)
        self.btn_fit.clicked.connect(self.fit_view)
        bar.addWidget(self.btn_fit)

        self.btn_reset_zoom = QPushButton("Reset Zoom")
        self.btn_reset_zoom.setProperty("compact", True)
        self.btn_reset_zoom.setToolTip("Reset canvas zoom back to 100%")
        self.btn_reset_zoom.clicked.connect(self.reset_zoom)
        bar.addWidget(self.btn_reset_zoom)

        self.btn_reset = QPushButton("Reset Layout")
        self.btn_reset.setProperty("compact", True)
        self.btn_reset.clicked.connect(self._reset_layout)
        bar.addWidget(self.btn_reset)

        self.btn_refresh = QPushButton("Refresh Map")
        self.btn_refresh.setProperty("compact", True)
        self.btn_refresh.clicked.connect(self._trigger_refresh)
        bar.addWidget(self.btn_refresh)

        self.btn_open_html = QPushButton("Open HTML Graph")
        self.btn_open_html.setObjectName("PrimaryButton")
        self.btn_open_html.setProperty("compact", True)
        self.btn_open_html.setToolTip("Open self-contained behavior_graph.html in your browser")
        self.btn_open_html.clicked.connect(self._trigger_open_html)
        bar.addWidget(self.btn_open_html)
        root.addLayout(bar)

        # Canvas + Inspector Splitter
        splitter = QSplitter(Qt.Horizontal)
        self.scene = QGraphicsScene(self)
        self.view = _ZoomableGraphicsView(self.scene)
        splitter.addWidget(self.view)

        insp_wrap = QWidget()
        insp_lay = QVBoxLayout(insp_wrap)
        insp_lay.setContentsMargins(4, 0, 0, 0)
        insp_lay.setSpacing(6)
        insp_lbl = QLabel("Node Inspector (click any node)")
        insp_lbl.setObjectName("SectionTitle")
        insp_lay.addWidget(insp_lbl)

        self.inspector_text = QPlainTextEdit()
        self.inspector_text.setObjectName("MonospaceView")
        self.inspector_text.setReadOnly(True)
        self.inspector_text.setPlainText(
            "Run an analysis session to populate the interactive Behavior Map.\n\n"
            "Controls:\n"
            "  - Mouse wheel: zoom in/out\n"
            "  - Drag background: pan canvas\n"
            "  - Drag node card: rearrange layout\n"
            "  - Click node card: inspect full details"
        )
        insp_lay.addWidget(self.inspector_text, 1)
        splitter.addWidget(insp_wrap)
        splitter.setStretchFactor(0, 3)
        splitter.setStretchFactor(1, 1)
        splitter.setSizes([820, 300])

        root.addWidget(splitter, 1)
        self.view.on_user_zoom = self._mark_user_zoomed
        self.refresh_theme()

    def _mark_user_zoomed(self) -> None:
        self._user_zoomed = True

    def resizeEvent(self, event: Any) -> None:  # noqa: N802
        super().resizeEvent(event)
        if not self._user_zoomed and self._node_items:
            self.fit_view()

    def refresh_theme(self) -> None:
        self.scene.setBackgroundBrush(QBrush(QColor(PALETTE.get("bg", "#0e1117"))))
        if self._graph_data is not None:
            self.load_graph(self._graph_data)

    def load_graph(self, graph_data: dict[str, Any]) -> None:
        self._graph_data = graph_data
        self._loaded_session_id = str(graph_data.get("session_id") or "")
        self.scene.clear()
        self._node_items.clear()
        self._edge_keys.clear()

        nodes = graph_data.get("nodes") or []
        edges = graph_data.get("edges") or []
        self.stats_label.setText(f"{len(nodes)} nodes | {len(edges)} edges")

        for nd in nodes:
            item = _GraphNodeItem(nd, on_select=self._on_node_selected)
            self.scene.addItem(item)
            self._node_items[str(nd["id"])] = item

        for ed in edges:
            ekey = (str(ed.get("source")), str(ed.get("target")), str(ed.get("label", "")))
            src = self._node_items.get(ekey[0])
            dst = self._node_items.get(ekey[1])
            if src is not None and dst is not None and ekey not in self._edge_keys:
                self._edge_keys.add(ekey)
                e_item = _GraphEdgeItem(src, dst, ekey[2], str(ed.get("severity", "INFO")))
                self.scene.addItem(e_item)

        self._apply_search_filter(self.search_edit.text())
        self.fit_view()

        if nodes:
            self.inspector_text.setPlainText(
                f"Session : {graph_data.get('session_id', '')}\n"
                f"Target  : {graph_data.get('target_name', '')}\n"
                f"Verdict : {graph_data.get('verdict', 'IDLE')} (Score: {graph_data.get('score', 0)})\n"
                f"MITRE   : {', '.join(graph_data.get('mitre_ids', [])) or 'None'}\n"
                f"Reason  : {graph_data.get('verdict_reason', '')}\n\n"
                "Click any node card on the map to inspect its full telemetry."
            )

    def update_graph_live(self, graph_data: dict[str, Any]) -> None:
        """Incrementally append new nodes/edges in real time without resetting zoom or moved nodes."""
        sid = str(graph_data.get("session_id") or "")
        if not self._node_items or (sid and sid != self._loaded_session_id):
            self.load_graph(graph_data)
            return

        self._graph_data = graph_data
        nodes = graph_data.get("nodes") or []
        edges = graph_data.get("edges") or []
        changed = False

        for nd in nodes:
            nid = str(nd["id"])
            existing = self._node_items.get(nid)
            if existing is None:
                item = _GraphNodeItem(nd, on_select=self._on_node_selected)
                self.scene.addItem(item)
                self._node_items[nid] = item
                changed = True
            else:
                # Refresh label/subtitle/severity in place while keeping the user's node position
                if (
                    existing.node_data.get("label") != nd.get("label")
                    or existing.node_data.get("subtitle") != nd.get("subtitle")
                    or existing.node_data.get("severity") != nd.get("severity")
                    or existing.node_data.get("mitre") != nd.get("mitre")
                    or existing.node_data.get("details") != nd.get("details")
                ):
                    existing.node_data = nd
                    existing.update()
                    changed = True

        for ed in edges:
            ekey = (str(ed.get("source")), str(ed.get("target")), str(ed.get("label", "")))
            if ekey in self._edge_keys:
                continue
            src = self._node_items.get(ekey[0])
            dst = self._node_items.get(ekey[1])
            if src is not None and dst is not None:
                self._edge_keys.add(ekey)
                e_item = _GraphEdgeItem(src, dst, ekey[2], str(ed.get("severity", "INFO")))
                self.scene.addItem(e_item)
                changed = True

        if changed:
            self.stats_label.setText(f"{len(self._node_items)} nodes | {len(self._edge_keys)} edges")
            self._apply_search_filter(self.search_edit.text())

    def reset_zoom(self) -> None:
        self._user_zoomed = True
        self.view.resetTransform()

    def _on_node_selected(self, node_data: dict[str, Any]) -> None:
        lines = [
            f"Node    : {node_data.get('full_label', node_data.get('label', ''))}",
            f"Type    : {str(node_data.get('kind', '')).upper()}",
            f"Severity: {node_data.get('severity', 'INFO')}",
        ]
        if node_data.get("mitre"):
            lines.append(f"MITRE   : {node_data['mitre']}")
        lines.append(f"Summary : {node_data.get('subtitle', '')}")
        lines.append("")
        lines.append("Details:")
        lines.append(json.dumps(node_data.get("details") or {}, indent=2, ensure_ascii=False))
        self.inspector_text.setPlainText("\n".join(lines))

    def _apply_search_filter(self, query: str) -> None:
        q = (query or "").strip().lower()
        for item in self._node_items.values():
            if not q:
                item.setOpacity(1.0)
                continue
            blob = json.dumps(item.node_data, ensure_ascii=False).lower()
            item.setOpacity(1.0 if q in blob else 0.2)

    def fit_view(self) -> None:
        self._user_zoomed = False
        rect = self.scene.itemsBoundingRect()
        if rect.isNull():
            return
        self.view.fitInView(rect.adjusted(-40, -40, 40, 40), Qt.KeepAspectRatio)

    def _reset_layout(self) -> None:
        if self._graph_data is not None:
            self.load_graph(self._graph_data)

    def _trigger_refresh(self) -> None:
        if self._on_refresh is not None:
            self._on_refresh()

    def _trigger_open_html(self) -> None:
        if self._on_open_html is not None:
            self._on_open_html()
