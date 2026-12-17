"""Physics-based interactive Winter Snowfall overlay for VoidBox GUI.

Features:
- Click-through transparent overlay (`WA_TransparentForMouseEvents`) at ~30 FPS.
- Snow accumulates as distinct organic mounds along the top edges of key UI ledges
  (no flat white line across empty areas).
- Avalanche physics: when a snow mound grows too tall, it slides off into falling clumps.
- Invisible mouse wind with upward lift: moving the cursor lifts airborne flakes and
  sweeps accumulated snow off ledges back into the air.
- Right-mouse-button mini black hole: hold RMB to pull flakes and ledge snow into a
  swirling vortex around the cursor; release RMB to sling them in your cursor's motion direction.
- Zero CPU usage when disabled (`Settings -> Themes -> Winter Snowfall`).
"""

from __future__ import annotations

from datetime import date
import math
import os
import random
import time
from typing import Callable, Optional

from PyQt5.QtCore import QEvent, QPoint, QPointF, QRectF, Qt, QTimer
from PyQt5.QtGui import QColor, QFont, QFontMetrics, QLinearGradient, QPainter, QPainterPath, QPen, QPixmap, QPolygonF, QRadialGradient
from PyQt5.QtWidgets import QApplication, QPushButton, QStatusBar, QWidget


def is_winter_season(today: Optional[date] = None) -> bool:
    """Return True from late autumn through early spring (Nov 15 - Mar 15)."""
    d = today or date.today()
    m, day = d.month, d.day
    if m in (12, 1, 2):
        return True
    if m == 11 and day >= 15:
        return True
    if m == 3 and day <= 15:
        return True
    return False


class SpeechBubbleHint(QWidget):
    """Themed callout bubble with a sharp top pointer aimed at the Settings menu."""

    def __init__(self, parent: QWidget) -> None:
        super().__init__(parent)
        self._text = "You can disable Black Hole in Settings -> Themes -> Winter"
        self._theme_id = "dark"
        self._arrow_x = 34
        self._hide_timer = QTimer(self)
        self._hide_timer.setSingleShot(True)
        self._hide_timer.timeout.connect(self.hide)
        self.setAttribute(Qt.WA_TranslucentBackground, True)
        self.setFocusPolicy(Qt.NoFocus)
        self.setVisible(False)

    def show_hint(self, anchor_x: int, anchor_y: int, theme_id: str, text: Optional[str] = None, duration_ms: int = 5500) -> None:
        if os.environ.get("QT_QPA_PLATFORM", "").lower() == "offscreen":
            return
        if text:
            self._text = text
        self._theme_id = theme_id or "dark"
        font = QFont("Segoe UI", 9)
        fm = QFontMetrics(font)
        pad_x = 14
        pad_y = 9
        arrow_h = 8
        tw = fm.horizontalAdvance(self._text)
        th = fm.height()
        w = tw + pad_x * 2
        h = th + pad_y * 2 + arrow_h

        parent = self.parentWidget()
        pw = parent.width() if parent is not None else 800
        left = max(6, min(pw - w - 6, anchor_x - 32))
        self._arrow_x = max(16, min(w - 16, anchor_x - left))

        self.setGeometry(int(left), int(anchor_y), int(w), int(h))
        self.setVisible(True)
        self.raise_()
        self.update()
        self._hide_timer.start(duration_ms)

    def mousePressEvent(self, _event: object) -> None:  # noqa: N802
        self._hide_timer.stop()
        self.hide()

    def paintEvent(self, _event: object) -> None:  # noqa: N802
        painter = QPainter(self)
        painter.setRenderHint(QPainter.Antialiasing, True)
        if self._theme_id == "light":
            bg = QColor("#ffffff")
            border = QColor("#cbd5e1")
            fg = QColor("#0f172a")
        elif self._theme_id == "full_dark":
            bg = QColor("#0b0b0f")
            border = QColor("#2e2e3b")
            fg = QColor("#f3f4f6")
        else:
            bg = QColor("#151a23")
            border = QColor("#36415a")
            fg = QColor("#e6e9ef")

        arrow_h = 8.0
        w = float(self.width())
        h = float(self.height())
        ax = float(self._arrow_x)

        body_rect = QRectF(1.0, arrow_h + 1.0, w - 2.0, h - arrow_h - 2.0)
        path = QPainterPath()
        path.addRoundedRect(body_rect, 8.0, 8.0)

        tri = QPolygonF(
            [
                QPointF(ax - 7.0, arrow_h + 1.5),
                QPointF(ax, 1.0),
                QPointF(ax + 7.0, arrow_h + 1.5),
            ]
        )
        tri_path = QPainterPath()
        tri_path.addPolygon(tri)
        tri_path.closeSubpath()
        combined = path.united(tri_path)

        painter.setPen(QPen(border, 1.1))
        painter.setBrush(bg)
        painter.drawPath(combined)

        painter.setPen(fg)
        painter.setFont(QFont("Segoe UI", 9))
        painter.drawText(body_rect, Qt.AlignCenter, self._text)
        painter.end()


class _Flake:
    __slots__ = ("x", "y", "vx", "vy", "radius", "alpha", "phase", "heavy", "no_stick_ticks")

    def __init__(
        self,
        x: float,
        y: float,
        vx: float,
        vy: float,
        radius: float,
        alpha: int,
        heavy: bool = False,
        no_stick_ticks: int = 0,
    ) -> None:
        self.x = x
        self.y = y
        self.vx = vx
        self.vy = vy
        self.radius = radius
        self.alpha = alpha
        self.phase = random.uniform(0.0, math.tau)
        self.heavy = heavy
        self.no_stick_ticks = no_stick_ticks


class _SnowLedge:
    """1D heightmap representing accumulated snow mounds along the top edge of a UI widget."""

    CELL_W = 4

    def __init__(self, x: int, y: int, width: int, max_height: float) -> None:
        self.x = x
        self.y = y
        self.width = max(16, width)
        self.max_height = max_height
        self.bins = max(4, self.width // self.CELL_W)
        self.heights: list[float] = [0.0] * self.bins

    def update_geometry(self, x: int, y: int, width: int) -> None:
        self.x = x
        self.y = y
        new_w = max(16, width)
        new_bins = max(4, new_w // self.CELL_W)
        if new_bins != self.bins:
            old = self.heights
            old_n = len(old)
            self.heights = [
                old[min(old_n - 1, int(i * old_n / new_bins))] if old_n > 0 else 0.0
                for i in range(new_bins)
            ]
            self.bins = new_bins
        self.width = new_w

    def bin_index(self, px: float) -> int:
        idx = int((px - self.x) / self.CELL_W)
        return max(0, min(self.bins - 1, idx))

    def deposit(self, px: float, amount: float = 1.45) -> list[tuple[float, float]]:
        """Deposit snow as a localized mound; return avalanche spawn points if pile collapses."""
        idx = self.bin_index(px)
        self.heights[idx] += amount
        if idx > 0:
            self.heights[idx - 1] += amount * 0.62
        if idx + 1 < self.bins:
            self.heights[idx + 1] += amount * 0.62
        if idx > 1:
            self.heights[idx - 2] += amount * 0.25
        if idx + 2 < self.bins:
            self.heights[idx + 2] += amount * 0.25

        if self.heights[idx] >= self.max_height:
            return self._trigger_avalanche(idx)
        return []

    def _trigger_avalanche(self, center: int) -> list[tuple[float, float]]:
        """Collapse the entire contiguous mound around `center` at once into falling clumps."""
        spawns: list[tuple[float, float]] = []
        lo = center
        while lo > 0 and self.heights[lo - 1] > 0.25:
            lo -= 1
        hi = center
        n = self.bins
        while hi + 1 < n and self.heights[hi + 1] > 0.25:
            hi += 1
        for i in range(lo, hi + 1):
            h = self.heights[i]
            self.heights[i] = 0.0
            if h > 0.6 and random.random() < 0.85:
                sx = self.x + (i + 0.5) * self.CELL_W + random.uniform(-2.0, 2.0)
                sy = self.y - random.uniform(0.0, h * 0.8) + 1.0
                spawns.append((sx, sy))
        return spawns

    def smooth_step(self) -> None:
        """Gentle localized settling so mounds stay rounded without spreading into a flat line."""
        n = self.bins
        if n < 3:
            return
        h = self.heights
        new_h = list(h)
        for i in range(1, n - 1):
            if h[i] <= 0.15 and h[i - 1] <= 0.5 and h[i + 1] <= 0.5:
                new_h[i] = 0.0
                continue
            avg = (h[i - 1] + h[i] * 2.5 + h[i + 1]) / 4.5
            val = h[i] * 0.90 + avg * 0.10
            new_h[i] = 0.0 if val < 0.22 else val
        new_h[0] = 0.0 if new_h[0] < 0.3 else new_h[0] * 0.78
        new_h[-1] = 0.0 if new_h[-1] < 0.3 else new_h[-1] * 0.78
        self.heights = new_h

    def get_mound_segments(self, min_h: float = 0.35) -> list[tuple[int, int]]:
        """Return contiguous (start_idx, end_idx) spans where snow actually exists."""
        segs: list[tuple[int, int]] = []
        start: Optional[int] = None
        for i, hv in enumerate(self.heights):
            if hv >= min_h:
                if start is None:
                    start = i
            elif start is not None:
                segs.append((start, i - 1))
                start = None
        if start is not None:
            segs.append((start, len(self.heights) - 1))
        return segs


class SnowOverlayWidget(QWidget):
    """Click-through interactive snowfall overlay with gentle mouse wind, full-mound avalanches, and optional RMB black hole."""

    SLOW_AMBIENT_FLAKES = 46
    FAST_AMBIENT_FLAKES = 92
    MAX_TOTAL_FLAKES = 240

    def __init__(
        self,
        parent: QWidget,
        get_ledge_widgets: Callable[[], list[tuple[QWidget, float]]],
        on_blackhole_used: Optional[Callable[[], None]] = None,
    ) -> None:
        super().__init__(parent)
        self._get_ledge_widgets = get_ledge_widgets
        self._on_blackhole_used = on_blackhole_used
        self._enabled: bool = False
        self._accumulate_enabled: bool = False
        self._faster_snow: bool = False
        self._mouse_wind_enabled: bool = True
        self._blackhole_enabled: bool = False
        self._blackhole_ascend: bool = False
        self._light_mode: bool = False
        self._flakes: list[_Flake] = []
        self._ledges: dict[int, _SnowLedge] = {}
        self._tick_count: int = 0
        self._frost_widget: Optional[QWidget] = None
        self._frost_cache: dict[tuple[int, int, bool, str, int], QPixmap] = {}
        self._frost_buttons: list[QPushButton] = []
        self._frost_levels: dict[int, float] = {}
        self._frost_seeds: dict[int, int] = {}

        # Mouse wind state
        self._last_mouse_pos: Optional[QPointF] = None
        self._last_mouse_time: float = 0.0
        self._wind_pos: Optional[QPointF] = None
        self._wind_vx: float = 0.0
        self._wind_vy: float = 0.0
        self._wind_strength: float = 0.0

        # Right-mouse-button mini black hole state
        self._blackhole_active: bool = False
        self._blackhole_pos: Optional[QPointF] = None
        self._blackhole_charge: float = 0.0  # grows smoothly 0.0 -> 1.0 while held
        self._bh_vx: float = 0.0
        self._bh_vy: float = 0.0

        self.setAttribute(Qt.WA_TransparentForMouseEvents, True)
        self.setAttribute(Qt.WA_NoSystemBackground, True)
        self.setAttribute(Qt.WA_TranslucentBackground, True)
        self.setFocusPolicy(Qt.NoFocus)
        self.setVisible(False)

        self._timer = QTimer(self)
        self._timer.setInterval(33)  # ~30 FPS
        self._timer.timeout.connect(self._step)

        self._filter_installed = False

    def is_snow_enabled(self) -> bool:
        return self._enabled

    def set_accumulate_enabled(self, enabled: bool) -> None:
        self._accumulate_enabled = bool(enabled)
        if not self._accumulate_enabled:
            self._ledges.clear()
        elif self._enabled:
            self._refresh_ledges()
        if self._enabled:
            self.update()

    def set_faster_snow(self, faster: bool) -> None:
        self._faster_snow = bool(faster)

    def set_mouse_wind_enabled(self, enabled: bool) -> None:
        self._mouse_wind_enabled = bool(enabled)
        if not self._mouse_wind_enabled:
            self._wind_strength = 0.0

    def set_blackhole_enabled(self, enabled: bool) -> None:
        self._blackhole_enabled = bool(enabled)
        if not self._blackhole_enabled and self._blackhole_active:
            self._blackhole_active = False
            self._blackhole_charge = 0.0

    def set_blackhole_ascend(self, ascend: bool) -> None:
        self._blackhole_ascend = bool(ascend)

    def refresh_ledges_now(self) -> None:
        if self._enabled:
            self._refresh_ledges()

    def _target_ambient_count(self) -> int:
        return self.FAST_AMBIENT_FLAKES if self._faster_snow else self.SLOW_AMBIENT_FLAKES

    def _speed_mult(self) -> float:
        return 1.15 if self._faster_snow else 0.44

    def _deposit_mult(self) -> float:
        return 1.10 if self._faster_snow else 0.68

    def set_frostbite_widget(self, widget: Optional[QWidget]) -> None:
        """Attach the hero button (e.g. Start Analysis) for baseline + extra-frozen frostbite."""
        self._frost_widget = widget
        self._frost_cache.clear()

    def _refresh_frost_buttons(self) -> None:
        parent = self.parentWidget()
        if parent is None:
            self._frost_buttons.clear()
            return
        btns: list[QPushButton] = []
        for btn in parent.findChildren(QPushButton):
            try:
                # Never track buttons inside child QDialog / QMessageBox popups (they get deleted on close!)
                if btn.window() is not parent:
                    continue
            except RuntimeError:
                continue
            # Skip tiny status-bar helper buttons
            p = btn.parentWidget()
            in_status = False
            while p is not None and p is not parent:
                if isinstance(p, QStatusBar):
                    in_status = True
                    break
                p = p.parentWidget()
            if in_status:
                continue
            btns.append(btn)
        self._frost_buttons = btns
        # Initialize newly discovered buttons immediately to their target state (no startup fade!)
        alive_ids: set[int] = set()
        for btn in btns:
            bid = id(btn)
            alive_ids.add(bid)
            if bid not in self._frost_seeds:
                # Unique organic frost seed per button (randomized per session so every button is distinct)
                self._frost_seeds[bid] = random.randint(1000, 999999)
            if bid not in self._frost_levels:
                if btn is self._frost_widget:
                    self._frost_levels[bid] = 0.65 if btn.isEnabled() else 1.0
                else:
                    self._frost_levels[bid] = 0.0 if btn.isEnabled() else 1.0
        for stale_id in [k for k in self._frost_levels if k not in alive_ids]:
            self._frost_levels.pop(stale_id, None)
            self._frost_seeds.pop(stale_id, None)

    def _step_frost_fades(self) -> None:
        """Smoothly fade frostbite in/out whenever a button transitions between enabled and disabled."""
        step_rate = 0.065  # ~0.45s smooth transition at 30 FPS
        alive: list[QPushButton] = []
        for btn in self._frost_buttons:
            try:
                enabled = btn.isEnabled()
            except RuntimeError:
                self._frost_levels.pop(id(btn), None)
                continue
            alive.append(btn)
            bid = id(btn)
            if btn is self._frost_widget:
                target = 0.65 if enabled else 1.0
            else:
                target = 0.0 if enabled else 1.0
            cur = self._frost_levels.get(bid, target)
            if abs(cur - target) <= step_rate:
                self._frost_levels[bid] = target
            elif cur < target:
                self._frost_levels[bid] = cur + step_rate
            else:
                self._frost_levels[bid] = cur - step_rate
        if len(alive) != len(self._frost_buttons):
            self._frost_buttons = alive

    @staticmethod
    def _build_frost_pixmap(
        w: int,
        h: int,
        light_mode: bool,
        variant: str = "hero",
        seed: int = 1552026,
    ) -> QPixmap:
        """Generate unique organic Antigravity-style crystalline frostbite on top-right & bottom-left corners."""
        pix = QPixmap(w, h)
        pix.fill(Qt.transparent)
        p = QPainter(pix)
        p.setRenderHint(QPainter.Antialiasing, True)

        clip = QPainterPath()
        clip.addRoundedRect(QRectF(0.5, 0.5, max(1.0, w - 1.0), max(1.0, h - 1.0)), 6.0, 6.0)
        p.setClipPath(clip)

        if light_mode:
            mist_rgb = (210, 232, 250)
            vein_rgb = (255, 255, 255)
            rim_rgb = (180, 215, 245)
        else:
            mist_rgb = (195, 228, 252)
            vein_rgb = (238, 248, 255)
            rim_rgb = (190, 224, 252)

        is_disabled = variant == "disabled"
        is_extra = variant == "hero_extra"
        rng = random.Random(seed + (17 if is_disabled else (31 if is_extra else 0)))

        # Subtle frosted-glass veil on disabled buttons / extra-frozen Start Analysis
        if is_disabled:
            p.setPen(Qt.NoPen)
            p.setBrush(QColor(mist_rgb[0], mist_rgb[1], mist_rgb[2], rng.randint(11, 18) if not light_mode else 24))
            p.drawRect(QRectF(0.0, 0.0, float(w), float(h)))
        elif is_extra:
            p.setPen(Qt.NoPen)
            p.setBrush(QColor(mist_rgb[0], mist_rgb[1], mist_rgb[2], 22))
            p.drawRect(QRectF(0.0, 0.0, float(w), float(h)))

        # Asymmetric corner spans per button so no two buttons look identical
        if is_extra:
            base_r = max(18.0, min(float(w) * 0.29, 40.0))
        elif is_disabled:
            base_r = max(12.0, min(float(w) * 0.25, 27.0))
        else:
            base_r = max(14.0, min(float(w) * 0.22, 29.0))
        tr_r = base_r * rng.uniform(0.82, 1.22)
        bl_r = base_r * rng.uniform(0.82, 1.22)

        # 1. Soft icy corner mist strictly at top-right and bottom-left (varied intensity)
        p.setPen(Qt.NoPen)
        glow_base = 80 if is_disabled else (106 if is_extra else 90)
        for cx, cy, cr in ((float(w), 0.0, tr_r), (0.0, float(h), bl_r)):
            ga = int(glow_base * rng.uniform(0.82, 1.15))
            cg = QRadialGradient(QPointF(cx, cy), cr)
            cg.setColorAt(0.0, QColor(vein_rgb[0], vein_rgb[1], vein_rgb[2], min(220, ga)))
            cg.setColorAt(0.45, QColor(mist_rgb[0], mist_rgb[1], mist_rgb[2], int(ga * 0.34)))
            cg.setColorAt(1.0, QColor(mist_rgb[0], mist_rgb[1], mist_rgb[2], 0))
            p.setBrush(cg)
            p.drawEllipse(QPointF(cx, cy), cr, cr)

        # 2. Antigravity-style sharp crystalline frost needles & branching ice veins (randomized angles/counts)
        def _draw_branch(x0: float, y0: float, angle: float, length: float, depth: int, alpha: int) -> None:
            if depth <= 0 or length < 1.9 or alpha < 16:
                return
            x1 = x0 + math.cos(angle) * length
            y1 = y0 + math.sin(angle) * length
            p.setPen(QPen(QColor(vein_rgb[0], vein_rgb[1], vein_rgb[2], alpha), 0.56 if depth >= 2 else 0.36))
            p.drawLine(QPointF(x0, y0), QPointF(x1, y1))
            for sign in (-1.0, 1.0):
                if rng.random() < 0.78:
                    sub_ang = angle + sign * rng.uniform(0.32, 0.88)
                    _draw_branch(x1, y1, sub_ang, length * rng.uniform(0.46, 0.70), depth - 1, int(alpha * 0.66))

        vein_alpha = 115 if is_disabled else (142 if is_extra else 128)
        depth_v = 3 if is_extra else 2
        n_tr = rng.randint(3, 5)
        n_bl = rng.randint(3, 5)
        # Top-right randomized roots along top & right edges near the corner
        for _ in range(n_tr):
            if rng.random() < 0.55:
                rx = float(w) - rng.uniform(0.5, tr_r * 0.62)
                ry = 0.5
                rang = rng.uniform(math.pi * 0.52, math.pi * 0.86)
            else:
                rx = float(w) - 0.5
                ry = rng.uniform(0.5, min(float(h) * 0.58, tr_r * 0.62))
                rang = rng.uniform(math.pi * 0.72, math.pi * 1.06)
            _draw_branch(rx, ry, rang, tr_r * rng.uniform(0.22, 0.42), depth=depth_v, alpha=int(vein_alpha * rng.uniform(0.82, 1.12)))
        # Bottom-left randomized roots along bottom & left edges near the corner
        for _ in range(n_bl):
            if rng.random() < 0.55:
                rx = rng.uniform(0.5, bl_r * 0.62)
                ry = float(h) - 0.5
                rang = rng.uniform(-math.pi * 0.48, -math.pi * 0.14)
            else:
                rx = 0.5
                ry = float(h) - rng.uniform(0.5, min(float(h) * 0.58, bl_r * 0.62))
                rang = rng.uniform(-math.pi * 0.28, math.pi * 0.06)
            _draw_branch(rx, ry, rang, bl_r * rng.uniform(0.22, 0.42), depth=depth_v, alpha=int(vein_alpha * rng.uniform(0.82, 1.12)))

        # 3. Fine hoarfrost crystal dust clustered organically in top-right and bottom-left corners
        p.setPen(Qt.NoPen)
        dot_base = 28 if is_extra else (19 if is_disabled else 22)
        for cx, cy, dx_sign, dy_sign, cr in (
            (float(w), 0.0, -1.0, 1.0, tr_r),
            (0.0, float(h), 1.0, -1.0, bl_r),
        ):
            for _ in range(rng.randint(dot_base - 4, dot_base + 5)):
                dist_f = (rng.random() ** rng.uniform(1.65, 2.15)) * cr * 0.96
                ang = rng.uniform(0.03, math.pi * 0.47)
                px = cx + dx_sign * math.cos(ang) * dist_f
                py = cy + dy_sign * math.sin(ang) * dist_f
                rad = rng.uniform(0.38, 1.05) * (1.0 - 0.35 * (dist_f / cr))
                al = int(rng.randint(65, 190) * (1.0 - 0.72 * (dist_f / cr)))
                p.setBrush(QColor(vein_rgb[0], vein_rgb[1], vein_rgb[2], max(14, al)))
                p.drawEllipse(QPointF(px, py), rad, rad)

        # 4. Crisp subtle frosty corner rim on disabled/frozen buttons
        if is_disabled or is_extra:
            p.setBrush(Qt.NoBrush)
            rim_grad = QLinearGradient(0.0, float(h), float(w), 0.0)
            rim_grad.setColorAt(0.0, QColor(rim_rgb[0], rim_rgb[1], rim_rgb[2], 125))
            rim_grad.setColorAt(0.32, QColor(rim_rgb[0], rim_rgb[1], rim_rgb[2], 20))
            rim_grad.setColorAt(0.68, QColor(rim_rgb[0], rim_rgb[1], rim_rgb[2], 20))
            rim_grad.setColorAt(1.0, QColor(rim_rgb[0], rim_rgb[1], rim_rgb[2], 125))
            p.setPen(QPen(rim_grad, 1.0))
            p.drawRoundedRect(QRectF(0.7, 0.7, max(1.0, w - 1.4), max(1.0, h - 1.4)), 5.8, 5.8)

        p.end()
        return pix

    def _get_cached_frost(self, w: int, h: int, variant: str, seed: int) -> QPixmap:
        key = (w, h, self._light_mode, variant, seed)
        pix = self._frost_cache.get(key)
        if pix is None:
            if len(self._frost_cache) > 96:
                self._frost_cache.clear()
            pix = self._build_frost_pixmap(w, h, self._light_mode, variant, seed)
            self._frost_cache[key] = pix
        return pix

    def _draw_frostbite_effect(self, painter: QPainter) -> None:
        parent = self.parentWidget()
        if parent is None:
            return
        for btn in list(self._frost_buttons):
            try:
                if not btn.isVisible():
                    continue
                fw, fh = btn.width(), btn.height()
                if fw < 24 or fh < 14:
                    continue
                top_left = btn.mapTo(parent, QPoint(0, 0))
            except RuntimeError:
                continue
            except Exception:
                continue
            bid = id(btn)
            level = self._frost_levels.get(bid, 0.0)
            if level <= 0.01:
                continue
            seed = self._frost_seeds.get(bid, 1552026)
            painter.save()
            if btn is self._frost_widget:
                # Baseline Start Analysis frost + smooth extra freeze when pressed/disabled
                base_pix = self._get_cached_frost(fw, fh, "hero", seed)
                painter.setOpacity(min(1.0, level / 0.65))
                painter.drawPixmap(top_left, base_pix)
                if level > 0.66:
                    extra_alpha = min(1.0, (level - 0.65) / 0.35)
                    extra_pix = self._get_cached_frost(fw, fh, "hero_extra", seed)
                    painter.setOpacity(extra_alpha)
                    painter.drawPixmap(top_left, extra_pix)
            else:
                dis_pix = self._get_cached_frost(fw, fh, "disabled", seed)
                painter.setOpacity(level)
                painter.drawPixmap(top_left, dis_pix)
            painter.restore()

    def set_light_theme(self, is_light: bool) -> None:
        self._light_mode = bool(is_light)
        self._frost_cache.clear()
        if self._enabled:
            self.update()

    def set_snow_enabled(self, enabled: bool) -> None:
        if os.environ.get("QT_QPA_PLATFORM", "").lower() == "offscreen":
            enabled = False
        enabled = bool(enabled)
        if enabled == self._enabled:
            return
        self._enabled = enabled
        app = QApplication.instance()
        if enabled:
            self.sync_to_parent()
            self._refresh_frost_buttons()
            if self._accumulate_enabled:
                self._refresh_ledges()
            else:
                self._ledges.clear()
            self._seed_initial_flakes()
            if app is not None and not self._filter_installed:
                app.installEventFilter(self)
                self._filter_installed = True
            self.setVisible(True)
            self.raise_()
            self._timer.start()
        else:
            self._timer.stop()
            if app is not None and self._filter_installed:
                app.removeEventFilter(self)
                self._filter_installed = False
            self._flakes.clear()
            self._ledges.clear()
            self._wind_strength = 0.0
            self._blackhole_active = False
            self._blackhole_charge = 0.0
            self.setVisible(False)

    def sync_to_parent(self) -> None:
        parent = self.parentWidget()
        if parent is not None:
            self.setGeometry(parent.rect())
            if self._enabled:
                self.raise_()

    def _seed_initial_flakes(self) -> None:
        w = max(400, self.width())
        h = max(300, self.height())
        self._flakes.clear()
        for _ in range(self._target_ambient_count()):
            self._flakes.append(self._make_ambient_flake(w, random.uniform(0.0, float(h))))

    def _make_ambient_flake(self, width: int, y: float = -4.0) -> _Flake:
        r = random.uniform(1.1, 2.5)
        sm = self._speed_mult()
        return _Flake(
            x=random.uniform(0.0, float(max(100, width))),
            y=y,
            vx=random.uniform(-0.25, 0.25) * sm,
            vy=random.uniform(0.65, 1.65) * (0.7 + r * 0.20) * sm,
            radius=r,
            alpha=random.randint(120, 225),
            heavy=False,
            no_stick_ticks=0,
        )

    def _refresh_ledges(self) -> None:
        parent = self.parentWidget()
        if parent is None:
            return
        active_ids: set[int] = set()
        try:
            targets = self._get_ledge_widgets() or []
        except Exception:
            targets = []

        for widget, max_h in targets:
            if widget is None or not widget.isVisible() or not widget.isEnabled():
                continue
            w = widget.width()
            if w < 24:
                continue
            top_left = widget.mapTo(parent, QPoint(0, 0))
            if top_left.y() < 10 or top_left.y() > self.height() - 10:
                continue
            wid = id(widget)
            active_ids.add(wid)
            inset = 4
            lx = top_left.x() + inset
            ly = top_left.y()
            lw = max(16, w - inset * 2)
            if wid in self._ledges:
                self._ledges[wid].update_geometry(lx, ly, lw)
                self._ledges[wid].max_height = max_h
            else:
                self._ledges[wid] = _SnowLedge(lx, ly, lw, max_h)

        for stale_id in list(self._ledges.keys()):
            if stale_id not in active_ids:
                stale_ledge = self._ledges.pop(stale_id, None)
                if stale_ledge is not None:
                    self._drop_ledge_as_snowflakes(stale_ledge)

    def _drop_ledge_as_snowflakes(self, ledge: _SnowLedge) -> None:
        """Convert accumulated snow on a hidden/disabled ledge into falling flakes instead of vanishing."""
        for i, h in enumerate(ledge.heights):
            if h < 0.35:
                continue
            if len(self._flakes) >= self.MAX_TOTAL_FLAKES:
                break
            # Spawn 1-2 flakes proportional to pile height
            count = 2 if h >= 4.0 else 1
            for _ in range(count):
                if len(self._flakes) >= self.MAX_TOTAL_FLAKES:
                    break
                sx = ledge.x + (i + 0.5) * ledge.CELL_W + random.uniform(-2.0, 2.0)
                sy = ledge.y - random.uniform(0.0, min(ledge.max_height, h))
                self._flakes.append(
                    _Flake(
                        x=sx,
                        y=sy,
                        vx=random.uniform(-0.6, 0.6),
                        vy=random.uniform(0.8, 2.2),
                        radius=random.uniform(1.4, min(3.0, 1.4 + h * 0.22)),
                        alpha=random.randint(180, 245),
                        heavy=(h >= 4.5),
                        no_stick_ticks=10,
                    )
                )

    def _release_blackhole(self) -> None:
        """Apply additive release impulse (or omnidirectional supernova burst in Ascend mode)."""
        if not self._blackhole_active:
            return
        self._blackhole_active = False
        pos = self._blackhole_pos
        charge = self._blackhole_charge
        self._blackhole_charge = 0.0
        if pos is None or charge < 0.06:
            return

        bx, by = pos.x(), pos.y()
        ascend = self._blackhole_ascend
        launch_vx = max(-14.0, min(14.0, self._bh_vx * 0.55))
        launch_vy = max(-14.0, min(14.0, self._bh_vy * 0.55))
        has_dir = math.hypot(launch_vx, launch_vy) > 1.2

        if ascend:
            # Supernova omnidirectional snow shockwave across the whole window!
            for f in self._flakes:
                dx = f.x - bx
                dy = f.y - by
                dist = math.hypot(dx, dy)
                ang = math.atan2(dy, dx) if dist > 1.0 else random.uniform(0.0, math.tau)
                falloff = max(0.35, 1.0 - dist / 900.0)
                blast = random.uniform(10.0, 20.0) * (0.55 + 0.65 * charge) * falloff
                f.vx += math.cos(ang) * blast + launch_vx * 0.45
                f.vy += math.sin(ang) * blast + launch_vy * 0.45 - 1.5
                f.no_stick_ticks = max(f.no_stick_ticks, 26)
            # Extra shockwave snow sparks bursting outward from core
            extra = min(36, max(0, self.MAX_TOTAL_FLAKES - len(self._flakes)))
            for _ in range(extra):
                ang = random.uniform(0.0, math.tau)
                spd = random.uniform(7.5, 18.5) * (0.6 + 0.5 * charge)
                self._flakes.append(
                    _Flake(
                        x=bx + math.cos(ang) * random.uniform(2.0, 10.0),
                        y=by + math.sin(ang) * random.uniform(2.0, 10.0),
                        vx=math.cos(ang) * spd + launch_vx * 0.35,
                        vy=math.sin(ang) * spd + launch_vy * 0.35,
                        radius=random.uniform(1.5, 3.0),
                        alpha=random.randint(195, 250),
                        heavy=False,
                        no_stick_ticks=26,
                    )
                )
            return

        # Standard mode: smooth additive slingshot along cursor motion (no jarring reset)
        for f in self._flakes:
            dx = f.x - bx
            dy = f.y - by
            dist = math.hypot(dx, dy)
            if dist < 170.0:
                prox = 1.0 - (dist / 170.0)
                if has_dir:
                    f.vx += launch_vx * random.uniform(0.55, 1.05) * (0.45 + 0.55 * prox)
                    f.vy += launch_vy * random.uniform(0.55, 1.05) * (0.45 + 0.55 * prox)
                else:
                    ang = math.atan2(dy, dx) if dist > 1.0 else random.uniform(0.0, math.tau)
                    spd = random.uniform(2.0, 4.8) * (0.45 + 0.55 * prox)
                    f.vx += math.cos(ang) * spd
                    f.vy += math.sin(ang) * spd - 0.8
                f.no_stick_ticks = max(f.no_stick_ticks, 18)

    def eventFilter(self, obj: object, event: QEvent) -> bool:  # noqa: N802
        if not self._enabled or event is None:
            return False
        etype = event.type()
        if etype not in (QEvent.MouseMove, QEvent.MouseButtonPress, QEvent.MouseButtonRelease):
            return False
        parent = self.parentWidget()
        if parent is None or not isinstance(obj, QWidget):
            return False
        if not (obj is parent or parent.isAncestorOf(obj)):
            return False

        try:
            global_pos = event.globalPos()  # type: ignore[attr-defined]
            local_pt = self.mapFromGlobal(global_pos)
            cur = QPointF(float(local_pt.x()), float(local_pt.y()))
            now = time.perf_counter()

            if etype == QEvent.MouseButtonPress:
                if self._blackhole_enabled and getattr(event, "button", lambda: None)() == Qt.RightButton:
                    self._blackhole_active = True
                    self._blackhole_pos = cur
                    self._blackhole_charge = 0.15
                    self._bh_vx = 0.0
                    self._bh_vy = 0.0
                    self._last_mouse_pos = cur
                    self._last_mouse_time = now
                    if self._on_blackhole_used is not None:
                        try:
                            self._on_blackhole_used()
                        except Exception:
                            pass
                return False

            if etype == QEvent.MouseButtonRelease:
                if self._blackhole_active and getattr(event, "button", lambda: None)() == Qt.RightButton:
                    self._blackhole_pos = cur
                    self._release_blackhole()
                return False

            # MouseMove
            if self._last_mouse_pos is not None and (now - self._last_mouse_time) < 0.22:
                dx = cur.x() - self._last_mouse_pos.x()
                dy = cur.y() - self._last_mouse_pos.y()
                speed = math.hypot(dx, dy)
                if speed > 1.2:
                    scale = min(1.0, 28.0 / max(speed, 1e-3))
                    sx = dx * scale
                    sy = dy * scale
                    self._wind_vx = self._wind_vx * 0.30 + sx * 0.70
                    self._wind_vy = self._wind_vy * 0.30 + sy * 0.70
                    self._wind_pos = cur
                    self._wind_strength = min(1.0, max(self._wind_strength, speed / 15.0))
                    if self._blackhole_active:
                        self._bh_vx = self._bh_vx * 0.35 + sx * 0.65
                        self._bh_vy = self._bh_vy * 0.35 + sy * 0.65
            if self._blackhole_active:
                self._blackhole_pos = cur
            self._last_mouse_pos = cur
            self._last_mouse_time = now
        except Exception:
            pass
        return False

    def _apply_mouse_wind_to_ledges(self) -> None:
        if not self._mouse_wind_enabled or self._wind_pos is None or self._wind_strength < 0.25:
            return
        wx = self._wind_pos.x()
        wy = self._wind_pos.y()
        speed = math.hypot(self._wind_vx, self._wind_vy)
        if speed < 3.0:
            return

        # Subtle micro-touch radius so cursor gently brushes snow only when touching it
        radius = 34.0
        for ledge in self._ledges.values():
            if abs(wy - ledge.y) > radius:
                continue
            if wx + radius < ledge.x or wx - radius > ledge.x + ledge.width:
                continue
            start_b = ledge.bin_index(wx - radius)
            end_b = ledge.bin_index(wx + radius)
            for b in range(start_b, end_b + 1):
                h = ledge.heights[b]
                if h <= 0.35:
                    continue
                bx = ledge.x + (b + 0.5) * ledge.CELL_W
                by = ledge.y - h * 0.5
                dist = math.hypot(bx - wx, by - wy)
                if dist >= radius:
                    continue
                falloff = (1.0 - dist / radius) * self._wind_strength
                swept = min(h, (0.35 + speed * 0.045) * falloff)
                if swept > 0.15:
                    rem = h - swept
                    ledge.heights[b] = 0.0 if rem < 0.35 else rem
                    if len(self._flakes) < self.MAX_TOTAL_FLAKES and random.random() < min(0.45, swept * 0.55):
                        up_boost = min(-0.6, self._wind_vy * 0.16 - random.uniform(0.4, 1.1))
                        self._flakes.append(
                            _Flake(
                                x=bx + random.uniform(-1.5, 1.5),
                                y=by - random.uniform(1.0, 2.5),
                                vx=self._wind_vx * random.uniform(0.12, 0.26) + random.uniform(-0.35, 0.35),
                                vy=up_boost,
                                radius=random.uniform(1.2, 2.2),
                                alpha=random.randint(160, 230),
                                heavy=False,
                                no_stick_ticks=14,
                            )
                        )

    def _apply_blackhole_to_ledges(self) -> None:
        """Pull accumulated snow from ledges into the RMB black hole (infinite range in Ascend mode)."""
        if not self._blackhole_active or self._blackhole_pos is None:
            return
        bx = self._blackhole_pos.x()
        by = self._blackhole_pos.y()
        ascend = self._blackhole_ascend
        pull_r = 9999.0 if ascend else 155.0
        for ledge in self._ledges.values():
            if not ascend:
                if abs(by - ledge.y) > pull_r:
                    continue
                if bx + pull_r < ledge.x or bx - pull_r > ledge.x + ledge.width:
                    continue
                start_b = ledge.bin_index(bx - pull_r)
                end_b = ledge.bin_index(bx + pull_r)
            else:
                start_b = 0
                end_b = ledge.bins - 1
            for b in range(start_b, end_b + 1):
                h = ledge.heights[b]
                if h <= 0.35:
                    continue
                px = ledge.x + (b + 0.5) * ledge.CELL_W
                py = ledge.y - h * 0.5
                dx = bx - px
                dy = by - py
                dist = math.hypot(dx, dy)
                if dist >= pull_r or dist < 1.0:
                    continue
                falloff = 1.0 if ascend else (1.0 - dist / pull_r)
                pull = falloff * (0.5 + (1.4 if ascend else 0.75) * self._blackhole_charge)
                taken = min(h, (1.2 if ascend else 0.85) * pull)
                if taken > 0.2:
                    rem = h - taken
                    ledge.heights[b] = 0.0 if rem < 0.35 else rem
                    if len(self._flakes) < self.MAX_TOTAL_FLAKES and random.random() < (0.35 if ascend else 0.55):
                        inv = 1.0 / dist
                        spd = random.uniform(4.0, 8.5) if ascend else random.uniform(2.2, 5.0)
                        self._flakes.append(
                            _Flake(
                                x=px,
                                y=py - 1.5,
                                vx=dx * inv * spd,
                                vy=dy * inv * spd - 0.8,
                                radius=random.uniform(1.4, 2.6),
                                alpha=random.randint(190, 250),
                                heavy=False,
                                no_stick_ticks=20,
                            )
                        )

    def _step(self) -> None:
        if not self._enabled:
            return
        w = self.width()
        h = self.height()
        if w <= 0 or h <= 0:
            return

        self._tick_count += 1
        # Release black hole if RMB was released over a top-level context menu (missed by eventFilter)
        if self._blackhole_active and not (QApplication.mouseButtons() & Qt.RightButton):
            self._release_blackhole()
        if self._tick_count % 30 == 0:
            self._refresh_frost_buttons()
        self._step_frost_fades()
        if self._accumulate_enabled:
            if self._tick_count % 15 == 0:
                self._refresh_ledges()
        elif self._ledges:
            self._ledges.clear()

        if self._blackhole_active:
            self._blackhole_charge = min(1.0, self._blackhole_charge + 0.08)
            if self._accumulate_enabled:
                self._apply_blackhole_to_ledges()
            # Decay stored launch velocity gently if user stops moving while holding RMB
            self._bh_vx *= 0.88
            self._bh_vy *= 0.88
        elif self._accumulate_enabled:
            self._apply_mouse_wind_to_ledges()

        # Maintain steady ambient snowfall
        target_amb = self._target_ambient_count()
        ambient_count = sum(1 for f in self._flakes if not f.heavy)
        if ambient_count < target_amb and len(self._flakes) < self.MAX_TOTAL_FLAKES:
            spawn_n = min(2 if self._faster_snow else 1, target_amb - ambient_count)
            for _ in range(spawn_n):
                self._flakes.append(self._make_ambient_flake(w, y=-random.uniform(2.0, 12.0)))

        ledges = list(self._ledges.values()) if self._accumulate_enabled else []
        wind_active = (
            self._mouse_wind_enabled
            and (not self._blackhole_active)
            and self._wind_pos is not None
            and self._wind_strength > 0.06
        )
        wx = self._wind_pos.x() if self._wind_pos is not None else 0.0
        wy = self._wind_pos.y() if self._wind_pos is not None else 0.0
        wind_radius = 62.0

        bh_active = self._blackhole_active and self._blackhole_pos is not None
        bx = self._blackhole_pos.x() if self._blackhole_pos is not None else 0.0
        by = self._blackhole_pos.y() if self._blackhole_pos is not None else 0.0
        ascend = self._blackhole_ascend
        bh_radius = 9999.0 if ascend else 270.0

        avalanche_spawns: list[tuple[float, float]] = []
        next_flakes: list[_Flake] = []

        sm = self._speed_mult()
        for f in self._flakes:
            if f.no_stick_ticks > 0:
                f.no_stick_ticks -= 1

            f.phase += 0.045 if not self._faster_snow else 0.065
            sway = math.sin(f.phase) * ((0.028 if not self._faster_snow else 0.042) if not f.heavy else 0.01)
            f.vx = f.vx * (0.985 if bh_active else 0.96) + sway
            target_vy = (3.4 + f.radius * 0.45) if f.heavy else (0.72 + f.radius * 0.40) * sm
            grav_rate = 0.015 if bh_active else (0.045 if (f.vy < 0.0 and not f.heavy) else (0.12 if f.heavy else 0.06))
            f.vy = f.vy + (target_vy - f.vy) * grav_rate

            if bh_active:
                dx = bx - f.x
                dy = by - f.y
                dist = math.hypot(dx, dy)
                if dist < bh_radius:
                    # Pure additive softened gravity (no hard anchor / no wobble on RMB spam!)
                    soft = 34.0
                    inv = 1.0 / math.hypot(dist, soft)
                    falloff = 1.0 if ascend else (1.0 - dist / bh_radius)
                    accel = (2.8 if ascend else 1.25) * (0.45 + 0.85 * self._blackhole_charge) * falloff
                    swirl = accel * (0.38 if ascend else 0.28)
                    f.vx += (dx * inv) * accel - (dy * inv) * swirl
                    f.vy += (dy * inv) * accel + (dx * inv) * swirl
                    # Gentle terminal speed cap so flakes stay smooth
                    max_spd = 16.5 if ascend else 10.5
                    spd = math.hypot(f.vx, f.vy)
                    if spd > max_spd:
                        f.vx *= max_spd / spd
                        f.vy *= max_spd / spd
                    f.no_stick_ticks = max(f.no_stick_ticks, 6)
            elif wind_active:
                dx = f.x - wx
                dy = f.y - wy
                dist = math.hypot(dx, dy)
                if dist < wind_radius:
                    influence = (1.0 - dist / wind_radius) * self._wind_strength
                    # Gentle micro-breeze right around the cursor so it feels tactile without distracting
                    f.vx += self._wind_vx * influence * 0.075
                    vy_mult = 0.14 if self._wind_vy < 0.0 else 0.06
                    f.vy += self._wind_vy * influence * vy_mult

            prev_y = f.y
            f.x += f.vx
            f.y += f.vy

            if f.x < -12.0:
                f.x = float(w) + 8.0
            elif f.x > w + 12.0:
                f.x = -8.0

            landed = False
            if self._accumulate_enabled and f.no_stick_ticks == 0 and f.vy > 0.0 and not f.heavy and not bh_active:
                for ledge in ledges:
                    if ledge.x <= f.x <= ledge.x + ledge.width:
                        b_idx = ledge.bin_index(f.x)
                        surface_y = ledge.y - ledge.heights[b_idx]
                        if prev_y <= surface_y + 2.0 and f.y >= surface_y - 1.0:
                            stick_prob = 0.48 if self._faster_snow else 0.42
                            if random.random() < stick_prob:
                                spawns = ledge.deposit(f.x, amount=(0.95 + f.radius * 0.25) * self._deposit_mult())
                                if spawns:
                                    avalanche_spawns.extend(spawns)
                                landed = True
                            else:
                                f.no_stick_ticks = 6
                            break

            if landed:
                continue
            if f.y > h + 14.0:
                continue
            next_flakes.append(f)

        for ax, ay in avalanche_spawns:
            if len(next_flakes) >= self.MAX_TOTAL_FLAKES:
                break
            next_flakes.append(
                _Flake(
                    x=ax,
                    y=ay,
                    vx=random.uniform(-0.9, 0.9),
                    vy=random.uniform(1.6, 3.2),
                    radius=random.uniform(2.0, 3.3),
                    alpha=random.randint(205, 250),
                    heavy=True,
                    no_stick_ticks=12,
                )
            )

        self._flakes = next_flakes

        if self._accumulate_enabled and self._tick_count % 6 == 0:
            for ledge in ledges:
                ledge.smooth_step()

        self._wind_strength *= 0.84
        self._wind_vx *= 0.86
        self._wind_vy *= 0.86
        if self._wind_strength < 0.02:
            self._wind_strength = 0.0

        self.update()

    def paintEvent(self, _event: object) -> None:  # noqa: N802
        if not self._enabled:
            return
        painter = QPainter(self)
        painter.setRenderHint(QPainter.Antialiasing, True)

        if self._light_mode:
            flake_rgb = (130, 175, 225)
            drift_top = QColor(180, 215, 248, 225)
            drift_bot = QColor(215, 235, 252, 175)
            rim_col = QColor(120, 168, 220, 140)
            bh_core = QColor(40, 65, 110, int(110 * self._blackhole_charge))
            bh_ring = QColor(59, 130, 246, int(155 * self._blackhole_charge))
        else:
            flake_rgb = (240, 248, 255)
            drift_top = QColor(246, 250, 255, 238)
            drift_bot = QColor(198, 222, 248, 175)
            rim_col = QColor(255, 255, 255, 185)
            bh_core = QColor(5, 8, 16, int(165 * self._blackhole_charge))
            bh_ring = QColor(125, 211, 252, int(145 * self._blackhole_charge))

        # 0. Draw frostbitten crystalline side edges on the Start Analysis button
        self._draw_frostbite_effect(painter)

        # 1. Draw only real localized snow mounds when UI accumulation is enabled
        if self._accumulate_enabled:
            for ledge in self._ledges.values():
                segments = ledge.get_mound_segments(min_h=0.35)
                if not segments:
                    continue
                base_y = float(ledge.y) + 0.5
                grad = QLinearGradient(0.0, base_y - ledge.max_height, 0.0, base_y)
                grad.setColorAt(0.0, drift_top)
                grad.setColorAt(1.0, drift_bot)
                painter.setPen(QPen(rim_col, 0.75))
                painter.setBrush(grad)

                for s_idx, e_idx in segments:
                    left_x = float(ledge.x) + max(0.0, (s_idx - 0.5) * ledge.CELL_W)
                    right_x = float(ledge.x) + min(float(ledge.width), (e_idx + 1.5) * ledge.CELL_W)
                    pts: list[tuple[float, float]] = [(left_x, base_y)]
                    for i in range(s_idx, e_idx + 1):
                        px = float(ledge.x) + (i + 0.5) * ledge.CELL_W
                        py = base_y - min(ledge.max_height + 2.0, ledge.heights[i])
                        pts.append((px, py))
                    pts.append((right_x, base_y))

                    path = QPainterPath()
                    path.moveTo(pts[0][0], pts[0][1])
                    for i in range(1, len(pts)):
                        mx = (pts[i - 1][0] + pts[i][0]) * 0.5
                        my = (pts[i - 1][1] + pts[i][1]) * 0.5
                        path.quadTo(pts[i - 1][0], pts[i - 1][1], mx, my)
                    path.lineTo(pts[-1][0], pts[-1][1])
                    path.closeSubpath()
                    painter.drawPath(path)

        # 2. Subtle mini black-hole gravity ring while RMB is held (stronger glow in Ascend mode)
        if self._blackhole_active and self._blackhole_pos is not None and self._blackhole_charge > 0.05:
            r_outer = (22.0 + 18.0 * self._blackhole_charge) if self._blackhole_ascend else (14.0 + 10.0 * self._blackhole_charge)
            ring_col = (
                QColor(168, 85, 247, int(195 * self._blackhole_charge))
                if self._blackhole_ascend
                else bh_ring
            )
            rgrad = QRadialGradient(self._blackhole_pos, r_outer)
            rgrad.setColorAt(0.0, bh_core)
            rgrad.setColorAt(0.60, ring_col)
            rgrad.setColorAt(1.0, QColor(0, 0, 0, 0))
            painter.setPen(Qt.NoPen)
            painter.setBrush(rgrad)
            painter.drawEllipse(self._blackhole_pos, r_outer, r_outer)

        # 3. Draw falling, wind-lifted, and orbiting snowflakes
        painter.setPen(Qt.NoPen)
        for f in self._flakes:
            painter.setBrush(QColor(flake_rgb[0], flake_rgb[1], flake_rgb[2], f.alpha))
            painter.drawEllipse(QPointF(f.x, f.y), f.radius, f.radius)

        painter.end()
