"""Custom QPainter charts, gauges, topology graphs, heatmaps, and maps matching the UI designs."""

from __future__ import annotations

import math
from typing import Sequence

from decentraeyes.desktop.qt_compat import Qt, QtCore, QtGui, QtWidgets
from decentraeyes.desktop.themes import DARK_THEME, ThemePalette


class ThemedCanvas(QtWidgets.QWidget):
    """Base widget supporting Light and Dark theme updates."""

    def __init__(self, theme: ThemePalette = DARK_THEME, parent: QtWidgets.QWidget | None = None) -> None:
        super().__init__(parent)
        self.theme = theme

    def set_theme(self, theme: ThemePalette) -> None:
        self.theme = theme
        self.update()


class BrandLogoWidget(ThemedCanvas):
    """Glowing cyber-eye shield emblem from the sidebar header."""

    def __init__(self, theme: ThemePalette = DARK_THEME) -> None:
        super().__init__(theme)
        self.setFixedSize(46, 46)

    def paintEvent(self, _event: QtGui.QPaintEvent) -> None:
        p = QtGui.QPainter(self)
        p.setRenderHint(QtGui.QPainter.RenderHint.Antialiasing)
        w, h = self.width(), self.height()

        # Shield outline
        shield = QtGui.QPainterPath()
        shield.moveTo(w * 0.5, 4)
        shield.lineTo(w - 6, h * 0.22)
        shield.quadTo(w - 7, h * 0.72, w * 0.5, h - 4)
        shield.quadTo(7, h * 0.72, 6, h * 0.22)
        shield.closeSubpath()

        grad = QtGui.QLinearGradient(0, 0, w, h)
        grad.setColorAt(0, QtGui.QColor("#0ea5e9"))
        grad.setColorAt(1, QtGui.QColor("#1d4ed8"))
        p.setBrush(grad)
        p.setPen(QtGui.QPen(QtGui.QColor("#60a5fa"), 1.6))
        p.drawPath(shield)

        # Eye inside shield
        p.setBrush(QtGui.QColor("#e0f2fe"))
        p.setPen(QtCore.Qt.PenStyle.NoPen)
        eye = QtGui.QPainterPath()
        eye.moveTo(w * 0.22, h * 0.48)
        eye.quadTo(w * 0.5, h * 0.25, w * 0.78, h * 0.48)
        eye.quadTo(w * 0.5, h * 0.71, w * 0.22, h * 0.48)
        p.drawPath(eye)

        p.setBrush(QtGui.QColor("#0c4a6e"))
        p.drawEllipse(QtCore.QPointF(w * 0.5, h * 0.48), 5.0, 5.0)
        p.setBrush(QtGui.QColor("#38bdf8"))
        p.drawEllipse(QtCore.QPointF(w * 0.5, h * 0.48), 2.3, 2.3)


class HeartbeatWaveWidget(ThemedCanvas):
    """ECG green pulse wave inside the sidebar 'System Healthy' box."""

    def __init__(self, theme: ThemePalette = DARK_THEME) -> None:
        super().__init__(theme)
        self.setMinimumHeight(34)
        self._healthy = True

    def set_healthy(self, healthy: bool) -> None:
        self._healthy = healthy
        self.update()

    def paintEvent(self, _event: QtGui.QPaintEvent) -> None:
        p = QtGui.QPainter(self)
        p.setRenderHint(QtGui.QPainter.RenderHint.Antialiasing)
        w, h = self.width(), self.height()
        mid = h * 0.55
        color = QtGui.QColor("#10b981" if self._healthy else "#ef4444")

        pts = [
            (0.0, mid),
            (w * 0.22, mid),
            (w * 0.28, mid - 4),
            (w * 0.34, mid + 3),
            (w * 0.40, mid - 14),
            (w * 0.46, mid + 12),
            (w * 0.52, mid - 6),
            (w * 0.58, mid),
            (w * 0.78, mid),
            (w * 0.83, mid - 5),
            (w * 0.88, mid),
            (w, mid),
        ]
        path = QtGui.QPainterPath(QtCore.QPointF(*pts[0]))
        for x, y in pts[1:]:
            path.lineTo(x, y)

        p.setPen(QtGui.QPen(color, 2.2))
        p.drawPath(path)


class WelcomeBannerWidget(ThemedCanvas):
    """Hero welcome banner with shield badge and cyber globe mesh (Image 1)."""

    def __init__(self, username: str = "Administrator", theme: ThemePalette = DARK_THEME) -> None:
        super().__init__(theme)
        self.username = username
        self.subtitle = "Your cybersecurity environment is under control."
        self.setFixedHeight(104)

    def set_user(self, username: str, subtitle: str | None = None) -> None:
        self.username = username
        if subtitle:
            self.subtitle = subtitle
        self.update()

    def paintEvent(self, _event: QtGui.QPaintEvent) -> None:
        p = QtGui.QPainter(self)
        p.setRenderHint(QtGui.QPainter.RenderHint.Antialiasing)
        w, h = self.width(), self.height()

        bg = QtGui.QLinearGradient(0, 0, w, h)
        if self.theme.is_dark:
            bg.setColorAt(0.0, QtGui.QColor("#0f223d"))
            bg.setColorAt(0.55, QtGui.QColor("#102c52"))
            bg.setColorAt(1.0, QtGui.QColor("#081933"))
        else:
            bg.setColorAt(0.0, QtGui.QColor("#102b55"))
            bg.setColorAt(0.65, QtGui.QColor("#174ea6"))
            bg.setColorAt(1.0, QtGui.QColor("#087f8c"))

        rect = QtCore.QRectF(1, 1, w - 2, h - 2)
        p.setBrush(bg)
        p.setPen(QtGui.QPen(QtGui.QColor("#274b7a"), 1.2))
        p.drawRoundedRect(rect, 12, 12)

        # Cyber globe wireframe on right
        cx, cy, r = w - 135, h * 0.72, 72
        globe_pen = QtGui.QPen(QtGui.QColor(56, 189, 248, 85), 1.1)
        p.setPen(globe_pen)
        p.setBrush(QtGui.QColor(14, 165, 233, 28))
        p.drawEllipse(QtCore.QPointF(cx, cy), r, r)
        for rx in (18, 38, 56):
            p.drawEllipse(QtCore.QPointF(cx, cy), rx, r)
        for dy in (-36, -16, 4, 24):
            p.drawArc(int(cx - r), int(cy + dy - 18), int(r * 2), 36, 0, 180 * 16)

        # Network constellation dots
        p.setBrush(QtGui.QColor(125, 211, 252, 170))
        nodes = [(w - 310, 26), (w - 255, 62), (w - 205, 34), (w - 170, 74), (w - 75, 24)]
        for i in range(len(nodes) - 1):
            p.setPen(QtGui.QPen(QtGui.QColor(56, 189, 248, 70), 1.0))
            p.drawLine(nodes[i][0], nodes[i][1], nodes[i + 1][0], nodes[i + 1][1])
        p.setPen(QtCore.Qt.PenStyle.NoPen)
        for nx, ny in nodes:
            p.drawEllipse(QtCore.QPointF(nx, ny), 3.0, 3.0)

        # Left shield check icon
        sx, sy = 36, h * 0.5
        p.setBrush(QtGui.QColor(16, 185, 129, 45))
        p.setPen(QtGui.QPen(QtGui.QColor("#2dd4bf"), 2.2))
        shield = QtGui.QPainterPath()
        shield.moveTo(sx, sy - 22)
        shield.lineTo(sx + 20, sy - 13)
        shield.quadTo(sx + 19, sy + 12, sx, sy + 24)
        shield.quadTo(sx - 19, sy + 12, sx - 20, sy - 13)
        shield.closeSubpath()
        p.drawPath(shield)
        p.drawPolyline(
            [
                QtCore.QPointF(sx - 7, sy),
                QtCore.QPointF(sx - 1, sy + 7),
                QtCore.QPointF(sx + 9, sy - 7),
            ]
        )

        # Text
        p.setPen(QtGui.QColor("#ffffff"))
        title_font = QtGui.QFont("Segoe UI", 18, QtGui.QFont.Weight.Bold)
        p.setFont(title_font)
        p.drawText(76, 46, f"Welcome back, {self.username}!")

        p.setPen(QtGui.QColor("#cbd5e1"))
        sub_font = QtGui.QFont("Segoe UI", 10)
        p.setFont(sub_font)
        p.drawText(76, 72, self.subtitle)


class MultiSeriesAreaChart(ThemedCanvas):
    """Smooth neon multi-series area/line chart (Dashboard Security Overview & Flow Probe)."""

    def __init__(
        self,
        series_names: Sequence[str] = ("Total Events", "Threats"),
        series_colors: Sequence[str] = ("#38bdf8", "#ef4444"),
        x_labels: Sequence[str] = ("12AM", "4AM", "8AM", "12PM", "4PM", "8PM", "12AM"),
        theme: ThemePalette = DARK_THEME,
    ) -> None:
        super().__init__(theme)
        self.series_names = list(series_names)
        self.series_colors = list(series_colors)
        self.x_labels = list(x_labels)
        self.series_data: list[list[float]] = [[0.0, 0.0], [0.0, 0.0]]
        self.setMinimumHeight(190)

    def set_data(
        self,
        series_data: list[list[float]],
        x_labels: Sequence[str] | None = None,
    ) -> None:
        self.series_data = series_data
        if x_labels is not None:
            self.x_labels = list(x_labels)
        self.update()

    def paintEvent(self, _event: QtGui.QPaintEvent) -> None:
        p = QtGui.QPainter(self)
        p.setRenderHint(QtGui.QPainter.RenderHint.Antialiasing)
        w, h = self.width(), self.height()
        left, top, right, bottom = 42, 22, w - 16, h - 28
        plot_w = max(10.0, right - left)
        plot_h = max(10.0, bottom - top)

        max_val = max(
            [10.0] + [v for series in self.series_data for v in series]
        ) * 1.15

        # Grid lines
        grid_color = QtGui.QColor(self.theme.border)
        text_color = QtGui.QColor(self.theme.text_muted)
        p.setFont(QtGui.QFont("Segoe UI", 8))
        for i in range(5):
            y = top + plot_h * (i / 4.0)
            p.setPen(QtGui.QPen(grid_color, 1, Qt.PenStyle.DashLine))
            p.drawLine(int(left), int(y), int(right), int(y))
            val = int(max_val * (1.0 - i / 4.0))
            p.setPen(text_color)
            p.drawText(4, int(y + 4), str(val))

        # X labels
        n_labels = max(2, len(self.x_labels))
        for i, lbl in enumerate(self.x_labels):
            x = left + plot_w * (i / (n_labels - 1))
            p.setPen(text_color)
            p.drawText(int(x - 16), h - 6, lbl)

        # Series curves
        for s_idx, vals in enumerate(self.series_data):
            if len(vals) < 2:
                continue
            col = QtGui.QColor(self.series_colors[s_idx % len(self.series_colors)])
            pts = [
                QtCore.QPointF(
                    left + plot_w * (i / (len(vals) - 1)),
                    bottom - plot_h * (max(0.0, v) / max_val),
                )
                for i, v in enumerate(vals)
            ]

            line_path = QtGui.QPainterPath(pts[0])
            for i in range(len(pts) - 1):
                p0, p1 = pts[i], pts[i + 1]
                cx = (p0.x() + p1.x()) / 2.0
                line_path.cubicTo(cx, p0.y(), cx, p1.y(), p1.x(), p1.y())

            fill_path = QtGui.QPainterPath(line_path)
            fill_path.lineTo(pts[-1].x(), bottom)
            fill_path.lineTo(pts[0].x(), bottom)
            fill_path.closeSubpath()

            fill_grad = QtGui.QLinearGradient(0, top, 0, bottom)
            c_top = QtGui.QColor(col)
            c_top.setAlpha(78)
            c_bot = QtGui.QColor(col)
            c_bot.setAlpha(5)
            fill_grad.setColorAt(0, c_top)
            fill_grad.setColorAt(1, c_bot)
            p.setPen(QtCore.Qt.PenStyle.NoPen)
            p.setBrush(fill_grad)
            p.drawPath(fill_path)

            p.setBrush(QtCore.Qt.BrushStyle.NoBrush)
            p.setPen(QtGui.QPen(col, 2.4))
            p.drawPath(line_path)

        # Legend
        lx = left + 8
        for idx, name in enumerate(self.series_names):
            col = QtGui.QColor(self.series_colors[idx % len(self.series_colors)])
            p.setBrush(col)
            p.setPen(QtCore.Qt.PenStyle.NoPen)
            p.drawEllipse(QtCore.QPointF(lx, 10), 4.0, 4.0)
            p.setPen(QtGui.QColor(self.theme.text_secondary))
            p.drawText(int(lx + 8), 14, name)
            lx += 110


class ProtectionRingGauge(ThemedCanvas):
    """Donut progress ring ('96% Protection Rate' / 'In & Out 27%')."""

    def __init__(
        self,
        percent: float = 96.0,
        subtitle: str = "Protection\nRate",
        ring_color: str = "#10b981",
        size: int = 144,
        theme: ThemePalette = DARK_THEME,
    ) -> None:
        super().__init__(theme)
        self.percent = percent
        self.subtitle = subtitle
        self.ring_color = ring_color
        self.setFixedSize(size, size)

    def set_value(self, percent: float, subtitle: str | None = None) -> None:
        self.percent = max(0.0, min(100.0, percent))
        if subtitle is not None:
            self.subtitle = subtitle
        self.update()

    def paintEvent(self, _event: QtGui.QPaintEvent) -> None:
        p = QtGui.QPainter(self)
        p.setRenderHint(QtGui.QPainter.RenderHint.Antialiasing)
        w, h = self.width(), self.height()
        margin = 14
        rect = QtCore.QRectF(margin, margin, w - 2 * margin, h - 2 * margin)

        p.setPen(QtGui.QPen(QtGui.QColor(self.theme.border), 11, Qt.PenStyle.SolidLine, Qt.PenCapStyle.RoundCap))
        p.drawArc(rect, 0, 360 * 16)

        p.setPen(QtGui.QPen(QtGui.QColor(self.ring_color), 11, Qt.PenStyle.SolidLine, Qt.PenCapStyle.RoundCap))
        span = int(-360 * 16 * (self.percent / 100.0))
        p.drawArc(rect, 90 * 16, span)

        p.setPen(QtGui.QColor(self.theme.text_primary))
        p.setFont(QtGui.QFont("Segoe UI", 18, QtGui.QFont.Weight.Bold))
        p.drawText(QtCore.QRectF(0, h * 0.24, w, h * 0.34), Qt.AlignmentFlag.AlignCenter, f"{int(round(self.percent))}%")

        p.setPen(QtGui.QColor(self.theme.text_muted))
        p.setFont(QtGui.QFont("Segoe UI", 8))
        p.drawText(QtCore.QRectF(0, h * 0.52, w, h * 0.30), Qt.AlignmentFlag.AlignCenter, self.subtitle)


class NetworkWorldMapWidget(ThemedCanvas):
    """Stylized dot-matrix world activity map with glowing telemetry hotspots (Image 1)."""

    def __init__(self, theme: ThemePalette = DARK_THEME) -> None:
        super().__init__(theme)
        self.setMinimumHeight(140)
        self._hotspots: list[tuple[float, float, str]] = [
            (0.24, 0.38, "#38bdf8"),
            (0.49, 0.32, "#10b981"),
            (0.55, 0.56, "#ef4444"),
            (0.75, 0.42, "#38bdf8"),
        ]

    def set_threat_active(self, active: bool) -> None:
        self._hotspots[2] = (0.55, 0.56, "#ef4444" if active else "#10b981")
        self.update()

    def paintEvent(self, _event: QtGui.QPaintEvent) -> None:
        p = QtGui.QPainter(self)
        p.setRenderHint(QtGui.QPainter.RenderHint.Antialiasing)
        w, h = self.width(), self.height()

        dot_col = QtGui.QColor("#243b5e" if self.theme.is_dark else "#cbd5e1")
        p.setPen(QtCore.Qt.PenStyle.NoPen)
        p.setBrush(dot_col)

        # Coarse continent silhouettes using normalized (x, y) blocks
        regions = [
            (0.12, 0.20, 0.30, 0.48),  # North America
            (0.24, 0.52, 0.35, 0.85),  # South America
            (0.44, 0.18, 0.60, 0.40),  # Europe
            (0.46, 0.42, 0.62, 0.78),  # Africa
            (0.61, 0.20, 0.88, 0.56),  # Asia
            (0.76, 0.62, 0.88, 0.80),  # Oceania
        ]
        step_x, step_y = max(6, w // 44), max(6, h // 18)
        for gx in range(8, w - 8, step_x):
            nx = gx / w
            for gy in range(8, h - 8, step_y):
                ny = gy / h
                if any(x0 <= nx <= x1 and y0 <= ny <= y1 for x0, y0, x1, y1 in regions):
                    p.drawEllipse(QtCore.QPointF(gx, gy), 1.8, 1.8)

        for hx, hy, color_hex in self._hotspots:
            cx, cy = hx * w, hy * h
            c = QtGui.QColor(color_hex)
            halo = QtGui.QColor(c)
            halo.setAlpha(70)
            p.setBrush(halo)
            p.drawEllipse(QtCore.QPointF(cx, cy), 10.0, 10.0)
            p.setBrush(c)
            p.drawEllipse(QtCore.QPointF(cx, cy), 4.0, 4.0)


class WifiRssiSpectrumWidget(ThemedCanvas):
    """Multi-wave RSSI channel spectrum + vertical signal bars (Image 2 left panel)."""

    def __init__(self, theme: ThemePalette = DARK_THEME) -> None:
        super().__init__(theme)
        self.rssi_dbm = -42
        self.setMinimumHeight(260)

    def set_rssi(self, rssi_dbm: int) -> None:
        self.rssi_dbm = rssi_dbm
        self.update()

    def paintEvent(self, _event: QtGui.QPaintEvent) -> None:
        p = QtGui.QPainter(self)
        p.setRenderHint(QtGui.QPainter.RenderHint.Antialiasing)
        w, h = self.width(), self.height()

        colors = ["#22d3ee", "#8b5cf6", "#ec4899", "#38bdf8"]
        for idx, hex_c in enumerate(colors):
            col = QtGui.QColor(hex_c)
            col.setAlpha(180)
            p.setPen(QtGui.QPen(col, 2.0))
            path = QtGui.QPainterPath()
            for step in range(41):
                t = step / 40.0
                y = 14 + (h - 28) * t
                amp = (w * 0.24) * math.sin(t * math.pi * (2.2 + idx * 0.45) + idx)
                x = w * 0.5 + amp
                if step == 0:
                    path.moveTo(x, y)
                else:
                    path.lineTo(x, y)
            p.drawPath(path)

        # Signal level bars on sides
        bar_cols = ["#22d3ee", "#ec4899"]
        for i, bx in enumerate((14, w - 24)):
            p.setBrush(QtGui.QColor(self.theme.border))
            p.setPen(QtCore.Qt.PenStyle.NoPen)
            p.drawRoundedRect(bx, 30, 8, h - 60, 4, 4)
            fill_h = int((h - 60) * (0.72 if i == 0 else 0.54))
            p.setBrush(QtGui.QColor(bar_cols[i]))
            p.drawRoundedRect(bx, h - 30 - fill_h, 8, fill_h, 4, 4)


class WifiTopologyGraphWidget(ThemedCanvas):
    """Radial Wi-Fi topology graph with central router and threat callout badges (Image 2)."""

    def __init__(self, theme: ThemePalette = DARK_THEME) -> None:
        super().__init__(theme)
        self.nodes: list[dict[str, str | bool]] = []
        self.setMinimumHeight(250)

    def set_nodes(self, nodes: list[dict[str, str | bool]]) -> None:
        self.nodes = nodes[:8]
        self.update()

    def paintEvent(self, _event: QtGui.QPaintEvent) -> None:
        p = QtGui.QPainter(self)
        p.setRenderHint(QtGui.QPainter.RenderHint.Antialiasing)
        w, h = self.width(), self.height()
        cx, cy = w * 0.5, h * 0.54
        if not self.nodes:
            p.setPen(QtGui.QColor(self.theme.text_muted))
            p.setFont(QtGui.QFont("Segoe UI", 10))
            p.drawText(
                QtCore.QRectF(0, 0, w, h),
                Qt.AlignmentFlag.AlignCenter,
                "No wireless sensors or access points detected yet.",
            )
            return
        rx, ry = max(90.0, w * 0.34), max(65.0, h * 0.32)

        n = max(1, len(self.nodes))
        for i, node in enumerate(self.nodes):
            angle = -math.pi / 2 + (2 * math.pi * i / n)
            nx = cx + rx * math.cos(angle)
            ny = cy + ry * math.sin(angle)
            threat = str(node.get("threat", ""))
            link_col = QtGui.QColor("#ef4444" if threat else "#22d3ee")
            link_col.setAlpha(190)
            p.setPen(QtGui.QPen(link_col, 2.2))
            p.drawLine(QtCore.QPointF(cx, cy), QtCore.QPointF(nx, ny))

            # Node circle
            p.setBrush(QtGui.QColor("#3b0d16" if threat else self.theme.bg_card_alt))
            p.setPen(QtGui.QPen(QtGui.QColor("#ef4444" if threat else "#38bdf8"), 2.0))
            p.drawEllipse(QtCore.QPointF(nx, ny), 20, 20)

            p.setPen(QtGui.QColor(self.theme.text_primary))
            p.setFont(QtGui.QFont("Segoe UI", 8, QtGui.QFont.Weight.Bold))
            p.drawText(QtCore.QRectF(nx - 62, ny + 22, 124, 18), Qt.AlignmentFlag.AlignCenter, str(node["label"])[:18])

            if threat:
                badge_rect = QtCore.QRectF(nx - 64, ny - 44, 128, 22)
                p.setBrush(QtGui.QColor("#dc2626"))
                p.setPen(QtGui.QPen(QtGui.QColor("#fca5a5"), 1.0))
                p.drawRoundedRect(badge_rect, 6, 6)
                p.setPen(QtGui.QColor("#ffffff"))
                p.setFont(QtGui.QFont("Segoe UI", 7, QtGui.QFont.Weight.Bold))
                p.drawText(badge_rect, Qt.AlignmentFlag.AlignCenter, threat[:22])

        # Center gateway hub
        p.setBrush(QtGui.QColor("#0ea5e9"))
        p.setPen(QtGui.QPen(QtGui.QColor("#bae6fd"), 2.5))
        p.drawEllipse(QtCore.QPointF(cx, cy), 26, 26)
        p.setPen(QtGui.QColor("#ffffff"))
        p.setFont(QtGui.QFont("Segoe UI", 8, QtGui.QFont.Weight.Bold))
        p.drawText(QtCore.QRectF(cx - 26, cy - 10, 52, 20), Qt.AlignmentFlag.AlignCenter, "GATEWAY")


class TrafficLightThreatWidget(ThemedCanvas):
    """Three-circle Threat Level gauge (Low / Medium / High) from WiFi Monitor right panel."""

    def __init__(self, level: str = "high", theme: ThemePalette = DARK_THEME) -> None:
        super().__init__(theme)
        self.level = level.lower()
        self.setFixedHeight(76)

    def set_level(self, level: str) -> None:
        self.level = level.lower()
        self.update()

    def paintEvent(self, _event: QtGui.QPaintEvent) -> None:
        p = QtGui.QPainter(self)
        p.setRenderHint(QtGui.QPainter.RenderHint.Antialiasing)
        w = self.width()
        specs = [
            ("low", "#10b981", "Low", w * 0.22),
            ("medium", "#f59e0b", "Medium", w * 0.50),
            ("high", "#ef4444", "High", w * 0.78),
        ]
        for key, hex_c, label, cx in specs:
            active = self.level == key or (key == "high" and self.level == "critical")
            c = QtGui.QColor(hex_c)
            if not active:
                c.setAlpha(60)
            p.setBrush(c)
            p.setPen(QtGui.QPen(QtGui.QColor(hex_c), 2.5 if active else 1.2))
            p.drawEllipse(QtCore.QPointF(cx, 28), 19, 19)
            p.setPen(QtGui.QColor(self.theme.text_secondary))
            p.setFont(QtGui.QFont("Segoe UI", 8, QtGui.QFont.Weight.Bold if active else QtGui.QFont.Weight.Normal))
            p.drawText(QtCore.QRectF(cx - 28, 52, 56, 18), Qt.AlignmentFlag.AlignCenter, label)


class DonutBreakdownWidget(ThemedCanvas):
    """Multi-slice donut chart for wireless anomaly categories (Image 2 bottom right)."""

    def __init__(self, theme: ThemePalette = DARK_THEME) -> None:
        super().__init__(theme)
        self.slices: list[tuple[str, float, str]] = []
        self.setMinimumHeight(140)

    def set_slices(self, slices: list[tuple[str, float, str]]) -> None:
        self.slices = [(n, v, c) for n, v, c in slices if v > 0]
        self.update()

    def paintEvent(self, _event: QtGui.QPaintEvent) -> None:
        p = QtGui.QPainter(self)
        p.setRenderHint(QtGui.QPainter.RenderHint.Antialiasing)
        w, h = self.width(), self.height()
        total = sum(v for _, v, _ in self.slices)
        if not self.slices or total <= 0:
            p.setPen(QtGui.QColor(self.theme.text_muted))
            p.setFont(QtGui.QFont("Segoe UI", 9))
            p.drawText(QtCore.QRectF(0, 0, w, h), Qt.AlignmentFlag.AlignCenter, "No wireless anomalies")
            return
        d = min(w * 0.52, h - 20)
        rect = QtCore.QRectF(14, (h - d) / 2, d, d)

        start = 90 * 16
        for _, val, hex_c in self.slices:
            span = int(-360 * 16 * (val / total))
            p.setPen(QtGui.QPen(QtGui.QColor(self.theme.bg_card), 2))
            p.setBrush(QtGui.QColor(hex_c))
            p.drawPie(rect, start, span)
            start += span

        # Inner cutout
        inner = rect.adjusted(d * 0.28, d * 0.28, -d * 0.28, -d * 0.28)
        p.setBrush(QtGui.QColor(self.theme.bg_card))
        p.setPen(QtCore.Qt.PenStyle.NoPen)
        p.drawEllipse(inner)

        # Legend
        lx = rect.right() + 14
        ly = 24
        p.setFont(QtGui.QFont("Segoe UI", 8))
        for name, val, hex_c in self.slices:
            p.setBrush(QtGui.QColor(hex_c))
            p.setPen(QtCore.Qt.PenStyle.NoPen)
            p.drawRect(int(lx), int(ly - 8), 10, 10)
            p.setPen(QtGui.QColor(self.theme.text_secondary))
            p.drawText(int(lx + 15), int(ly), f"{name}: {int(val)}")
            ly += 22


class MiniBarSparklineWidget(ThemedCanvas):
    """Mini bar sparkline used inside the 5 Network Flow Probe KPI cards (Image 5)."""

    def __init__(self, bar_color: str = "#38bdf8", theme: ThemePalette = DARK_THEME) -> None:
        super().__init__(theme)
        self.bar_color = bar_color
        self.values: list[float] = [0.0]
        self.setFixedHeight(38)

    def set_values(self, values: list[float]) -> None:
        self.values = values[-12:] if values else [0.0]
        self.update()

    def paintEvent(self, _event: QtGui.QPaintEvent) -> None:
        p = QtGui.QPainter(self)
        p.setRenderHint(QtGui.QPainter.RenderHint.Antialiasing)
        w, h = self.width(), self.height()
        n = max(1, len(self.values))
        mx = max([1.0] + self.values)
        bw = max(3.0, (w - 8) / (n * 1.5))
        gap = bw * 0.5
        p.setPen(QtCore.Qt.PenStyle.NoPen)
        p.setBrush(QtGui.QColor(self.bar_color))
        for i, val in enumerate(self.values):
            bh = max(3.0, (h - 6) * (val / mx))
            x = 4 + i * (bw + gap)
            p.drawRoundedRect(QtCore.QRectF(x, h - 3 - bh, bw, bh), 1.5, 1.5)


class HexActivityHeatmapWidget(ThemedCanvas):
    """Hex/dot traffic density matrix at the bottom of Network Flow Probe (Image 5)."""

    def __init__(self, theme: ThemePalette = DARK_THEME) -> None:
        super().__init__(theme)
        self.intensities: list[float] = [0.05] * 32
        self.setFixedHeight(74)

    def set_intensities(self, intensities: list[float]) -> None:
        self.intensities = intensities if intensities else [0.05] * 32
        self.update()

    def paintEvent(self, _event: QtGui.QPaintEvent) -> None:
        p = QtGui.QPainter(self)
        p.setRenderHint(QtGui.QPainter.RenderHint.Antialiasing)
        w, h = self.width(), self.height()
        cols, rows = 32, 4
        dx = (w - 16) / cols
        dy = (h - 10) / rows
        r = min(dx, dy) * 0.38
        p.setPen(QtCore.Qt.PenStyle.NoPen)
        for row in range(rows):
            for col in range(cols):
                idx = (row * cols + col) % len(self.intensities)
                val = max(0.05, min(1.0, self.intensities[idx]))
                c = QtGui.QColor("#10b981" if col > cols // 2 else "#2f81f7")
                c.setAlpha(int(40 + 215 * val))
                p.setBrush(c)
                cx = 10 + col * dx + (dx * 0.25 if row % 2 else 0)
                cy = 8 + row * dy
                p.drawEllipse(QtCore.QPointF(cx, cy), r, r)


class ProtocolBubbleChartWidget(ThemedCanvas):
    """Glowing protocol spheres sized by share (TCP 80, UDP, HTTPS, DNS) (Image 5)."""

    def __init__(self, theme: ThemePalette = DARK_THEME) -> None:
        super().__init__(theme)
        self.bubbles: list[tuple[str, int, str]] = [
            ("TCP 80", 54, "#2563eb"),
            ("UDP 52", 18, "#f97316"),
            ("TCP 162", 16, "#8b5cf6"),
            ("TCP 54", 12, "#ef4444"),
            ("TLS 32", 10, "#10b981"),
        ]
        self.setMinimumHeight(200)

    def set_bubbles(self, bubbles: list[tuple[str, int, str]]) -> None:
        if bubbles:
            self.bubbles = bubbles[:5]
            self.update()

    def paintEvent(self, _event: QtGui.QPaintEvent) -> None:
        p = QtGui.QPainter(self)
        p.setRenderHint(QtGui.QPainter.RenderHint.Antialiasing)
        w, h = self.width(), self.height()
        cx, cy = w * 0.5, h * 0.5

        # Concentric radar rings
        p.setBrush(QtCore.Qt.BrushStyle.NoBrush)
        for rr in (42, 72, 102):
            p.setPen(QtGui.QPen(QtGui.QColor(self.theme.border), 1, Qt.PenStyle.DashLine))
            p.drawEllipse(QtCore.QPointF(cx, cy), rr, rr)

        positions = [
            (cx, cy, 42),
            (cx - 72, cy + 44, 28),
            (cx + 76, cy + 38, 26),
            (cx + 68, cy - 48, 22),
            (cx - 68, cy - 48, 20),
        ]
        for idx, (label, pct, hex_c) in enumerate(self.bubbles):
            bx, by, rad = positions[idx % len(positions)]
            c = QtGui.QColor(hex_c)
            grad = QtGui.QRadialGradient(bx - rad * 0.3, by - rad * 0.3, rad * 1.3)
            grad.setColorAt(0, c.lighter(145))
            grad.setColorAt(0.7, c)
            grad.setColorAt(1, c.darker(150))
            p.setBrush(grad)
            p.setPen(QtGui.QPen(c.lighter(150), 1.4))
            p.drawEllipse(QtCore.QPointF(bx, by), rad, rad)
            p.setPen(QtGui.QColor("#ffffff"))
            p.setFont(QtGui.QFont("Segoe UI", 8, QtGui.QFont.Weight.Bold))
            p.drawText(QtCore.QRectF(bx - rad, by - 14, rad * 2, 28), Qt.AlignmentFlag.AlignCenter, f"{label}\n{pct}%")
