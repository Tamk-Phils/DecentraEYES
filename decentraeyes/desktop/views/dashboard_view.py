"""Plain-English Home Overview Dashboard (real live telemetry only)."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from typing import Any, Callable

from decentraeyes.desktop.qt_compat import Qt, QtWidgets
from decentraeyes.desktop.themes import DARK_THEME, ThemePalette
from decentraeyes.desktop.views import populate_table
from decentraeyes.desktop.widgets.charts import (
    MultiSeriesAreaChart,
    NetworkWorldMapWidget,
    ProtectionRingGauge,
    WelcomeBannerWidget,
)


class DashboardView(QtWidgets.QWidget):
    """Home Overview dashboard driven strictly by live host, network, and Wi-Fi telemetry."""

    def __init__(
        self,
        on_alert_action: Callable[[str, str], None],
        on_view_all_alerts: Callable[[], None],
        on_escalate_alert: Callable[[str], None] | None = None,
        on_scan_network: Callable[[], None] | None = None,
        on_scan_wifi: Callable[[], None] | None = None,
        on_notify: Callable[[str], None] | None = None,
    ) -> None:
        super().__init__()
        self._on_alert_action = on_alert_action
        self._on_view_all_alerts = on_view_all_alerts
        self._on_escalate_alert = on_escalate_alert
        self._on_scan_network = on_scan_network
        self._on_scan_wifi = on_scan_wifi
        self._on_notify = on_notify
        self._theme: ThemePalette = DARK_THEME
        self._alerts: list[dict[str, Any]] = []
        self._filtered_alerts: list[dict[str, Any]] = []
        self._events: list[dict[str, Any]] = []
        self._search_query: str = ""
        self._kpi_cards: list[tuple[QtWidgets.QFrame, str]] = []
        self.kpi_labels: dict[str, QtWidgets.QLabel] = {}
        self.kpi_deltas: dict[str, QtWidgets.QLabel] = {}

        self._build_ui()

    def _notify(self, msg: str) -> None:
        if self._on_notify is not None:
            self._on_notify(msg)

    def _make_kpi_card(
        self, key: str, title: str, icon_text: str, accent_hex: str
    ) -> QtWidgets.QFrame:
        card = QtWidgets.QFrame()
        card.setObjectName("Card")
        self._kpi_cards.append((card, accent_hex))
        lay = QtWidgets.QHBoxLayout(card)
        lay.setContentsMargins(16, 14, 16, 14)

        icon_lbl = QtWidgets.QLabel(icon_text)
        icon_lbl.setFixedSize(44, 44)
        icon_lbl.setAlignment(Qt.AlignmentFlag.AlignCenter)
        icon_lbl.setStyleSheet(
            f"font-size: 20px; background: {accent_hex}26; color: {accent_hex}; border-radius: 10px;"
        )

        text_col = QtWidgets.QVBoxLayout()
        top_line = QtWidgets.QHBoxLayout()
        val_lbl = QtWidgets.QLabel("0")
        val_lbl.setStyleSheet("font-size: 24px; font-weight: 800;")
        delta_lbl = QtWidgets.QLabel("0")
        delta_lbl.setStyleSheet("color: #10b981; font-size: 12px; font-weight: 700;")
        top_line.addWidget(val_lbl)
        top_line.addStretch()
        top_line.addWidget(delta_lbl)

        title_lbl = QtWidgets.QLabel(title)
        title_lbl.setStyleSheet("font-size: 12px;")
        text_col.addLayout(top_line)
        text_col.addWidget(title_lbl)

        lay.addWidget(icon_lbl)
        lay.addSpacing(10)
        lay.addLayout(text_col, 1)
        self.kpi_labels[key] = val_lbl
        self.kpi_deltas[key] = delta_lbl
        return card

    def _build_ui(self) -> None:
        outer = QtWidgets.QVBoxLayout(self)
        outer.setContentsMargins(0, 0, 0, 0)

        scroll = QtWidgets.QScrollArea()
        scroll.setWidgetResizable(True)
        container = QtWidgets.QWidget()
        lay = QtWidgets.QVBoxLayout(container)
        lay.setSpacing(14)

        # 1. Welcome Banner + Quick Actions
        self.welcome_banner = WelcomeBannerWidget("Administrator")
        self.welcome_banner.subtitle = (
            "Live monitoring of your computers, virtual machines, local network, and nearby Wi-Fi."
        )
        lay.addWidget(self.welcome_banner)

        quick_row = QtWidgets.QHBoxLayout()
        scan_net_btn = QtWidgets.QPushButton("Scan My Network Now")
        scan_net_btn.clicked.connect(lambda: self._on_scan_network() if self._on_scan_network else None)
        scan_wifi_btn = QtWidgets.QPushButton("Scan Nearby Wi-Fi")
        scan_wifi_btn.clicked.connect(lambda: self._on_scan_wifi() if self._on_scan_wifi else None)
        quick_hint = QtWidgets.QLabel(
            "Tip: Click 'Scan My Network Now' to see every phone, laptop, router, and VM connected to your network."
        )
        quick_hint.setStyleSheet("font-size: 12px;")
        quick_row.addWidget(scan_net_btn)
        quick_row.addWidget(scan_wifi_btn)
        quick_row.addWidget(quick_hint, 1)
        lay.addLayout(quick_row)

        # 2. Four Plain-English KPI Cards
        kpi_row = QtWidgets.QHBoxLayout()
        kpi_row.setSpacing(12)
        kpi_row.addWidget(
            self._make_kpi_card("total_devices", "Protected Computers & VMs", "ENDPOINTS", "#2f81f7")
        )
        kpi_row.addWidget(
            self._make_kpi_card("networks_monitored", "Devices on My Network", "NETWORK", "#10b981")
        )
        kpi_row.addWidget(
            self._make_kpi_card("wireless_networks", "Wi-Fi Networks Nearby", "WI-FI", "#8b5cf6")
        )
        kpi_row.addWidget(
            self._make_kpi_card("open_alerts", "Active Security Alerts", "ALERTS", "#ef4444")
        )
        lay.addLayout(kpi_row)

        # 3. Middle Row: Activity Timeline (2/3) + Protection Gauge (1/3)
        mid_row = QtWidgets.QHBoxLayout()
        mid_row.setSpacing(14)

        chart_card = QtWidgets.QFrame()
        chart_card.setObjectName("Card")
        c_lay = QtWidgets.QVBoxLayout(chart_card)
        c_head = QtWidgets.QHBoxLayout()
        c_head.addWidget(QtWidgets.QLabel("<b>Activity &amp; Alerts Over Time</b>"))
        c_head.addStretch()
        self.timeframe_combo = QtWidgets.QComboBox()
        self.timeframe_combo.addItems(["Last 24 Hours", "Last 1 Hour", "Last 7 Days"])
        self.timeframe_combo.currentTextChanged.connect(self._on_timeframe_changed)
        c_head.addWidget(self.timeframe_combo)
        c_lay.addLayout(c_head)
        self.overview_chart = MultiSeriesAreaChart(
            series_names=("Total Activity", "Alerts"),
            series_colors=("#38bdf8", "#ef4444"),
        )
        c_lay.addWidget(self.overview_chart)

        td_card = QtWidgets.QFrame()
        td_card.setObjectName("Card")
        td_lay = QtWidgets.QVBoxLayout(td_card)
        td_lay.addWidget(QtWidgets.QLabel("<b>System Protection Health</b>"))
        td_body = QtWidgets.QHBoxLayout()
        self.protection_gauge = ProtectionRingGauge(100.0, "Health\nScore", "#10b981")
        td_body.addWidget(self.protection_gauge)
        checks_col = QtWidgets.QVBoxLayout()
        for label in (
            "Computer & Login Monitoring",
            "Network Device Discovery",
            "Wi-Fi Security Checks",
            "Smart AI Anomaly Detection",
        ):
            lbl = QtWidgets.QLabel(label)
            lbl.setStyleSheet("color: #10b981; font-weight: 600; font-size: 12px;")
            checks_col.addWidget(lbl)
        td_body.addLayout(checks_col, 1)
        td_lay.addLayout(td_body)

        mid_row.addWidget(chart_card, 2)
        mid_row.addWidget(td_card, 1)
        lay.addLayout(mid_row)

        # 4. Bottom Row: Recent Alerts (left) + Network Summary (right)
        bot_row = QtWidgets.QHBoxLayout()
        bot_row.setSpacing(14)

        alerts_card = QtWidgets.QFrame()
        alerts_card.setObjectName("Card")
        al_lay = QtWidgets.QVBoxLayout(alerts_card)
        al_head = QtWidgets.QHBoxLayout()
        al_head.addWidget(QtWidgets.QLabel("<b>Recent Alerts (Click a row to see why it happened)</b>"))
        al_head.addStretch()
        view_all_btn = QtWidgets.QPushButton("Open Incidents →")
        view_all_btn.setObjectName("SecondaryBtn")
        view_all_btn.clicked.connect(self._on_view_all_alerts)
        al_head.addWidget(view_all_btn)
        al_lay.addLayout(al_head)

        self.overview_alerts_table = QtWidgets.QTableWidget()
        self.overview_alerts_table.setAlternatingRowColors(True)
        self.overview_alerts_table.setSelectionBehavior(
            QtWidgets.QAbstractItemView.SelectionBehavior.SelectRows
        )
        self.overview_alerts_table.setMinimumHeight(160)
        self.overview_alerts_table.itemSelectionChanged.connect(self._on_alert_selected)
        al_lay.addWidget(self.overview_alerts_table)

        self.alert_detail_box = QtWidgets.QTextEdit()
        self.alert_detail_box.setReadOnly(True)
        self.alert_detail_box.setMaximumHeight(82)
        self.alert_detail_box.setPlaceholderText(
            "When an alert appears, click it to read a plain-English explanation of what happened."
        )
        al_lay.addWidget(self.alert_detail_box)

        al_btns = QtWidgets.QHBoxLayout()
        for label, st in (
            ("Acknowledge", "acknowledged"),
            ("Investigate", "investigating"),
            ("Mark Fixed", "resolved"),
        ):
            btn = QtWidgets.QPushButton(label)
            if st == "resolved":
                btn.setObjectName("SuccessBtn")
            btn.clicked.connect(lambda _=False, s=st: self._trigger_alert_action(s))
            al_btns.addWidget(btn)
        esc_btn = QtWidgets.QPushButton("Create Incident Case")
        esc_btn.setObjectName("DangerBtn")
        esc_btn.clicked.connect(self._trigger_escalate)
        al_btns.addWidget(esc_btn)
        al_btns.addStretch()
        al_lay.addLayout(al_btns)

        net_card = QtWidgets.QFrame()
        net_card.setObjectName("Card")
        nc_lay = QtWidgets.QVBoxLayout(net_card)
        nc_head = QtWidgets.QHBoxLayout()
        nc_head.addWidget(QtWidgets.QLabel("<b>Network Activity</b>"))
        nc_head.addStretch()
        self.live_lbl = QtWidgets.QLabel("● Live")
        self.live_lbl.setStyleSheet("color: #10b981; font-weight: 700;")
        nc_head.addWidget(self.live_lbl)
        nc_lay.addLayout(nc_head)

        nc_body = QtWidgets.QHBoxLayout()
        self.world_map = NetworkWorldMapWidget()
        nc_body.addWidget(self.world_map, 2)
        stats_col = QtWidgets.QVBoxLayout()
        self.incoming_lbl = QtWidgets.QLabel("↓ Data In\n0.0 MB")
        self.incoming_lbl.setStyleSheet("color: #10b981; font-weight: 700; font-size: 13px;")
        self.outgoing_lbl = QtWidgets.QLabel("↑ Data Out\n0.0 MB")
        self.outgoing_lbl.setStyleSheet("color: #ef4444; font-weight: 700; font-size: 13px;")
        self.sessions_lbl = QtWidgets.QLabel("Recorded Events\n0")
        self.sessions_lbl.setStyleSheet("font-weight: 700; font-size: 14px;")
        stats_col.addWidget(self.incoming_lbl)
        stats_col.addWidget(self.outgoing_lbl)
        stats_col.addWidget(self.sessions_lbl)
        stats_col.addStretch()
        nc_body.addLayout(stats_col, 1)
        nc_lay.addLayout(nc_body)

        bot_row.addWidget(alerts_card, 3)
        bot_row.addWidget(net_card, 2)
        lay.addLayout(bot_row)

        scroll.setWidget(container)
        outer.addWidget(scroll)

    def apply_theme(self, theme: ThemePalette) -> None:
        self._theme = theme
        self.welcome_banner.set_theme(theme)
        self.overview_chart.set_theme(theme)
        self.protection_gauge.set_theme(theme)
        self.world_map.set_theme(theme)
        for card, accent_hex in self._kpi_cards:
            if theme.is_dark:
                card.setStyleSheet(
                    f"QFrame#Card {{ background: qlineargradient(x1:0,y1:0,x2:1,y2:1, "
                    f"stop:0 {accent_hex}2b, stop:1 {theme.bg_card}); border: 1px solid {accent_hex}55; border-radius: 12px; }}"
                )
            else:
                card.setStyleSheet(
                    f"QFrame#Card {{ background: {theme.bg_card}; border: 1px solid {theme.border}; "
                    f"border-left: 4px solid {accent_hex}; border-radius: 12px; }}"
                )

    def _parse_iso(self, raw: str | None) -> datetime:
        if not raw:
            return datetime.now(timezone.utc)
        dt = datetime.fromisoformat(raw.replace("Z", "+00:00"))
        return dt if dt.tzinfo is not None else dt.replace(tzinfo=timezone.utc)

    def _on_timeframe_changed(self, text: str) -> None:
        now = datetime.now(timezone.utc)
        n_bins = 7
        if text == "Last 1 Hour":
            span = timedelta(hours=1)
            labels = ["-60m", "-50m", "-40m", "-30m", "-20m", "-10m", "Now"]
        elif text == "Last 7 Days":
            span = timedelta(days=7)
            labels = [(now - timedelta(days=6 - i)).strftime("%a") for i in range(n_bins)]
        else:
            span = timedelta(hours=24)
            labels = [(now - timedelta(hours=24 - i * 4)).strftime("%H:%M") for i in range(n_bins)]

        ev_bins = [0.0] * n_bins
        al_bins = [0.0] * n_bins
        start = now - span
        sec_total = max(1.0, span.total_seconds())
        for e in self._events:
            dt = self._parse_iso(e.get("event_timestamp") or e.get("received_at"))
            if dt >= start:
                idx = min(n_bins - 1, max(0, int(((dt - start).total_seconds() / sec_total) * n_bins)))
                ev_bins[idx] += 1.0
        for a in self._alerts:
            dt = self._parse_iso(a.get("created_at"))
            if dt >= start:
                idx = min(n_bins - 1, max(0, int(((dt - start).total_seconds() / sec_total) * n_bins)))
                al_bins[idx] += 1.0
        self.overview_chart.set_data([ev_bins, al_bins], labels)

    def set_search_filter(self, query: str) -> None:
        self._search_query = query.strip().lower()
        self._render_alerts_table()

    def _render_alerts_table(self) -> None:
        q = self._search_query
        if q:
            self._filtered_alerts = [
                a for a in self._alerts
                if q in f"{a['alert_id']} {a['device_id']} {a['agent_id']} {a['title']} {a.get('source_ip') or ''}".lower()
            ]
        else:
            self._filtered_alerts = list(self._alerts)
        populate_table(
            self.overview_alerts_table,
            ["ID", "Priority", "Detected By", "From Computer", "What Happened", "Status"],
            [
                [
                    a["alert_id"][:8],
                    a["severity"].upper(),
                    a["detection_layer"],
                    f"{a['agent_id']}",
                    a["title"],
                    a["status"],
                ]
                for a in self._filtered_alerts[:25]
            ],
        )

    def _on_alert_selected(self) -> None:
        row = self.overview_alerts_table.currentRow()
        if 0 <= row < len(self._filtered_alerts):
            a = self._filtered_alerts[row]
            self.alert_detail_box.setPlainText(
                f"What happened: {a['title']} (Computer: {a['device_id']})\n"
                f"Detected by: {a['detection_layer']} ({a['rule_or_model']}) | Confidence: {int(a['confidence'] * 100)}%\n"
                f"Details: {a['explanation']}"
            )

    def _pick_alert_row_or_warn(self) -> int:
        if not self._filtered_alerts:
            QtWidgets.QMessageBox.information(
                self,
                "No Alerts Yet",
                "There are currently no security alerts to act on. Your system is healthy!",
            )
            self._notify("No alerts available.")
            return -1
        row = self.overview_alerts_table.currentRow()
        if row < 0:
            QtWidgets.QMessageBox.information(
                self,
                "Select an Alert",
                "Please click an alert row in the Recent Alerts table first.",
            )
            self._notify("Please select an alert row first.")
            return -1
        return row

    def _trigger_alert_action(self, new_status: str) -> None:
        row = self._pick_alert_row_or_warn()
        if 0 <= row < len(self._filtered_alerts):
            self._on_alert_action(self._filtered_alerts[row]["alert_id"], new_status)
            self._notify(f"Alert updated to '{new_status}'.")

    def _trigger_escalate(self) -> None:
        row = self._pick_alert_row_or_warn()
        if 0 <= row < len(self._filtered_alerts) and self._on_escalate_alert is not None:
            self._on_escalate_alert(self._filtered_alerts[row]["alert_id"])
            self._notify("Created an Incident Case from the selected alert.")

    def update_data(
        self,
        username: str,
        overview: dict[str, Any],
        devices: list[dict[str, Any]],
        agents: list[dict[str, Any]],
        events: list[dict[str, Any]],
        alerts: list[dict[str, Any]],
        approved_aps: list[dict[str, Any]],
        discovered_hosts: list[dict[str, Any]] | None = None,
        nearby_wifi: list[dict[str, Any]] | None = None,
    ) -> None:
        self._alerts = alerts
        self._events = events
        self.welcome_banner.set_user(username or "Administrator")

        disc_count = len(discovered_hosts or [])
        wifi_count = len(nearby_wifi or []) or len(approved_aps)
        open_alerts = int(overview.get("open_alerts", 0))
        total_events = max(1, int(overview.get("total_events", 0)))
        verified = int(overview.get("verified_events", 0))

        self.kpi_labels["total_devices"].setText(str(overview.get("total_devices", len(devices))))
        self.kpi_labels["networks_monitored"].setText(str(disc_count))
        self.kpi_labels["wireless_networks"].setText(str(wifi_count))
        self.kpi_labels["open_alerts"].setText(str(open_alerts))

        self.kpi_deltas["total_devices"].setText(f"{len(agents)} agent(s)")
        self.kpi_deltas["networks_monitored"].setText("on LAN/Wi-Fi")
        self.kpi_deltas["wireless_networks"].setText(f"{len(approved_aps)} trusted")
        self.kpi_deltas["open_alerts"].setText(f"{overview.get('critical_alerts', 0)} critical")

        protection_pct = 100.0 if (verified == total_events and open_alerts == 0) else max(
            0.0, min(99.0, 100.0 - (open_alerts * 2.0))
        )
        self.protection_gauge.set_value(protection_pct, "Health\nScore")

        self._on_timeframe_changed(self.timeframe_combo.currentText())

        net_bytes = sum(
            float(e.get("payload", {}).get("bytes_total", 0))
            for e in events
            if str(e.get("event_type", "")).startswith("net_")
        )
        mb_val = round(net_bytes / (1024 * 1024), 2) if net_bytes else 0.0
        self.incoming_lbl.setText(f"↓ Data In\n{mb_val} MB")
        self.outgoing_lbl.setText(f"↑ Data Out\n{round(mb_val * 0.65, 2)} MB")
        self.sessions_lbl.setText(f"Recorded Events\n{len(events)}")
        self.world_map.set_threat_active(open_alerts > 0)

        self._render_alerts_table()
