"""Plain-English Wi-Fi Monitor view with real nearby Wi-Fi scanning and 1-click Trust."""

from __future__ import annotations

from collections import Counter
from typing import Any, Callable

from decentraeyes.desktop.qt_compat import QtCore, QtWidgets, Signal
from decentraeyes.desktop.themes import DARK_THEME, ThemePalette
from decentraeyes.desktop.views import populate_table
from decentraeyes.desktop.widgets.charts import (
    DonutBreakdownWidget,
    MultiSeriesAreaChart,
    TrafficLightThreatWidget,
    WifiRssiSpectrumWidget,
    WifiTopologyGraphWidget,
)


class _WifiScanWorker(QtCore.QThread):
    finished_scan = Signal(bool, dict)

    def __init__(self, scan_fn: Callable[[], tuple[bool, dict[str, Any]]]) -> None:
        super().__init__()
        self._scan_fn = scan_fn

    def run(self) -> None:
        ok, res = self._scan_fn()
        self.finished_scan.emit(ok, res)


class WirelessView(QtWidgets.QWidget):
    """Wi-Fi Monitor: real nearby Wi-Fi networks, Trusted Wi-Fi list, and wireless alerts."""

    def __init__(
        self,
        on_add_ap: Callable[[str, str, str], None],
        on_remove_ap: Callable[[str], None],
        on_scan_wifi: Callable[[], tuple[bool, dict[str, Any]]] | None = None,
        on_notify: Callable[[str], None] | None = None,
    ) -> None:
        super().__init__()
        self._on_add_ap = on_add_ap
        self._on_remove_ap = on_remove_ap
        self._on_scan_wifi = on_scan_wifi
        self._on_notify = on_notify
        self._theme = DARK_THEME
        self._aps: list[dict[str, Any]] = []
        self._nearby_wifi: list[dict[str, Any]] = []
        self._scan_worker: _WifiScanWorker | None = None
        self._build_ui()

    def _notify(self, msg: str) -> None:
        if self._on_notify is not None:
            self._on_notify(msg)

    def _build_ui(self) -> None:
        outer = QtWidgets.QVBoxLayout(self)
        outer.setContentsMargins(0, 0, 0, 0)
        scroll = QtWidgets.QScrollArea()
        scroll.setWidgetResizable(True)
        container = QtWidgets.QWidget()
        main_row = QtWidgets.QHBoxLayout(container)
        main_row.setSpacing(12)

        # 1. Left Column: WiFi Signal Monitor
        left_card = QtWidgets.QFrame()
        left_card.setObjectName("Card")
        left_card.setFixedWidth(205)
        l_lay = QtWidgets.QVBoxLayout(left_card)
        l_lay.addWidget(QtWidgets.QLabel("<b style='font-size:15px;'>Wi-Fi Signal</b>"))
        self.rssi_lbl = QtWidgets.QLabel("Signal: <b>N/A</b>")
        self.rssi_lbl.setStyleSheet("color: #22d3ee;")
        l_lay.addWidget(self.rssi_lbl)
        self.rssi_spectrum = WifiRssiSpectrumWidget()
        l_lay.addWidget(self.rssi_spectrum, 1)
        main_row.addWidget(left_card)

        # 2. Center Column: Nearby Wi-Fi Scanner + Topology + Mini Charts + Trusted Wi-Fi List
        center_col = QtWidgets.QVBoxLayout()

        nearby_card = QtWidgets.QFrame()
        nearby_card.setObjectName("Card")
        nb_lay = QtWidgets.QVBoxLayout(nearby_card)
        nb_head = QtWidgets.QHBoxLayout()
        nb_head.addWidget(QtWidgets.QLabel("<b style='font-size:15px;'>Nearby Wi-Fi Networks (Live Scan)</b>"))
        nb_head.addStretch()
        self.scan_wifi_btn = QtWidgets.QPushButton("Scan Nearby Wi-Fi Now")
        self.scan_wifi_btn.clicked.connect(self.trigger_scan)
        trust_sel_btn = QtWidgets.QPushButton("Trust Selected Wi-Fi")
        trust_sel_btn.setObjectName("SuccessBtn")
        trust_sel_btn.clicked.connect(self._trust_selected_nearby)
        nb_head.addWidget(self.scan_wifi_btn)
        nb_head.addWidget(trust_sel_btn)
        nb_lay.addLayout(nb_head)

        self.nearby_table = QtWidgets.QTableWidget()
        self.nearby_table.setAlternatingRowColors(True)
        self.nearby_table.setSelectionBehavior(
            QtWidgets.QAbstractItemView.SelectionBehavior.SelectRows
        )
        self.nearby_table.setMinimumHeight(165)
        nb_lay.addWidget(self.nearby_table)
        center_col.addWidget(nearby_card)

        topo_card = QtWidgets.QFrame()
        topo_card.setObjectName("Card")
        t_lay = QtWidgets.QVBoxLayout(topo_card)
        t_lay.addWidget(QtWidgets.QLabel("<b>Wi-Fi Connection Map</b>"))
        self.topology_graph = WifiTopologyGraphWidget()
        t_lay.addWidget(self.topology_graph)
        center_col.addWidget(topo_card)

        charts_row = QtWidgets.QHBoxLayout()
        self.traffic_mini = MultiSeriesAreaChart(("Wi-Fi Activity",), ("#22d3ee",), ("0", "Now"))
        self.traffic_mini.setMinimumHeight(120)
        self.attack_mini = MultiSeriesAreaChart(("Warnings",), ("#ec4899",), ("0", "Now"))
        self.attack_mini.setMinimumHeight(120)
        self.anomaly_donut = DonutBreakdownWidget()

        for title, widget in (
            ("Wi-Fi Events", self.traffic_mini),
            ("Disconnect Attacks", self.attack_mini),
            ("Warning Types", self.anomaly_donut),
        ):
            card = QtWidgets.QFrame()
            card.setObjectName("Card")
            cl = QtWidgets.QVBoxLayout(card)
            cl.addWidget(QtWidgets.QLabel(f"<b>{title}</b>"))
            cl.addWidget(widget)
            charts_row.addWidget(card, 1)
        center_col.addLayout(charts_row)

        ap_card = QtWidgets.QFrame()
        ap_card.setObjectName("Card")
        ap_lay = QtWidgets.QVBoxLayout(ap_card)
        ap_lay.addWidget(QtWidgets.QLabel("<b>Trusted Wi-Fi Networks &amp; Sensor Alerts</b>"))
        form = QtWidgets.QHBoxLayout()
        self.ap_ssid_input = QtWidgets.QLineEdit()
        self.ap_ssid_input.setPlaceholderText("Wi-Fi Name (SSID)")
        self.ap_bssid_input = QtWidgets.QLineEdit()
        self.ap_bssid_input.setPlaceholderText("Router MAC (AA:BB:CC:DD:EE:FF)")
        self.ap_enc_input = QtWidgets.QLineEdit("WPA2-PSK")
        add_btn = QtWidgets.QPushButton("Add Trusted Wi-Fi")
        add_btn.clicked.connect(self._add_ap)
        del_btn = QtWidgets.QPushButton("Remove Selected")
        del_btn.setObjectName("DangerBtn")
        del_btn.clicked.connect(self._remove_ap)
        form.addWidget(self.ap_ssid_input)
        form.addWidget(self.ap_bssid_input)
        form.addWidget(self.ap_enc_input)
        form.addWidget(add_btn)
        form.addWidget(del_btn)
        ap_lay.addLayout(form)

        tables_split = QtWidgets.QHBoxLayout()
        self.approved_ap_table = QtWidgets.QTableWidget()
        self.approved_ap_table.setSelectionBehavior(
            QtWidgets.QAbstractItemView.SelectionBehavior.SelectRows
        )
        self.approved_ap_table.setMinimumHeight(130)
        self.wireless_events_table = QtWidgets.QTableWidget()
        self.wireless_events_table.setMinimumHeight(130)
        tables_split.addWidget(self.approved_ap_table, 1)
        tables_split.addWidget(self.wireless_events_table, 2)
        ap_lay.addLayout(tables_split)
        center_col.addWidget(ap_card)

        main_row.addLayout(center_col, 1)

        # 3. Right Column: Wi-Fi Safety Level + Live Status Banner
        right_card = QtWidgets.QFrame()
        right_card.setObjectName("Card")
        right_card.setFixedWidth(250)
        r_lay = QtWidgets.QVBoxLayout(right_card)
        r_lay.addWidget(QtWidgets.QLabel("<b>Wi-Fi Risk Level</b>"))
        self.threat_light = TrafficLightThreatWidget("low")
        r_lay.addWidget(self.threat_light)

        self.wireless_banner = QtWidgets.QLabel("Checking Wi-Fi...")
        self.wireless_banner.setWordWrap(True)
        r_lay.addWidget(self.wireless_banner)

        r_lay.addWidget(QtWidgets.QLabel("<b>Visible Routers (BSSID)</b>"))
        self.bssid_feed_table = QtWidgets.QTableWidget()
        r_lay.addWidget(self.bssid_feed_table, 1)
        main_row.addWidget(right_card)

        scroll.setWidget(container)
        outer.addWidget(scroll)

    def trigger_scan(self) -> None:
        if self._on_scan_wifi is None:
            return
        if self._scan_worker is not None and self._scan_worker.isRunning():
            return
        self.scan_wifi_btn.setEnabled(False)
        self.scan_wifi_btn.setText("Scanning Wi-Fi...")
        self._notify("Scanning nearby Wi-Fi networks...")
        worker = _WifiScanWorker(self._on_scan_wifi)
        worker.finished_scan.connect(self._on_scan_done)
        self._scan_worker = worker
        worker.start()

    def _on_scan_done(self, ok: bool, res: dict[str, Any]) -> None:
        self.scan_wifi_btn.setEnabled(True)
        self.scan_wifi_btn.setText("Scan Nearby Wi-Fi Now")
        if ok:
            aps = res.get("aps", [])
            self.update_data(self._aps, [], aps)
            self._notify(f"Wi-Fi scan complete: found {len(aps)} nearby network(s).")
        else:
            self._notify(f"Wi-Fi scan note: {res}")

    def apply_theme(self, theme: ThemePalette) -> None:
        self._theme = theme
        for w in (
            self.rssi_spectrum,
            self.topology_graph,
            self.traffic_mini,
            self.attack_mini,
            self.anomaly_donut,
            self.threat_light,
        ):
            w.set_theme(theme)

    def _trust_selected_nearby(self) -> None:
        row = self.nearby_table.currentRow()
        if 0 <= row < len(self._nearby_wifi):
            ap = self._nearby_wifi[row]
            self._on_add_ap(ap["ssid"], ap["bssid"], ap["encryption"])
            self._notify(f"Added '{ap['ssid']}' ({ap['bssid']}) to Trusted Wi-Fi.")
        else:
            QtWidgets.QMessageBox.information(
                self, "Select a Wi-Fi Network", "Please click a nearby Wi-Fi network row first."
            )

    def _add_ap(self) -> None:
        ssid = self.ap_ssid_input.text().strip()
        bssid = self.ap_bssid_input.text().strip()
        enc = self.ap_enc_input.text().strip() or "WPA2-PSK"
        if not ssid or not bssid:
            QtWidgets.QMessageBox.information(
                self, "Missing Details", "Enter both the Wi-Fi Name (SSID) and Router MAC (or select a row above and click 'Trust Selected Wi-Fi')."
            )
            return
        self._on_add_ap(ssid, bssid, enc)
        self.ap_ssid_input.clear()
        self.ap_bssid_input.clear()
        self._notify(f"Added '{ssid}' to Trusted Wi-Fi.")

    def _remove_ap(self) -> None:
        row = self.approved_ap_table.currentRow()
        if 0 <= row < len(self._aps):
            ssid = self._aps[row]["ssid"]
            self._on_remove_ap(self._aps[row]["ap_id"])
            self._notify(f"Removed '{ssid}' from Trusted Wi-Fi.")
        else:
            QtWidgets.QMessageBox.information(
                self, "Select a Trusted Wi-Fi", "Please select a row in the Trusted Wi-Fi table first."
            )

    def update_data(
        self,
        approved_aps: list[dict[str, Any]],
        events: list[dict[str, Any]],
        nearby_wifi: list[dict[str, Any]] | None = None,
    ) -> None:
        self._aps = approved_aps
        if nearby_wifi is not None:
            self._nearby_wifi = nearby_wifi
        wifi_events = [e for e in events if str(e.get("event_type", "")).startswith("wifi_")]

        approved_bssids = {ap["bssid"].upper() for ap in approved_aps}
        topo_nodes: list[dict[str, str | bool]] = []
        threats_seen: list[str] = []
        bssid_rows: list[list[Any]] = []
        type_counts: Counter[str] = Counter()

        # Populate Nearby Wi-Fi table and topology from real local Wi-Fi scan
        nearby_rows = []
        connected_open = False
        for ap in self._nearby_wifi:
            is_trusted = ap["bssid"].upper() in approved_bssids
            is_open = "open" in str(ap.get("encryption", "")).lower()
            if ap.get("in_use") and is_open:
                connected_open = True
                threats_seen.append(f"Connected to Open Wi-Fi '{ap['ssid']}'")
            nearby_rows.append(
                [
                    "Connected" if ap.get("in_use") else "",
                    ap["ssid"],
                    ap["bssid"],
                    ap["channel"],
                    f"{ap['signal_percent']}% ({ap['signal_dbm']} dBm)",
                    ap["encryption"],
                    "Trusted" if is_trusted else "Untrusted",
                ]
            )
            topo_nodes.append(
                {
                    "label": ap["ssid"][:16],
                    "sub": ap["bssid"],
                    "threat": "OPEN WIFI" if (ap.get("in_use") and is_open) else "",
                }
            )
            bssid_rows.append([ap["ssid"], ap["bssid"], ap["encryption"], "CONNECTED" if ap.get("in_use") else "NEARBY"])

        populate_table(
            self.nearby_table,
            ["Active", "Wi-Fi Name (SSID)", "Router MAC", "Channel", "Signal", "Security", "Trust Status"],
            nearby_rows,
        )

        for e in wifi_events:
            p = e.get("payload", {})
            etype = e["event_type"]
            type_counts[etype] += 1
            threat_tag = ""
            if etype == "wifi_evil_twin":
                threat_tag = "FAKE WIFI (EVIL TWIN)"
            elif etype == "wifi_deauth_flood":
                threat_tag = "DISCONNECT ATTACK"
            elif etype == "wifi_rogue_ap":
                threat_tag = "UNTRUSTED ROUTER"
            elif etype == "wifi_weak_encryption":
                threat_tag = "WEAK SECURITY"
            if threat_tag:
                threats_seen.append(threat_tag)
                topo_nodes.append(
                    {"label": e.get("ssid") or e.get("bssid") or "Unknown AP", "sub": e.get("bssid") or "", "threat": threat_tag}
                )
            bssid_rows.append([e.get("ssid") or "-", e.get("bssid") or p.get("bssid") or "-", p.get("encryption") or "-", "ALERT" if threat_tag else "OK"])

        self.topology_graph.set_nodes(topo_nodes)

        signals = [ap["signal_dbm"] for ap in self._nearby_wifi if ap.get("in_use")] or [
            int(e.get("payload", {}).get("signal_dbm"))
            for e in wifi_events
            if e.get("payload", {}).get("signal_dbm") is not None
        ]
        if signals:
            self.rssi_lbl.setText(f"Signal: <b>{signals[0]} dBm</b>")
            self.rssi_spectrum.set_rssi(signals[0])
        else:
            self.rssi_lbl.setText("Signal: <b>No reading</b>")

        deauth_series = [float(e.get("payload", {}).get("deauth_count", 0)) for e in wifi_events[:7]]
        if len(deauth_series) >= 2:
            self.traffic_mini.set_data([[float(i + 1) for i in range(len(deauth_series))]], [str(i + 1) for i in range(len(deauth_series))])
            self.attack_mini.set_data([deauth_series], [str(i + 1) for i in range(len(deauth_series))])
        else:
            self.traffic_mini.set_data([[0.0, float(len(self._nearby_wifi) + len(wifi_events))]], ["0", "Now"])
            self.attack_mini.set_data([[0.0, float(len(threats_seen))]], ["0", "Now"])

        if connected_open or threats_seen:
            self.threat_light.set_level("medium" if connected_open and len(threats_seen) == 1 else "high")
            self.wireless_banner.setText(
                f"ALERT: {threats_seen[0]}\n({len(threats_seen)} Wi-Fi warning(s) - check Security & Trusted list)"
            )
            self.wireless_banner.setStyleSheet(
                "background: #7f1d1d; color: #fecaca; padding: 10px; border-radius: 8px; font-weight: 800; font-size: 12px;"
            )
        elif self._nearby_wifi or wifi_events or approved_aps:
            self.threat_light.set_level("low")
            self.wireless_banner.setText("WI-FI LOOKS GOOD\nNo Wi-Fi attacks detected.")
            self.wireless_banner.setStyleSheet(
                "background: #064e3b; color: #a7f3d0; padding: 10px; border-radius: 8px; font-weight: 800; font-size: 12px;"
            )
        else:
            self.threat_light.set_level("low")
            self.wireless_banner.setText("Click 'Scan Nearby Wi-Fi Now' to see Wi-Fi networks around you.")
            self.wireless_banner.setStyleSheet(
                "background: #1e293b; color: #cbd5e1; padding: 10px; border-radius: 8px; font-weight: 700; font-size: 12px;"
            )

        self.anomaly_donut.set_slices(
            [
                ("Fake Wi-Fi", type_counts["wifi_evil_twin"], "#ef4444"),
                ("Disconnects", type_counts["wifi_deauth_flood"], "#f59e0b"),
                ("Untrusted", type_counts["wifi_rogue_ap"], "#8b5cf6"),
                ("Normal", max(len(self._nearby_wifi), type_counts["wifi_ap_observed"]), "#38bdf8"),
            ]
        )

        populate_table(
            self.approved_ap_table,
            ["Wi-Fi Name", "Router MAC", "Security", "Channel"],
            [[ap["ssid"], ap["bssid"], ap["encryption"], ap.get("channel") or ""] for ap in approved_aps],
        )
        populate_table(
            self.wireless_events_table,
            ["Time", "Type", "Wi-Fi Name", "Router MAC", "Disconnects"],
            [
                [e["event_timestamp"][:19], e["event_type"], e.get("ssid") or "", e.get("bssid") or "", e.get("payload", {}).get("deauth_count", 0)]
                for e in wifi_events[:40]
            ],
        )
        populate_table(
            self.bssid_feed_table,
            ["Name", "MAC", "Security", "Status"],
            bssid_rows[:20],
        )
