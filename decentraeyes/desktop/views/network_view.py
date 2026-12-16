"""Plain-English My Network & Devices view with live LAN/Wi-Fi/VMware host discovery."""

from __future__ import annotations

from collections import Counter
from datetime import datetime, timedelta, timezone
from typing import Any, Callable

from decentraeyes.desktop.qt_compat import QtCore, QtWidgets, Signal
from decentraeyes.desktop.themes import DARK_THEME, ThemePalette
from decentraeyes.desktop.views import populate_table
from decentraeyes.desktop.widgets.charts import (
    HexActivityHeatmapWidget,
    MiniBarSparklineWidget,
    MultiSeriesAreaChart,
    ProtectionRingGauge,
    ProtocolBubbleChartWidget,
)


class _NetScanWorker(QtCore.QThread):
    finished_scan = Signal(bool, dict)

    def __init__(self, scan_fn: Callable[[], tuple[bool, dict[str, Any]]]) -> None:
        super().__init__()
        self._scan_fn = scan_fn

    def run(self) -> None:
        ok, res = self._scan_fn()
        self.finished_scan.emit(ok, res)


class NetworkView(QtWidgets.QWidget):
    """My Network & Devices: live connected devices on Wi-Fi/LAN/VMware + traffic overview."""

    def __init__(
        self,
        on_scan_network: Callable[[], tuple[bool, dict[str, Any]]] | None = None,
        on_notify: Callable[[str], None] | None = None,
    ) -> None:
        super().__init__()
        self._on_scan_network = on_scan_network
        self._on_notify = on_notify
        self._theme = DARK_THEME
        self._events: list[dict[str, Any]] = []
        self._discovered_hosts: list[dict[str, Any]] = []
        self._search_query = ""
        self._scan_worker: _NetScanWorker | None = None
        self._build_ui()

    def _notify(self, msg: str) -> None:
        if self._on_notify is not None:
            self._on_notify(msg)

    def _make_spark_card(
        self, title: str, color: str
    ) -> tuple[QtWidgets.QFrame, QtWidgets.QLabel, MiniBarSparklineWidget]:
        card = QtWidgets.QFrame()
        card.setObjectName("Card")
        lay = QtWidgets.QVBoxLayout(card)
        lay.setContentsMargins(12, 10, 12, 10)
        head = QtWidgets.QHBoxLayout()
        head.addWidget(QtWidgets.QLabel(f"<b>{title}</b>"))
        head.addStretch()
        val_lbl = QtWidgets.QLabel("0")
        val_lbl.setStyleSheet(f"color: {color}; font-weight: 800; font-size: 14px;")
        head.addWidget(val_lbl)
        lay.addLayout(head)
        spark = MiniBarSparklineWidget(color)
        lay.addWidget(spark)
        return card, val_lbl, spark

    def _build_ui(self) -> None:
        outer = QtWidgets.QVBoxLayout(self)
        outer.setContentsMargins(0, 0, 0, 0)
        scroll = QtWidgets.QScrollArea()
        scroll.setWidgetResizable(True)
        container = QtWidgets.QWidget()
        lay = QtWidgets.QVBoxLayout(container)
        lay.setSpacing(12)

        # 0. Real Connected Network Devices Discovery Panel (User's #1 request!)
        disc_card = QtWidgets.QFrame()
        disc_card.setObjectName("Card")
        d_lay = QtWidgets.QVBoxLayout(disc_card)
        d_head = QtWidgets.QHBoxLayout()
        self.disc_title = QtWidgets.QLabel(
            "<b style='font-size:15px;'>Devices Connected to Your Current Network (Wi-Fi / LAN / VMs)</b>"
        )
        self.scan_btn = QtWidgets.QPushButton("Scan My Network Now")
        self.scan_btn.clicked.connect(self.trigger_scan)
        d_head.addWidget(self.disc_title)
        d_head.addStretch()
        d_head.addWidget(self.scan_btn)
        d_lay.addLayout(d_head)

        self.discovered_table = QtWidgets.QTableWidget()
        self.discovered_table.setAlternatingRowColors(True)
        self.discovered_table.setMinimumHeight(185)
        d_lay.addWidget(self.discovered_table)
        lay.addWidget(disc_card)

        # 1. Top Row: 5 Plain-English Traffic KPI Cards
        top_row = QtWidgets.QHBoxLayout()
        top_row.setSpacing(10)
        c1, self.lbl_orig, self.spark_orig = self._make_spark_card("Network Flows", "#2f81f7")
        c2, self.lbl_cumul, self.spark_cumul = self._make_spark_card("Total Packets", "#38bdf8")
        c3, self.lbl_now, self.spark_now = self._make_spark_card("Open Connections", "#10b981")
        c4, self.lbl_alerts, self.spark_alerts = self._make_spark_card("Scans / Spoofs", "#f59e0b")

        inout_card = QtWidgets.QFrame()
        inout_card.setObjectName("Card")
        io_lay = QtWidgets.QHBoxLayout(inout_card)
        io_text = QtWidgets.QVBoxLayout()
        io_text.addWidget(QtWidgets.QLabel("<b>Traffic Volume</b>"))
        self.lbl_inout_bytes = QtWidgets.QLabel("0 KB")
        io_text.addWidget(self.lbl_inout_bytes)
        io_lay.addLayout(io_text)
        self.inout_ring = ProtectionRingGauge(0.0, "Conn %", "#2f81f7", size=82)
        io_lay.addWidget(self.inout_ring)

        for c in (c1, c2, c3, c4, inout_card):
            top_row.addWidget(c, 1)
        lay.addLayout(top_row)

        # 2. Main Body: Left Flow Wave + Hex Heatmap, Right Protocol Bubbles + Ranking
        body_row = QtWidgets.QHBoxLayout()
        body_row.setSpacing(12)

        left_col = QtWidgets.QVBoxLayout()
        wave_card = QtWidgets.QFrame()
        wave_card.setObjectName("Card")
        w_lay = QtWidgets.QVBoxLayout(wave_card)
        w_head = QtWidgets.QHBoxLayout()
        self.total_traffic_lbl = QtWidgets.QLabel("<b style='font-size:18px;'>0.0 MB</b>  Network Traffic Summary")
        w_head.addWidget(self.total_traffic_lbl)
        w_head.addStretch()
        self.range_combo = QtWidgets.QComboBox()
        self.range_combo.addItems(["Today", "Week", "Half month"])
        self.range_combo.currentTextChanged.connect(lambda _: self._render())
        w_head.addWidget(self.range_combo)
        w_lay.addLayout(w_head)

        self.flow_wave_chart = MultiSeriesAreaChart(
            series_names=("Listening", "Outbound", "Scans", "Total"),
            series_colors=("#10b981", "#22d3ee", "#2f81f7", "#8b5cf6"),
            x_labels=("T-6", "T-5", "T-4", "T-3", "T-2", "T-1", "Now"),
        )
        w_lay.addWidget(self.flow_wave_chart)
        w_lay.addWidget(QtWidgets.QLabel("<small>Activity Density Map</small>"))
        self.hex_heatmap = HexActivityHeatmapWidget()
        w_lay.addWidget(self.hex_heatmap)
        left_col.addWidget(wave_card)

        left_col.addWidget(QtWidgets.QLabel("<b>Network Connection &amp; Traffic Logs</b>"))
        self.network_table = QtWidgets.QTableWidget()
        self.network_table.setAlternatingRowColors(True)
        self.network_table.setMinimumHeight(160)
        left_col.addWidget(self.network_table)

        right_col = QtWidgets.QVBoxLayout()
        bubble_card = QtWidgets.QFrame()
        bubble_card.setObjectName("Card")
        b_lay = QtWidgets.QVBoxLayout(bubble_card)
        b_lay.addWidget(QtWidgets.QLabel("<b>Protocol Share</b>"))
        self.protocol_bubbles = ProtocolBubbleChartWidget()
        b_lay.addWidget(self.protocol_bubbles)
        right_col.addWidget(bubble_card)

        rank_card = QtWidgets.QFrame()
        rank_card.setObjectName("Card")
        r_lay = QtWidgets.QVBoxLayout(rank_card)
        r_lay.addWidget(QtWidgets.QLabel("<b>Most Active Protocols</b>"))
        self.protocol_rank_table = QtWidgets.QTableWidget()
        self.protocol_rank_table.setMinimumHeight(160)
        r_lay.addWidget(self.protocol_rank_table)
        right_col.addWidget(rank_card)

        body_row.addLayout(left_col, 2)
        body_row.addLayout(right_col, 1)
        lay.addLayout(body_row)

        scroll.setWidget(container)
        outer.addWidget(scroll)

    def trigger_scan(self) -> None:
        if self._on_scan_network is None:
            return
        if self._scan_worker is not None and self._scan_worker.isRunning():
            return
        self.scan_btn.setEnabled(False)
        self.scan_btn.setText("Scanning Network...")
        self._notify("Scanning your local network for connected devices...")
        worker = _NetScanWorker(self._on_scan_network)
        worker.finished_scan.connect(self._on_scan_done)
        self._scan_worker = worker
        worker.start()

    def _on_scan_done(self, ok: bool, res: dict[str, Any]) -> None:
        self.scan_btn.setEnabled(True)
        self.scan_btn.setText("Scan My Network Now")
        if ok:
            hosts = res.get("hosts", [])
            self.update_discovered_hosts(hosts)
            self._notify(f"Network scan complete: found {len(hosts)} connected device(s).")
        else:
            self._notify(f"Network scan note: {res}")

    def apply_theme(self, theme: ThemePalette) -> None:
        self._theme = theme
        for w in (
            self.spark_orig,
            self.spark_cumul,
            self.spark_now,
            self.spark_alerts,
            self.inout_ring,
            self.flow_wave_chart,
            self.hex_heatmap,
            self.protocol_bubbles,
        ):
            w.set_theme(theme)

    def set_search_filter(self, query: str) -> None:
        self._search_query = query.strip().lower()
        self._render()

    def update_discovered_hosts(self, hosts: list[dict[str, Any]]) -> None:
        self._discovered_hosts = hosts
        self._render_discovered()

    def _render_discovered(self) -> None:
        rows = []
        q = self._search_query
        for h in self._discovered_hosts:
            blob = f"{h['ip_address']} {h['mac_address']} {h['hostname']} {h['device_kind']} {h['interface']}".lower()
            if q and q not in blob:
                continue
            rows.append(
                [
                    h["ip_address"],
                    h["mac_address"],
                    h["hostname"],
                    h["device_kind"],
                    h["interface"],
                    h["state"],
                ]
            )
        self.disc_title.setText(
            f"<b style='font-size:15px;'>Devices Connected to Your Current Network ({len(rows)} found)</b>"
        )
        populate_table(
            self.discovered_table,
            ["IP Address", "Hardware MAC", "Device Name", "Device Type", "Adapter", "Status"],
            rows,
        )

    def update_data(self, events: list[dict[str, Any]], discovered_hosts: list[dict[str, Any]] | None = None) -> None:
        self._events = events
        if discovered_hosts is not None:
            self._discovered_hosts = discovered_hosts
        self._render()

    def _render(self) -> None:
        self._render_discovered()
        now = datetime.now(timezone.utc)
        range_text = self.range_combo.currentText()
        span = timedelta(days=1 if range_text == "Today" else (7 if range_text == "Week" else 15))
        cutoff = now - span

        all_net: list[dict[str, Any]] = []
        for e in self._events:
            et = str(e.get("event_type", ""))
            if not (et.startswith("net_") or et in {"network_connection", "listening_port"}):
                continue
            raw_ts = e.get("event_timestamp") or e.get("received_at")
            if raw_ts:
                dt = datetime.fromisoformat(raw_ts.replace("Z", "+00:00"))
                if dt.tzinfo is None:
                    dt = dt.replace(tzinfo=timezone.utc)
                if dt < cutoff:
                    continue
            if self._search_query:
                blob = f"{e.get('agent_id')} {et} {e.get('source_ip') or ''} {e.get('destination_ip') or ''}".lower()
                if self._search_query not in blob:
                    continue
            all_net.append(e)

        net_events = [e for e in all_net if str(e.get("event_type", "")).startswith("net_")]
        conn_events = [e for e in all_net if e.get("event_type") in {"network_connection", "listening_port"}]

        total_bytes = sum(float(e.get("payload", {}).get("bytes_total", 0)) for e in all_net)
        total_pkts = sum(int(e.get("payload", {}).get("packet_count", 1)) for e in all_net)
        scan_arp = sum(1 for e in net_events if e["event_type"] in {"net_port_scan", "net_arp_spoof"})

        self.lbl_orig.setText(str(len(net_events)))
        self.lbl_cumul.setText(f"{total_pkts} pkts")
        self.lbl_now.setText(str(len(conn_events)))
        self.lbl_alerts.setText(str(scan_arp))
        self.lbl_inout_bytes.setText(f"{round(total_bytes / 1024.0, 1)} KB")
        ratio_pct = round(min(100.0, (len(conn_events) * 100.0 / max(1, len(all_net)))), 1) if all_net else 0.0
        self.inout_ring.set_value(ratio_pct, "Conn %")
        self.total_traffic_lbl.setText(
            f"<b style='font-size:18px;'>{round(total_bytes / (1024.0 * 1024.0), 3)} MB</b>  Network Traffic Summary"
        )

        n_bins = 7
        sec_total = max(1.0, span.total_seconds())
        in_bins = [0.0] * n_bins
        out_bins = [0.0] * n_bins
        scan_bins = [0.0] * n_bins
        pkt_bins = [0.0] * n_bins
        for e in all_net:
            raw_ts = e.get("event_timestamp") or e.get("received_at")
            dt = datetime.fromisoformat(raw_ts.replace("Z", "+00:00")) if raw_ts else now
            if dt.tzinfo is None:
                dt = dt.replace(tzinfo=timezone.utc)
            idx = min(n_bins - 1, max(0, int(((dt - cutoff).total_seconds() / sec_total) * n_bins)))
            pk = float(e.get("payload", {}).get("packet_count", 1))
            pkt_bins[idx] += pk
            if e["event_type"] in {"net_port_scan", "net_arp_spoof"}:
                scan_bins[idx] += pk
            elif e["event_type"] == "listening_port":
                in_bins[idx] += pk
            else:
                out_bins[idx] += pk

        self.spark_orig.set_values(pkt_bins)
        self.spark_cumul.set_values([sum(pkt_bins[: i + 1]) for i in range(n_bins)])
        self.spark_now.set_values(in_bins)
        self.spark_alerts.set_values(scan_bins)
        self.flow_wave_chart.set_data([in_bins, out_bins, scan_bins, pkt_bins])
        mx_pkt = max([1.0] + pkt_bins)
        self.hex_heatmap.set_intensities([min(1.0, v / mx_pkt) for v in pkt_bins] * 14 if all_net else [0.05] * 32)

        proto_counts: Counter[str] = Counter()
        for e in all_net:
            p = e.get("payload", {})
            if e["event_type"] == "net_arp_spoof":
                proto_counts["ARP"] += 1
            elif e["event_type"] == "net_port_scan":
                proto_counts["Port Scan"] += int(p.get("packet_count", 20))
            elif p.get("protocol"):
                proto_counts[str(p["protocol"])] += int(p.get("packet_count", 1))
            elif e["event_type"] == "listening_port":
                proto_counts[f"Port {p.get('local_port', '?')}"] += 1
            else:
                proto_counts["TCP/IP"] += int(p.get("packet_count", 1))

        if not proto_counts:
            self.protocol_bubbles.set_bubbles([("No Data", 0, "#334155")])
            populate_table(self.protocol_rank_table, ["Protocol", "Packets", "Share"], [])
        else:
            total_p = max(1, sum(proto_counts.values()))
            palette = ["#2563eb", "#f97316", "#8b5cf6", "#ef4444", "#10b981"]
            bubbles = [
                (name[:10], max(5, int(round(cnt * 100 / total_p))), palette[i % len(palette)])
                for i, (name, cnt) in enumerate(proto_counts.most_common(5))
            ]
            self.protocol_bubbles.set_bubbles(bubbles)
            populate_table(
                self.protocol_rank_table,
                ["Protocol", "Packets", "Share"],
                [[name, cnt, f"{round(cnt * 100 / total_p, 1)}%"] for name, cnt in proto_counts.most_common(6)],
            )

        populate_table(
            self.network_table,
            ["Time", "From Computer", "Activity", "Source IP", "Destination IP", "Tamper Check", "Details"],
            [
                [
                    e["event_timestamp"][:19],
                    e["agent_id"],
                    e["event_type"],
                    e.get("source_ip") or "",
                    e.get("destination_ip") or "",
                    "OK" if e["verification_status"] == "verified" else e["verification_status"],
                    str(e.get("payload", {}))[:95],
                ]
                for e in all_net[:80]
            ],
        )
