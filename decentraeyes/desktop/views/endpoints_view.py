"""Plain-English Computers & VMs Management view (Endpoints + VMware/QEMU/VirtualBox onboarding)."""

from __future__ import annotations

import csv
from pathlib import Path
from typing import Any, Callable

from decentraeyes.desktop.qt_compat import QtWidgets
from decentraeyes.desktop.themes import ThemePalette
from decentraeyes.desktop.views import populate_table

_ACTION_LABELS = [
    ("Check Important Files", "fim_rescan"),
    ("Refresh Computer Status", "collect_snapshot"),
    ("Test Connection", "heartbeat_check"),
    ("Mark for Review", "flag_device"),
]


class EndpointsView(QtWidgets.QWidget):
    """Computers & Virtual Machines view with filters, real-time actions, and copyable VM setup."""

    def __init__(
        self,
        on_revoke_agent: Callable[[str], None],
        on_dispatch_action: Callable[[str, str], None],
        connect_url_hint: str,
        enrollment_token_hint: str,
        on_inspect_device: Callable[[str], dict[str, Any]] | None = None,
        on_notify: Callable[[str], None] | None = None,
        on_approve_agent: Callable[[str], None] | None = None,
        on_deny_agent: Callable[[str], None] | None = None,
        on_download_bundle: Callable[[Path], tuple[bool, str]] | None = None,
    ) -> None:
        super().__init__()
        self._on_revoke_agent = on_revoke_agent
        self._on_dispatch_action = on_dispatch_action
        self._on_inspect_device = on_inspect_device
        self._on_notify = on_notify
        self._on_approve_agent = on_approve_agent
        self._on_deny_agent = on_deny_agent
        self._on_download_bundle = on_download_bundle
        self.connect_url_hint = connect_url_hint
        self.enrollment_token_hint = enrollment_token_hint
        self._devices: list[dict[str, Any]] = []
        self._agents: list[dict[str, Any]] = []
        self._pending_agents: list[dict[str, Any]] = []
        self._filtered_devices: list[dict[str, Any]] = []
        self._build_ui()

    def _notify(self, msg: str) -> None:
        if self._on_notify is not None:
            self._on_notify(msg)

    def _build_ui(self) -> None:
        root = QtWidgets.QVBoxLayout(self)
        root.setSpacing(10)

        head = QtWidgets.QHBoxLayout()
        head.addWidget(QtWidgets.QLabel("<b style='font-size:18px;'>Computers &amp; Virtual Machines</b>"))
        head.addStretch()
        export_btn = QtWidgets.QPushButton("Save List as CSV")
        export_btn.setObjectName("SecondaryBtn")
        export_btn.clicked.connect(self._export_csv)
        add_btn = QtWidgets.QPushButton("+ Connect a Computer or VM")
        add_btn.clicked.connect(lambda: self.tabs.setCurrentIndex(1))
        head.addWidget(export_btn)
        head.addWidget(add_btn)
        root.addLayout(head)

        self.tabs = QtWidgets.QTabWidget()

        # Tab 1: Protected Computers & VMs
        all_tab = QtWidgets.QWidget()
        all_lay = QtWidgets.QHBoxLayout(all_tab)

        filter_card = QtWidgets.QFrame()
        filter_card.setObjectName("Card")
        filter_card.setFixedWidth(225)
        f_lay = QtWidgets.QVBoxLayout(filter_card)
        f_lay.addWidget(QtWidgets.QLabel("<b>Filter Computers</b>"))

        f_lay.addWidget(QtWidgets.QLabel("<b>Connection Status</b>"))
        self.chk_online = QtWidgets.QCheckBox("Online / Connected")
        self.chk_online.setChecked(True)
        self.chk_offline = QtWidgets.QCheckBox("Offline / Disconnected")
        self.chk_offline.setChecked(True)
        self.chk_attention = QtWidgets.QCheckBox("High CPU (Needs Attention)")
        for c in (self.chk_online, self.chk_offline, self.chk_attention):
            c.toggled.connect(self._apply_filters)
            f_lay.addWidget(c)

        f_lay.addSpacing(8)
        f_lay.addWidget(QtWidgets.QLabel("<b>Operating System</b>"))
        self.chk_windows = QtWidgets.QCheckBox("Windows (10 / 11 / Server)")
        self.chk_windows.setChecked(True)
        self.chk_linux = QtWidgets.QCheckBox("Linux (Ubuntu / Debian / Kali)")
        self.chk_linux.setChecked(True)
        for c in (self.chk_windows, self.chk_linux):
            c.toggled.connect(self._apply_filters)
            f_lay.addWidget(c)

        f_lay.addSpacing(8)
        f_lay.addWidget(QtWidgets.QLabel("<b>Agent Role</b>"))
        self.type_combo = QtWidgets.QComboBox()
        self.type_combo.addItems(
            ["All Types", "endpoint_linux", "endpoint_windows", "network_collector", "wireless_sensor"]
        )
        self.type_combo.currentTextChanged.connect(self._apply_filters)
        f_lay.addWidget(self.type_combo)
        f_lay.addStretch()

        right_col = QtWidgets.QVBoxLayout()
        toolbar = QtWidgets.QHBoxLayout()
        self.search_input = QtWidgets.QLineEdit()
        self.search_input.setPlaceholderText("Search computers by name, IP, or OS...")
        self.search_input.textChanged.connect(self._apply_filters)

        self.action_combo = QtWidgets.QComboBox()
        for label, code in _ACTION_LABELS:
            self.action_combo.addItem(label, code)
        run_action_btn = QtWidgets.QPushButton("Run Action Now")
        run_action_btn.clicked.connect(self._run_selected_action)
        revoke_btn = QtWidgets.QPushButton("Disconnect Agent")
        revoke_btn.setObjectName("DangerBtn")
        revoke_btn.clicked.connect(self._revoke_selected)

        toolbar.addWidget(self.search_input, 1)
        toolbar.addWidget(self.action_combo)
        toolbar.addWidget(run_action_btn)
        toolbar.addWidget(revoke_btn)
        right_col.addLayout(toolbar)

        self.devices_table = QtWidgets.QTableWidget()
        self.devices_table.setAlternatingRowColors(True)
        self.devices_table.setSelectionBehavior(
            QtWidgets.QAbstractItemView.SelectionBehavior.SelectRows
        )
        self.devices_table.itemSelectionChanged.connect(self._on_device_selected)
        right_col.addWidget(self.devices_table, 2)

        self.device_detail_box = QtWidgets.QTextEdit()
        self.device_detail_box.setReadOnly(True)
        self.device_detail_box.setMaximumHeight(110)
        self.device_detail_box.setPlaceholderText(
            "Click any computer row above to inspect its CPU/memory, recent activity, and alerts."
        )
        right_col.addWidget(self.device_detail_box)

        right_col.addWidget(QtWidgets.QLabel("<b>Pending Seat Requests (Remote Laptops Waiting for Permission)</b>"))
        seat_bar = QtWidgets.QHBoxLayout()
        self.seat_info_lbl = QtWidgets.QLabel("No remote laptops currently waiting for permission.")
        self.approve_btn = QtWidgets.QPushButton("Grant Permission")
        self.approve_btn.clicked.connect(self._approve_selected_seat)
        self.deny_btn = QtWidgets.QPushButton("Deny Seat")
        self.deny_btn.setObjectName("DangerBtn")
        self.deny_btn.clicked.connect(self._deny_selected_seat)
        seat_bar.addWidget(self.seat_info_lbl, 1)
        seat_bar.addWidget(self.approve_btn)
        seat_bar.addWidget(self.deny_btn)
        right_col.addLayout(seat_bar)

        self.pending_table = QtWidgets.QTableWidget()
        self.pending_table.setAlternatingRowColors(True)
        self.pending_table.setMaximumHeight(130)
        self.pending_table.setSelectionBehavior(
            QtWidgets.QAbstractItemView.SelectionBehavior.SelectRows
        )
        right_col.addWidget(self.pending_table)

        right_col.addWidget(QtWidgets.QLabel("<b>Connected Monitoring Agents</b>"))
        self.agents_table = QtWidgets.QTableWidget()
        self.agents_table.setAlternatingRowColors(True)
        self.agents_table.setSelectionBehavior(
            QtWidgets.QAbstractItemView.SelectionBehavior.SelectRows
        )
        right_col.addWidget(self.agents_table, 1)

        all_lay.addWidget(filter_card)
        all_lay.addLayout(right_col, 1)
        self.tabs.addTab(all_tab, "Monitored Computers & VMs")

        # Tab 2: Connect VMware / VirtualBox / Real Machines
        exp_tab = QtWidgets.QWidget()
        exp_lay = QtWidgets.QVBoxLayout(exp_tab)

        self.hypervisor_info_lbl = QtWidgets.QLabel("Checking installed virtualization tools...")
        self.hypervisor_info_lbl.setWordWrap(True)
        exp_lay.addWidget(self.hypervisor_info_lbl)

        connect_box = QtWidgets.QGroupBox("Step-by-Step: Connect a VMware VM, VirtualBox VM, or Another PC")
        c_lay = QtWidgets.QVBoxLayout(connect_box)
        c_lay.addWidget(
            QtWidgets.QLabel(
                "1. Start DecentraEYES with network access (`python3 run_decentraeyes.py --lan`).\n"
                "2. Inside your VMware/VirtualBox Ubuntu or Windows VM, copy and run the command below:"
            )
        )
        picker_row = QtWidgets.QHBoxLayout()
        self.connect_type_combo = QtWidgets.QComboBox()
        self.connect_type_combo.addItems(
            [
                "Remote Laptop / Workstation (Request Seat Permission)",
                "Ubuntu / Linux VM (Auto-Approve with Token)",
                "Windows 10/11 VM (Auto-Approve with Token)",
                "Network Traffic Sensor (Linux)",
                "Wi-Fi Security Sensor (Linux + Kismet)",
            ]
        )
        self.connect_agent_id_input = QtWidgets.QLineEdit("remote-laptop-01")
        self.connect_type_combo.currentIndexChanged.connect(self._update_connect_cmd)
        self.connect_agent_id_input.textChanged.connect(self._update_connect_cmd)
        copy_btn = QtWidgets.QPushButton("Copy Command")
        copy_btn.clicked.connect(self._copy_connect_cmd)
        bundle_btn = QtWidgets.QPushButton("Save Remote Installer Bundle (.zip)")
        bundle_btn.setObjectName("SecondaryBtn")
        bundle_btn.clicked.connect(self._download_bundle)
        picker_row.addWidget(QtWidgets.QLabel("Machine Type:"))
        picker_row.addWidget(self.connect_type_combo)
        picker_row.addWidget(QtWidgets.QLabel("Name:"))
        picker_row.addWidget(self.connect_agent_id_input)
        picker_row.addWidget(copy_btn)
        picker_row.addWidget(bundle_btn)
        c_lay.addLayout(picker_row)

        self.connect_cmd_box = QtWidgets.QPlainTextEdit()
        self.connect_cmd_box.setReadOnly(True)
        self.connect_cmd_box.setMaximumHeight(110)
        c_lay.addWidget(self.connect_cmd_box)
        exp_lay.addWidget(connect_box)
        self._update_connect_cmd()

        self.export_status_lbl = QtWidgets.QLabel("")
        exp_lay.addWidget(self.export_status_lbl)
        exp_lay.addStretch()
        self.tabs.addTab(exp_tab, "Connect VMware / Other PCs")

        root.addWidget(self.tabs, 1)

    def _copy_connect_cmd(self) -> None:
        cb = QtWidgets.QApplication.clipboard()
        if cb is not None:
            cb.setText(self.connect_cmd_box.toPlainText())
        self.export_status_lbl.setText("Command copied to clipboard.")
        self._notify("Setup command copied to clipboard.")

    def _update_connect_cmd(self) -> None:
        idx = self.connect_type_combo.currentIndex()
        aid = self.connect_agent_id_input.text().strip() or "remote-laptop-01"
        url = self.connect_url_hint
        tok = self.enrollment_token_hint
        lan_note = (
            "NOTE: Currently only this PC can connect (127.0.0.1). "
            "Restart with `python3 run_decentraeyes.py --lan` so another laptop or VM can connect over Wi-Fi/LAN.\n"
            if "127.0.0.1" in url or "localhost" in url
            else ""
        )
        if idx == 0:
            cmd = (
                f"decentraeyes-connect --hub {url} --agent-id {aid}\n"
                f"# Or without global install: python3 -m decentraeyes.agents.connect --hub {url} --agent-id {aid}"
            )
        elif idx == 1:
            cmd = f"DECENTRAEYES_BACKEND_URL={url} python3 -m decentraeyes.agents.endpoint_linux --agent-id {aid} --enroll-token {tok}"
        elif idx == 2:
            cmd = f"set DECENTRAEYES_BACKEND_URL={url} && python -m decentraeyes.agents.endpoint_windows --agent-id {aid} --enroll-token {tok}"
        elif idx == 3:
            cmd = f"DECENTRAEYES_BACKEND_URL={url} python3 -m decentraeyes.agents.network_collector --agent-id {aid} --interface eth0 --enroll-token {tok}"
        else:
            cmd = f"DECENTRAEYES_BACKEND_URL={url} python3 -m decentraeyes.agents.wireless_sensor --agent-id {aid} --enroll-token {tok}"
        self.connect_cmd_box.setPlainText(f"{lan_note}{cmd}")

    def _download_bundle(self) -> None:
        out = Path("exports/decentraeyes-remote-connector.zip")
        if self._on_download_bundle is not None:
            ok, msg = self._on_download_bundle(out)
            self.export_status_lbl.setText(msg)
            self._notify(msg)

    def _approve_selected_seat(self) -> None:
        if self._on_approve_agent is None:
            return
        row = self.pending_table.currentRow()
        if row < 0 and len(self._pending_agents) == 1:
            row = 0
        if 0 <= row < len(self._pending_agents):
            aid = self._pending_agents[row]["agent_id"]
            self._on_approve_agent(aid)
            self._notify(f"Granted seat permission to '{aid}'. Live monitoring started.")
        else:
            QtWidgets.QMessageBox.information(
                self, "Select a Request", "Select a pending seat request row first."
            )

    def _deny_selected_seat(self) -> None:
        if self._on_deny_agent is None:
            return
        row = self.pending_table.currentRow()
        if row < 0 and len(self._pending_agents) == 1:
            row = 0
        if 0 <= row < len(self._pending_agents):
            aid = self._pending_agents[row]["agent_id"]
            self._on_deny_agent(aid)
            self._notify(f"Denied seat permission for '{aid}'.")
        else:
            QtWidgets.QMessageBox.information(
                self, "Select a Request", "Select a pending seat request row first."
            )

    def set_connection_hints(self, url: str, token: str) -> None:
        self.connect_url_hint = url
        self.enrollment_token_hint = token
        self._update_connect_cmd()

    def apply_theme(self, _theme: ThemePalette) -> None:
        pass

    def _apply_filters(self) -> None:
        agent_by_id = {a["agent_id"]: a for a in self._agents}
        q = self.search_input.text().strip().lower()
        type_filter = self.type_combo.currentText()
        filtered: list[dict[str, Any]] = []

        for d in self._devices:
            ag = agent_by_id.get(d["device_id"], {})
            status_ok = (
                (self.chk_online.isChecked() and d.get("status") == "online" and ag.get("status", "active") == "active")
                or (self.chk_offline.isChecked() and (d.get("status") != "online" or ag.get("status") == "revoked"))
            )
            if not status_ok:
                continue
            if self.chk_attention.isChecked() and float(d.get("cpu_percent", 0)) < 75.0:
                continue
            os_low = str(d.get("os_name", "")).lower()
            is_win = "win" in os_low
            if (is_win and not self.chk_windows.isChecked()) or (not is_win and not self.chk_linux.isChecked()):
                continue
            if type_filter != "All Types" and ag.get("agent_type") != type_filter:
                continue
            if q:
                blob = f"{d['device_id']} {d['hostname']} {d['os_name']} {d.get('ip_address') or ''}".lower()
                if q not in blob:
                    continue
            filtered.append(d)

        self._filtered_devices = filtered
        rows = []
        for d in filtered:
            ag = agent_by_id.get(d["device_id"], {})
            ag_status = ag.get("status", "active")
            attn = "Disconnected" if ag_status == "revoked" else (
                "High CPU" if float(d.get("cpu_percent", 0)) >= 75 else d.get("status", "Healthy")
            )
            rows.append(
                [
                    "● Online" if d.get("status") == "online" else f"● {d.get('status', 'Offline')}",
                    "Windows" if "win" in str(d.get("os_name", "")).lower() else "Linux",
                    d["hostname"],
                    d["device_id"],
                    attn,
                    d.get("ip_address") or "",
                    d["os_name"],
                    f"{d.get('cpu_percent', 0)}% / {d.get('memory_percent', 0)}%",
                    d.get("last_seen", "")[:19],
                ]
            )
        populate_table(
            self.devices_table,
            ["Status", "OS", "Computer Name", "Agent ID", "Health", "IP Address", "OS Version", "CPU / RAM", "Last Check-In"],
            rows,
        )

    def _on_device_selected(self) -> None:
        row = self.devices_table.currentRow()
        if 0 <= row < len(self._filtered_devices) and self._on_inspect_device is not None:
            dev = self._filtered_devices[row]
            detail = self._on_inspect_device(dev["device_id"])
            if not detail:
                return
            d = detail.get("device", dev)
            ag = detail.get("agent") or {}
            evs = detail.get("recent_events", [])
            als = detail.get("alerts", [])
            self.device_detail_box.setPlainText(
                f"Computer: {d.get('hostname')} | OS: {d.get('os_name')} | IP: {d.get('ip_address')}\n"
                f"Agent Status: {ag.get('status', 'n/a')} | CPU: {d.get('cpu_percent', 0)}% | RAM: {d.get('memory_percent', 0)}% | Disk: {d.get('disk_percent', 0)}%\n"
                f"Recorded Events: {len(evs)} | Alerts on this computer: {len(als)}"
            )

    def _run_selected_action(self) -> None:
        row = self.devices_table.currentRow()
        if row < 0 and len(self._filtered_devices) == 1:
            row = 0
        if 0 <= row < len(self._filtered_devices):
            aid = self._filtered_devices[row]["device_id"]
            action_code = self.action_combo.currentData()
            self._on_dispatch_action(aid, str(action_code))
            self._notify(f"Sent '{self.action_combo.currentText()}' to {aid}.")
        else:
            QtWidgets.QMessageBox.information(
                self, "Select a Computer", "Please click a computer row in the table first."
            )

    def _revoke_selected(self) -> None:
        row = self.agents_table.currentRow()
        if row < 0 and self.devices_table.currentRow() >= 0:
            dev_id = self._filtered_devices[self.devices_table.currentRow()]["device_id"]
            self._on_revoke_agent(dev_id)
            self._notify(f"Disconnected agent '{dev_id}'.")
            return
        if 0 <= row < len(self._agents):
            aid = self._agents[row]["agent_id"]
            self._on_revoke_agent(aid)
            self._notify(f"Disconnected agent '{aid}'.")
        else:
            QtWidgets.QMessageBox.information(
                self, "Select an Agent", "Please select a computer or agent row to disconnect."
            )

    def _export_csv(self) -> None:
        out = Path("exports/decentraeyes_devices.csv")
        out.parent.mkdir(parents=True, exist_ok=True)
        with out.open("w", newline="", encoding="utf-8") as f:
            writer = csv.writer(f)
            writer.writerow(["device_id", "hostname", "os_name", "ip_address", "status", "cpu_percent", "memory_percent"])
            for d in self._filtered_devices:
                writer.writerow([d["device_id"], d["hostname"], d["os_name"], d.get("ip_address") or "", d["status"], d.get("cpu_percent", 0), d.get("memory_percent", 0)])
        self.export_status_lbl.setText(f"Saved {len(self._filtered_devices)} computer(s) to {out}")
        self._notify(f"Exported device list to {out}")

    def update_data(
        self,
        devices: list[dict[str, Any]],
        agents: list[dict[str, Any]],
        search_query: str = "",
        virtualization: dict[str, Any] | None = None,
        pending_agents: list[dict[str, Any]] | None = None,
    ) -> None:
        self._devices = devices
        self._agents = agents
        self._pending_agents = pending_agents or []
        if search_query and not self.search_input.text():
            self.search_input.setText(search_query)
        self._apply_filters()

        waiting = [p for p in self._pending_agents if p.get("status") == "pending"]
        if waiting:
            self.seat_info_lbl.setText(
                f"<b>{len(waiting)} remote machine(s) waiting for your seat permission!</b> Select a row and click Grant Permission."
            )
            self.seat_info_lbl.setStyleSheet("color: #f59e0b;")
        else:
            self.seat_info_lbl.setText("No remote laptops currently waiting for permission.")
            self.seat_info_lbl.setStyleSheet("")

        populate_table(
            self.pending_table,
            ["Agent ID", "Computer Name", "OS", "IP Address", "Status", "Requested At"],
            [
                [
                    p["agent_id"],
                    p["hostname"],
                    p["os_name"],
                    p.get("ip_address") or "",
                    p["status"].upper(),
                    (p.get("created_at") or "")[:19],
                ]
                for p in self._pending_agents
            ],
        )

        populate_table(
            self.agents_table,
            ["Agent ID", "Role", "Computer Name", "Trust ID", "Status", "Last Check-In"],
            [
                [a["agent_id"], a["agent_type"], a["hostname"], a["key_id"], a["status"], a.get("last_seen") or ""]
                for a in agents
            ],
        )
        if virtualization:
            hv = virtualization.get("hypervisors_installed", {})
            active_hv = [k.upper() for k, v in hv.items() if v]
            ifaces = virtualization.get("virtual_interfaces", [])
            self.hypervisor_info_lbl.setText(
                f"<b>Detected on this host:</b> Virtualization tools={', '.join(active_hv) or 'None detected'} | "
                f"Virtual network adapters={', '.join(ifaces) or 'None'}"
            )
