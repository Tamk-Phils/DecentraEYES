"""Secondary administrator views: Threat Detection, Integrity, Command Center, Reports, Settings, About."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Callable

from decentraeyes.backend.reporting import REPORT_DOMAINS
from decentraeyes.desktop.qt_compat import QtCore, QtGui, QtWidgets, Signal
from decentraeyes.desktop.views import populate_table


class _BenchmarkWorker(QtCore.QThread):
    finished_report = Signal(dict)

    def run(self) -> None:
        from decentraeyes.evaluation.simulator import run_controlled_evaluation

        self.finished_report.emit(run_controlled_evaluation())


class DetectionAIView(QtWidgets.QWidget):
    """Module 5: Hybrid Threat Detection Engine (Layer-1 Rule Thresholds, Layer-2 Stats, Mode Comparison)."""

    def __init__(
        self,
        on_apply_mode: Callable[[str], None],
        on_toggle_rule: Callable[[str, bool], None],
        on_set_threshold: Callable[[str, int], None] | None = None,
    ) -> None:
        super().__init__()
        self._on_apply_mode = on_apply_mode
        self._on_toggle_rule = on_toggle_rule
        self._on_set_threshold = on_set_threshold
        self._rules: list[dict[str, Any]] = []
        self._bench_worker: _BenchmarkWorker | None = None
        self._build_ui()

    def _build_ui(self) -> None:
        lay = QtWidgets.QVBoxLayout(self)
        top_card = QtWidgets.QFrame()
        top_card.setObjectName("Card")
        t_lay = QtWidgets.QHBoxLayout(top_card)
        self.ml_status_label = QtWidgets.QLabel("Detection Engine: Loading...")
        self.mode_combo = QtWidgets.QComboBox()
        self.mode_combo.addItems(["hybrid", "rules_only", "ml_only"])
        apply_btn = QtWidgets.QPushButton("Apply Mode")
        apply_btn.clicked.connect(lambda: self._on_apply_mode(self.mode_combo.currentText()))
        self.eval_btn = QtWidgets.QPushButton("Run Lab Benchmark (Rules vs ML vs Hybrid)")
        self.eval_btn.clicked.connect(self._run_benchmark)
        t_lay.addWidget(self.ml_status_label, 1)
        t_lay.addWidget(self.mode_combo)
        t_lay.addWidget(apply_btn)
        t_lay.addWidget(self.eval_btn)
        lay.addWidget(top_card)

        self.rules_table = QtWidgets.QTableWidget()
        self.rules_table.setAlternatingRowColors(True)
        self.rules_table.setSelectionBehavior(
            QtWidgets.QAbstractItemView.SelectionBehavior.SelectRows
        )
        lay.addWidget(self.rules_table, 1)

        btn_row = QtWidgets.QHBoxLayout()
        toggle_btn = QtWidgets.QPushButton("Toggle Selected Rule (Enable / Disable)")
        toggle_btn.clicked.connect(self._toggle_selected)
        self.threshold_spin = QtWidgets.QSpinBox()
        self.threshold_spin.setRange(1, 500)
        self.threshold_spin.setValue(5)
        thresh_btn = QtWidgets.QPushButton("Update Rule Threshold")
        thresh_btn.setObjectName("SecondaryBtn")
        thresh_btn.clicked.connect(self._apply_threshold)
        btn_row.addWidget(toggle_btn)
        btn_row.addWidget(QtWidgets.QLabel("Threshold:"))
        btn_row.addWidget(self.threshold_spin)
        btn_row.addWidget(thresh_btn)
        btn_row.addStretch()
        lay.addLayout(btn_row)

        lay.addWidget(QtWidgets.QLabel("<b>Detection Comparison Benchmark (Recall, Precision, FPR, F1, Delay)</b>"))
        self.benchmark_table = QtWidgets.QTableWidget()
        self.benchmark_table.setMaximumHeight(175)
        lay.addWidget(self.benchmark_table)

    def _toggle_selected(self) -> None:
        row = self.rules_table.currentRow()
        if 0 <= row < len(self._rules):
            r = self._rules[row]
            self._on_toggle_rule(r["rule_id"], not bool(r["enabled"]))
        else:
            QtWidgets.QMessageBox.information(self, "Select a Rule", "Please click a rule row in the table first.")

    def _apply_threshold(self) -> None:
        row = self.rules_table.currentRow()
        if 0 <= row < len(self._rules) and self._on_set_threshold is not None:
            r = self._rules[row]
            self._on_set_threshold(r["rule_id"], self.threshold_spin.value())
            QtWidgets.QMessageBox.information(
                self, "Rule Updated", f"Updated '{r['name']}' threshold to {self.threshold_spin.value()}."
            )
        else:
            QtWidgets.QMessageBox.information(self, "Select a Rule", "Please click a rule row in the table first.")

    def _run_benchmark(self) -> None:
        if self._bench_worker is not None and self._bench_worker.isRunning():
            return
        self.eval_btn.setEnabled(False)
        self.eval_btn.setText("Running Benchmark...")
        worker = _BenchmarkWorker(self)
        worker.finished_report.connect(self._on_benchmark_done)
        self._bench_worker = worker
        worker.start()

    def _on_benchmark_done(self, report: dict[str, Any]) -> None:
        self.eval_btn.setEnabled(True)
        self.eval_btn.setText("Run Lab Benchmark (Rules vs ML vs Hybrid)")
        rows = [
            [
                mode_name,
                m["recall"],
                m["precision"],
                m["false_positive_rate"],
                m["f1_score"],
                m["avg_detection_delay_ms"],
                m["integrity_rejection_rate"],
            ]
            for mode_name, m in report["modes"].items()
        ]
        populate_table(
            self.benchmark_table,
            ["Mode", "Recall", "Precision", "FPR", "F1-Score", "Avg Delay (ms)", "Integrity Rejection"],
            rows,
        )

    def update_data(self, ml_info: dict[str, Any], rules: list[dict[str, Any]]) -> None:
        self._rules = rules
        mode_val = str(ml_info.get("detection_mode", "hybrid"))
        idx = self.mode_combo.findText(mode_val)
        if idx >= 0:
            self.mode_combo.setCurrentIndex(idx)
        self.ml_status_label.setText(
            f"<b>Mode:</b> {mode_val} | <b>Models:</b> {', '.join(ml_info.get('models', []))} | "
            f"<b>Trained Samples:</b> {ml_info.get('trained_samples', 0)}"
        )
        populate_table(
            self.rules_table,
            ["Rule ID", "Name", "Severity", "Enabled", "Threshold", "Description"],
            [
                [r["rule_id"], r["name"], r["severity"], r["enabled"], r.get("threshold") or "-", r["description"]]
                for r in rules
            ],
        )


class IntegrityView(QtWidgets.QWidget):
    """Module 8: Integrity Monitoring (Ed25519 verifications + File Integrity Monitoring)."""

    def __init__(self) -> None:
        super().__init__()
        lay = QtWidgets.QVBoxLayout(self)
        self.stats_label = QtWidgets.QLabel("<b>Verified Events:</b> 0 | <b>Rejected Forged Events:</b> 0")
        lay.addWidget(self.stats_label)
        lay.addWidget(QtWidgets.QLabel("<b>Rejected / Forged / Tampered Events</b>"))
        self.rejected_table = QtWidgets.QTableWidget()
        self.rejected_table.setAlternatingRowColors(True)
        lay.addWidget(self.rejected_table, 1)
        lay.addWidget(QtWidgets.QLabel("<b>File Integrity Monitoring (SHA-256 Changes)</b>"))
        self.fim_table = QtWidgets.QTableWidget()
        self.fim_table.setAlternatingRowColors(True)
        lay.addWidget(self.fim_table, 1)

    def update_data(self, integrity: dict[str, Any]) -> None:
        self.stats_label.setText(
            f"<b>Verified Events:</b> {integrity.get('verified_events', 0)} | "
            f"<b>Rejected Forged/Tampered Events:</b> {integrity.get('rejected_events_count', 0)}"
        )
        populate_table(
            self.rejected_table,
            ["Event ID", "Agent ID", "Type", "Status", "Reason"],
            [
                [r["event_id"][:8], r["agent_id"], r["event_type"], r["verification_status"], r.get("verification_reason") or ""]
                for r in integrity.get("rejected_events", [])
            ],
        )
        populate_table(
            self.fim_table,
            ["Time", "Device", "Verified", "File Change Details"],
            [
                [f["received_at"][:19], f["device_id"], f["verification_status"], json.dumps(f["payload"])[:140]]
                for f in integrity.get("fim_events", [])
            ],
        )


_CMD_ACTIONS = [
    ("Test Connection", "heartbeat_check"),
    ("Check Important Files", "fim_rescan"),
    ("Refresh Computer Status", "collect_snapshot"),
    ("Restart Service", "restart_service"),
    ("Check Watched File", "fetch_file"),
    ("Quarantine Computer", "isolate_host"),
    ("Mark for Review", "flag_device"),
]


class CommandCenterView(QtWidgets.QWidget):
    """Module 9: Remote Actions (Admin Only, Explicit Confirmation, Disabled Offline)."""

    def __init__(
        self,
        on_dispatch: Callable[[str, str], None],
        on_notify: Callable[[str], None] | None = None,
    ) -> None:
        super().__init__()
        self._on_dispatch = on_dispatch
        self._on_notify = on_notify
        lay = QtWidgets.QVBoxLayout(self)
        self.offline_notice = QtWidgets.QLabel(
            "<b>Remote Actions (Run safe monitoring checks on any connected computer)</b>"
        )
        lay.addWidget(self.offline_notice)
        row = QtWidgets.QHBoxLayout()
        self.agent_combo = QtWidgets.QComboBox()
        self.action_combo = QtWidgets.QComboBox()
        for label, code in _CMD_ACTIONS:
            self.action_combo.addItem(label, code)
        self.confirm_check = QtWidgets.QCheckBox("Confirm action")
        self.send_btn = QtWidgets.QPushButton("Run Remote Action")
        self.send_btn.clicked.connect(self._dispatch)
        row.addWidget(QtWidgets.QLabel("Target Computer:"))
        row.addWidget(self.agent_combo)
        row.addWidget(QtWidgets.QLabel("Action:"))
        row.addWidget(self.action_combo)
        row.addWidget(self.confirm_check)
        row.addWidget(self.send_btn)
        lay.addLayout(row)
        self.commands_table = QtWidgets.QTableWidget()
        self.commands_table.setAlternatingRowColors(True)
        lay.addWidget(self.commands_table, 1)

    def _dispatch(self) -> None:
        aid = self.agent_combo.currentText()
        if not aid:
            QtWidgets.QMessageBox.information(
                self, "No Connected Computers", "Connect a computer or VM first before sending a remote action."
            )
            return
        action_label = self.action_combo.currentText()
        action_code = str(self.action_combo.currentData())
        reply = QtWidgets.QMessageBox.question(
            self,
            "Confirm Remote Action",
            f"Run '{action_label}' on computer '{aid}'?",
            QtWidgets.QMessageBox.StandardButton.Yes | QtWidgets.QMessageBox.StandardButton.No,
            QtWidgets.QMessageBox.StandardButton.Yes if self.confirm_check.isChecked() else QtWidgets.QMessageBox.StandardButton.No,
        )
        if reply == QtWidgets.QMessageBox.StandardButton.Yes:
            self._on_dispatch(aid, action_code)
            self.confirm_check.setChecked(False)
            if self._on_notify:
                self._on_notify(f"Sent '{action_label}' to {aid}. Result will appear once the computer checks in (~1s).")

    def set_online_state(self, online: bool) -> None:
        self.send_btn.setEnabled(online)
        if online:
            self.offline_notice.setText(
                "<b>Remote Actions (Run safe monitoring checks on any connected computer)</b>"
            )
        else:
            self.offline_notice.setText(
                "<b style='color:#f59e0b;'>Remote Actions Disabled in Offline Mode (Server Unreachable)</b>"
            )

    def update_data(self, agents: list[dict[str, Any]], cmds: list[dict[str, Any]]) -> None:
        current = self.agent_combo.currentText()
        self.agent_combo.clear()
        self.agent_combo.addItems([a["agent_id"] for a in agents])
        idx = self.agent_combo.findText(current)
        if idx >= 0:
            self.agent_combo.setCurrentIndex(idx)
        populate_table(
            self.commands_table,
            ["Command ID", "Agent", "Action", "Issued By", "Status", "Result", "Created"],
            [
                [
                    c["command_id"][:8],
                    c["agent_id"],
                    c["action"],
                    c["issued_by"],
                    c["status"],
                    json.dumps(c.get("result") or {})[:120],
                    c["created_at"][:19],
                ]
                for c in cmds
            ],
        )


class ReportsForensicsView(QtWidgets.QWidget):
    """Module 10: PDF & CSV Report Generation across 8 Domains + Signed Forensic Bundle."""

    def __init__(
        self,
        on_export_bundle: Callable[[Path], dict[str, Any]],
        on_verify_bundle: Callable[[Path], tuple[bool, str]],
        on_export_report: Callable[[str, str], tuple[bool, dict[str, Any]]],
    ) -> None:
        super().__init__()
        self._on_export_bundle = on_export_bundle
        self._on_verify_bundle = on_verify_bundle
        self._on_export_report = on_export_report
        self._reports: list[dict[str, Any]] = []
        lay = QtWidgets.QVBoxLayout(self)

        rep_card = QtWidgets.QFrame()
        rep_card.setObjectName("Card")
        r_lay = QtWidgets.QHBoxLayout(rep_card)
        self.domain_combo = QtWidgets.QComboBox()
        self.domain_combo.addItems(list(REPORT_DOMAINS))
        self.fmt_combo = QtWidgets.QComboBox()
        self.fmt_combo.addItems(["pdf", "csv"])
        gen_btn = QtWidgets.QPushButton("Generate PDF / CSV Report")
        gen_btn.clicked.connect(self._generate_report)
        open_btn = QtWidgets.QPushButton("Open Selected Report")
        open_btn.setObjectName("SecondaryBtn")
        open_btn.clicked.connect(self._open_selected_report)
        exp_btn = QtWidgets.QPushButton("Export Signed Forensic Bundle (JSON)")
        exp_btn.setObjectName("SecondaryBtn")
        exp_btn.clicked.connect(self._export_bundle)
        ver_btn = QtWidgets.QPushButton("Verify Bundle Integrity")
        ver_btn.setObjectName("SecondaryBtn")
        ver_btn.clicked.connect(self._verify_bundle)
        r_lay.addWidget(QtWidgets.QLabel("Domain:"))
        r_lay.addWidget(self.domain_combo)
        r_lay.addWidget(QtWidgets.QLabel("Format:"))
        r_lay.addWidget(self.fmt_combo)
        r_lay.addWidget(gen_btn)
        r_lay.addWidget(open_btn)
        r_lay.addWidget(exp_btn)
        r_lay.addWidget(ver_btn)
        lay.addWidget(rep_card)

        self.status_lbl = QtWidgets.QLabel("")
        lay.addWidget(self.status_lbl)

        lay.addWidget(QtWidgets.QLabel("<b>Generated Reports History</b>"))
        self.reports_table = QtWidgets.QTableWidget()
        self.reports_table.setAlternatingRowColors(True)
        self.reports_table.setSelectionBehavior(
            QtWidgets.QAbstractItemView.SelectionBehavior.SelectRows
        )
        lay.addWidget(self.reports_table, 1)

        lay.addWidget(QtWidgets.QLabel("<b>Administrator Audit Log</b>"))
        self.audit_table = QtWidgets.QTableWidget()
        self.audit_table.setAlternatingRowColors(True)
        lay.addWidget(self.audit_table, 1)

    def _generate_report(self) -> None:
        ok, res = self._on_export_report(self.domain_combo.currentText(), self.fmt_combo.currentText())
        if ok:
            self.status_lbl.setText(
                f"Generated {res.get('format', '').upper()} report: {res.get('file_path')} (SHA-256: {str(res.get('sha256', ''))[:16]}...)"
            )
        else:
            self.status_lbl.setText(f"Report generation note: {res}")

    def _export_bundle(self) -> None:
        out = Path("exports/decentraeyes_forensics_bundle.json")
        try:
            b = self._on_export_bundle(out)
            self.status_lbl.setText(f"Exported {out} (SHA-256: {b['manifest_sha256'][:16]}...)")
        except Exception as exc:
            self.status_lbl.setText(f"Export failed: {exc}")

    def _verify_bundle(self) -> None:
        out = Path("exports/decentraeyes_forensics_bundle.json")
        if not out.exists():
            self.status_lbl.setText("Export a bundle first before verifying.")
            return
        ok, msg = self._on_verify_bundle(out)
        self.status_lbl.setText(msg if ok else f"FAILED: {msg}")

    def _open_selected_report(self) -> None:
        row = self.reports_table.currentRow()
        if 0 <= row < len(self._reports):
            path = Path(self._reports[row]["file_path"]).resolve()
            if path.exists():
                QtGui.QDesktopServices.openUrl(QtCore.QUrl.fromLocalFile(str(path)))
                self.status_lbl.setText(f"Opened {path}")
            else:
                self.status_lbl.setText(f"Report file missing on disk: {path}")
        else:
            self.status_lbl.setText("Select a generated report row first.")

    def update_data(self, reports: list[dict[str, Any]], audits: list[dict[str, Any]]) -> None:
        self._reports = reports
        populate_table(
            self.reports_table,
            ["Created", "Domain", "Format", "File Path", "SHA-256", "Generated By"],
            [
                [r["created_at"][:19], r["domain"], r["format"].upper(), r["file_path"], r["sha256"][:16], r["generated_by"]]
                for r in reports
            ],
        )
        populate_table(
            self.audit_table,
            ["Time", "Actor", "Role", "Action", "Target", "Details"],
            [
                [a["created_at"][:19], a["actor_username"], a["actor_role"], a["action"], f"{a['target_type']}:{a.get('target_id') or ''}", json.dumps(a.get("details", {}))[:100]]
                for a in audits
            ],
        )


class SettingsView(QtWidgets.QWidget):
    """Module 11: Connection, Authentication, User/Role Management, Theme, and Offline Cache."""

    def __init__(
        self,
        backend_url: str,
        on_login: Callable[[str, str, str], str],
        on_toggle_theme: Callable[[bool], None],
        on_create_user: Callable[[str, str, str], str] | None = None,
        on_update_user: Callable[[str, str | None, bool | None], str] | None = None,
    ) -> None:
        super().__init__()
        self._on_login = on_login
        self._on_toggle_theme = on_toggle_theme
        self._on_create_user = on_create_user
        self._on_update_user = on_update_user
        self._users: list[dict[str, Any]] = []
        lay = QtWidgets.QVBoxLayout(self)

        card = QtWidgets.QFrame()
        card.setObjectName("Card")
        form = QtWidgets.QFormLayout(card)
        self.url_input = QtWidgets.QLineEdit(backend_url)
        self.user_input = QtWidgets.QLineEdit()
        self.user_input.setPlaceholderText("Username")
        self.pass_input = QtWidgets.QLineEdit()
        self.pass_input.setEchoMode(QtWidgets.QLineEdit.EchoMode.Password)
        self.pass_input.setPlaceholderText("Password")
        self.dark_chk = QtWidgets.QCheckBox("Enable Dark Mode")
        self.dark_chk.setChecked(True)
        self.dark_chk.toggled.connect(self._on_toggle_theme)
        login_btn = QtWidgets.QPushButton("Connect & Sign In")
        login_btn.clicked.connect(self._login)
        form.addRow("Backend API URL:", self.url_input)
        form.addRow("Username:", self.user_input)
        form.addRow("Password:", self.pass_input)
        form.addRow("Appearance:", self.dark_chk)
        form.addRow("", login_btn)
        lay.addWidget(card)

        self.status_lbl = QtWidgets.QLabel("SQLite offline cache active.")
        lay.addWidget(self.status_lbl)

        # User & RBAC Management (Admin Only)
        rbac_card = QtWidgets.QFrame()
        rbac_card.setObjectName("Card")
        rc_lay = QtWidgets.QVBoxLayout(rbac_card)
        rc_lay.addWidget(QtWidgets.QLabel("<b>User &amp; RBAC Role Management (Admin Only)</b>"))
        u_row = QtWidgets.QHBoxLayout()
        self.new_user_input = QtWidgets.QLineEdit()
        self.new_user_input.setPlaceholderText("New username")
        self.new_pass_input = QtWidgets.QLineEdit()
        self.new_pass_input.setEchoMode(QtWidgets.QLineEdit.EchoMode.Password)
        self.new_pass_input.setPlaceholderText("Password")
        self.new_role_combo = QtWidgets.QComboBox()
        self.new_role_combo.addItems(["viewer", "analyst", "admin"])
        add_user_btn = QtWidgets.QPushButton("Create User")
        add_user_btn.clicked.connect(self._create_user)
        u_row.addWidget(self.new_user_input)
        u_row.addWidget(self.new_pass_input)
        u_row.addWidget(self.new_role_combo)
        u_row.addWidget(add_user_btn)
        rc_lay.addLayout(u_row)

        self.users_table = QtWidgets.QTableWidget()
        self.users_table.setAlternatingRowColors(True)
        self.users_table.setSelectionBehavior(
            QtWidgets.QAbstractItemView.SelectionBehavior.SelectRows
        )
        rc_lay.addWidget(self.users_table)

        edit_row = QtWidgets.QHBoxLayout()
        edit_row.addWidget(QtWidgets.QLabel("Selected user action:"))
        self.edit_role_combo = QtWidgets.QComboBox()
        self.edit_role_combo.addItems(["viewer", "analyst", "admin"])
        change_role_btn = QtWidgets.QPushButton("Update Role")
        change_role_btn.clicked.connect(self._update_user_role)
        toggle_active_btn = QtWidgets.QPushButton("Activate / Deactivate")
        toggle_active_btn.setObjectName("SecondaryBtn")
        toggle_active_btn.clicked.connect(self._toggle_user_active)
        edit_row.addWidget(self.edit_role_combo)
        edit_row.addWidget(change_role_btn)
        edit_row.addWidget(toggle_active_btn)
        edit_row.addStretch()
        rc_lay.addLayout(edit_row)
        lay.addWidget(rbac_card, 1)

    def _login(self) -> None:
        self.status_lbl.setText(
            self._on_login(
                self.url_input.text().strip(),
                self.user_input.text().strip(),
                self.pass_input.text(),
            )
        )

    def _create_user(self) -> None:
        if self._on_create_user is None:
            return
        u = self.new_user_input.text().strip()
        p = self.new_pass_input.text()
        r = self.new_role_combo.currentText()
        if not u or not p:
            QtWidgets.QMessageBox.information(self, "Missing Fields", "Enter both a username and password.")
            return
        msg = self._on_create_user(u, p, r)
        self.status_lbl.setText(msg)
        self.new_user_input.clear()
        self.new_pass_input.clear()

    def _update_user_role(self) -> None:
        if self._on_update_user is None:
            return
        row = self.users_table.currentRow()
        if row < 0 and len(self._users) == 1:
            row = 0
        if 0 <= row < len(self._users):
            u = self._users[row]
            msg = self._on_update_user(u["user_id"], self.edit_role_combo.currentText(), None)
            self.status_lbl.setText(msg)
        else:
            QtWidgets.QMessageBox.information(self, "Select a User", "Select a user row first.")

    def _toggle_user_active(self) -> None:
        if self._on_update_user is None:
            return
        row = self.users_table.currentRow()
        if row < 0 and len(self._users) == 1:
            row = 0
        if 0 <= row < len(self._users):
            u = self._users[row]
            msg = self._on_update_user(u["user_id"], None, not bool(u.get("is_active", True)))
            self.status_lbl.setText(msg)
        else:
            QtWidgets.QMessageBox.information(self, "Select a User", "Select a user row first.")

    def update_users(self, users: list[dict[str, Any]]) -> None:
        self._users = users
        populate_table(
            self.users_table,
            ["Username", "Role", "Active", "Created"],
            [[u["username"], u["role"], u["is_active"], u["created_at"][:19]] for u in users],
        )


class AboutView(QtWidgets.QWidget):
    """Help & Plain-English VMware / Ubuntu / Windows User Guide."""

    def __init__(self) -> None:
        super().__init__()
        lay = QtWidgets.QVBoxLayout(self)
        scroll = QtWidgets.QScrollArea()
        scroll.setWidgetResizable(True)
        card = QtWidgets.QFrame()
        card.setObjectName("Card")
        c_lay = QtWidgets.QVBoxLayout(card)
        guide = QtWidgets.QLabel(
            "<h2>How DecentraEYES Works (Plain-English Guide)</h2>"
            "<p>DecentraEYES helps you watch your computers, virtual machines, local network, and Wi-Fi from one screen:</p>"
            "<ul>"
            "<li><b>Home Overview:</b> Shows your overall security health, active alerts, and quick network/Wi-Fi scan buttons.</li>"
            "<li><b>Computers &amp; VMs:</b> Shows every computer or virtual machine running the DecentraEYES agent (CPU, RAM, disk, logins, files).</li>"
            "<li><b>My Network &amp; Devices:</b> Click <b>Scan My Network Now</b> to see every phone, laptop, router, and VMware/VirtualBox VM connected to your current Wi-Fi or LAN.</li>"
            "<li><b>Wi-Fi Monitor:</b> Click <b>Scan Nearby Wi-Fi Now</b> to see every Wi-Fi network around you, check if your current Wi-Fi has a password, and mark trusted routers.</li>"
            "<li><b>Threat Rules &amp; Smart AI Detection:</b> Checks for repeated wrong passwords, port scans, suspicious programs, and unusual spikes.</li>"
            "<li><b>Active Incidents:</b> Groups related alerts together so you can investigate, save team notes, and mark them fixed.</li>"
            "<li><b>File &amp; Data Safety:</b> Verifies that monitoring data was not tampered with and tracks changes to important files.</li>"
            "<li><b>Remote Actions:</b> Lets an admin run safe checks (Check Important Files, Test Connection, Refresh Status) on connected computers.</li>"
            "<li><b>Reports &amp; Evidence:</b> Exports PDF/CSV reports and tamper-checked forensic bundles.</li>"
            "</ul>"
            "<h3>How to Monitor Your VMware / VirtualBox / QEMU Virtual Machines</h3>"
            "<ol>"
            "<li>Start DecentraEYES with network access enabled: <code>python3 run_decentraeyes.py --lan</code></li>"
            "<li>In VMware Workstation/Player (or VirtualBox), set the VM's Network Adapter to <b>Bridged</b> (so it joins your Wi-Fi/LAN) or <b>NAT</b>.</li>"
            "<li>Open the <b>Computers &amp; VMs → Connect VMware / Other PCs</b> tab and copy the exact one-line command for Ubuntu or Windows.</li>"
            "<li>Run that command inside your Ubuntu VM or Windows VM. Within a few seconds, your VM will appear automatically under <b>Computers &amp; VMs</b>!</li>"
            "</ol>"
        )
        guide.setWordWrap(True)
        c_lay.addWidget(guide)
        scroll.setWidget(card)
        lay.addWidget(scroll)
