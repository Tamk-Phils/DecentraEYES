"""DecentraEYES Desktop Application main window with Dark/Light mode, collapsible rail, and all 11+ modules."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from decentraeyes.desktop.client import DesktopApiClient
from decentraeyes.desktop.qt_compat import QT_BINDING, QtCore, QtGui, QtWidgets, Signal
from decentraeyes.desktop.themes import ThemePalette, build_stylesheet, get_theme
from decentraeyes.desktop.views.ai_analytics_view import AIAnalyticsView
from decentraeyes.desktop.views.dashboard_view import DashboardView
from decentraeyes.desktop.views.endpoints_view import EndpointsView
from decentraeyes.desktop.views.incidents_view import IncidentsView
from decentraeyes.desktop.views.network_view import NetworkView
from decentraeyes.desktop.views.secondary_views import (
    AboutView,
    CommandCenterView,
    DetectionAIView,
    IntegrityView,
    ReportsForensicsView,
    SettingsView,
)
from decentraeyes.desktop.views.wireless_view import WirelessView
from decentraeyes.desktop.widgets.charts import BrandLogoWidget, HeartbeatWaveWidget


class _SyncWorker(QtCore.QThread):
    """Non-blocking background worker fetching backend snapshots off the Qt UI thread."""

    finished_snapshot = Signal(dict)

    def __init__(self, api: DesktopApiClient) -> None:
        super().__init__()
        self.api = api

    def run(self) -> None:
        if self.api.token:
            self.api.sync_pending_actions()
        snapshot = {
            "overview": self.api.get_overview(),
            "devices": self.api.get_devices(),
            "agents": self.api.get_agents(),
            "pending_agents": self.api.get_pending_agents(),
            "events": self.api.get_events(),
            "alerts": self.api.get_alerts(),
            "incidents": self.api.get_incidents(),
            "approved_aps": self.api.get_approved_aps(),
            "rules": self.api.get_rules(),
            "ml_info": self.api.get_ml_status(),
            "ml_evals": self.api.get_ml_evaluations(),
            "ml_preds": self.api.get_ml_predictions(),
            "integrity": self.api.get_integrity_summary(),
            "cmds": self.api.get_commands(),
            "reports": self.api.get_reports_history(),
            "audits": self.api.get_audit_logs(),
            "users": self.api.get_users() if self.api.role == "admin" else [],
            "discovered": self.api.get_discovered_hosts(),
            "nearby_wifi": self.api.get_nearby_wifi(),
        }
        self.finished_snapshot.emit(snapshot)


class DecentraEYESMainWindow(QtWidgets.QMainWindow):
    """Administrator control centre implementing all 11 Master Spec modules + Help Guide."""

    NAV_ITEMS = (
        "Home Overview",
        "Computers & VMs",
        "My Network & Devices",
        "Wi-Fi Monitor",
        "Threat Rules",
        "Smart AI Detection",
        "Active Incidents",
        "File & Data Safety",
        "Remote Actions",
        "Reports & Evidence",
        "Settings & Users",
        "Help & VMware Guide",
    )

    def __init__(
        self,
        api_client: DesktopApiClient,
        auto_refresh_ms: int = 5000,
        enable_auto_refresh: bool = False,
        connect_url_hint: str | None = None,
        enrollment_token_hint: str | None = None,
        dark_mode: bool = True,
    ) -> None:
        super().__init__()
        self.api = api_client
        self.is_dark = dark_mode
        self.theme: ThemePalette = get_theme(dark_mode)
        self.connect_url_hint = connect_url_hint or api_client.backend_url
        self.enrollment_token_hint = enrollment_token_hint or "<YOUR_ENROLLMENT_TOKEN>"
        self._sidebar_collapsed = False
        self._active_worker: _SyncWorker | None = None

        self.setWindowTitle(f"DecentraEYES Control Centre ({QT_BINDING})")
        icon_path = Path(__file__).resolve().parents[2] / "electron-app" / "assets" / "icon.png"
        if icon_path.is_file():
            self.setWindowIcon(QtGui.QIcon(str(icon_path)))
        self.resize(1400, 880)

        self._build_ui()
        self.set_dark_mode(dark_mode)

        self.kpi_labels = self.dashboard_view.kpi_labels
        self.overview_alerts_table = self.dashboard_view.overview_alerts_table

        self._timer = QtCore.QTimer(self)
        self._timer.setInterval(auto_refresh_ms)
        self._timer.timeout.connect(self.refresh_all_async)
        if enable_auto_refresh:
            self._timer.start()

    def _build_ui(self) -> None:
        central = QtWidgets.QWidget()
        central.setObjectName("MainSurface")
        root = QtWidgets.QHBoxLayout(central)
        root.setContentsMargins(0, 0, 0, 0)
        root.setSpacing(0)

        self.sidebar_frame = QtWidgets.QFrame()
        self.sidebar_frame.setObjectName("SidebarFrame")
        self.sidebar_frame.setFixedWidth(242)
        sb_lay = QtWidgets.QVBoxLayout(self.sidebar_frame)
        sb_lay.setContentsMargins(8, 14, 8, 12)
        sb_lay.setSpacing(10)

        brand_row = QtWidgets.QHBoxLayout()
        self.logo_widget = BrandLogoWidget(self.theme)
        self.brand_text = QtWidgets.QLabel(
            "<b style='font-size:16px;color:#ffffff;'>Decentra<span style='color:#38bdf8;'>EYES</span></b>"
            "<br><span style='font-size:10px;color:#8fa6cb;'>Monitor • Detect • Protect</span>"
        )
        brand_row.addWidget(self.logo_widget)
        brand_row.addWidget(self.brand_text, 1)
        sb_lay.addLayout(brand_row)

        self.sidebar = QtWidgets.QListWidget()
        self.sidebar.setObjectName("SidebarNav")
        self.sidebar.addItems(list(self.NAV_ITEMS))
        self.sidebar.setCurrentRow(0)
        sb_lay.addWidget(self.sidebar, 1)

        self.health_card = QtWidgets.QFrame()
        self.health_card.setStyleSheet(
            "background: #0d1b2e; border: 1px solid #166534; border-radius: 10px; padding: 8px;"
        )
        hc_lay = QtWidgets.QVBoxLayout(self.health_card)
        self.health_title = QtWidgets.QLabel("<b>System Healthy</b>")
        self.health_title.setStyleSheet("color: #34d399; font-size: 12px;")
        self.health_sub = QtWidgets.QLabel("All systems operational")
        self.health_sub.setStyleSheet("color: #94a3b8; font-size: 10px;")
        self.heartbeat_wave = HeartbeatWaveWidget(self.theme)
        hc_lay.addWidget(self.health_title)
        hc_lay.addWidget(self.health_sub)
        hc_lay.addWidget(self.heartbeat_wave)
        sb_lay.addWidget(self.health_card)
        root.addWidget(self.sidebar_frame)

        right_col = QtWidgets.QVBoxLayout()
        right_col.setContentsMargins(0, 0, 0, 0)
        right_col.setSpacing(0)

        top_bar = QtWidgets.QFrame()
        top_bar.setObjectName("TopBar")
        top_bar.setFixedHeight(58)
        tb_lay = QtWidgets.QHBoxLayout(top_bar)
        tb_lay.setContentsMargins(12, 8, 16, 8)

        self.collapse_btn = QtWidgets.QPushButton("Menu")
        self.collapse_btn.setObjectName("SecondaryBtn")
        self.collapse_btn.setFixedWidth(56)
        self.collapse_btn.clicked.connect(self.toggle_sidebar)

        self.global_search = QtWidgets.QLineEdit()
        self.global_search.setPlaceholderText("Search devices, IPs or alerts...")
        self.global_search.setMaximumWidth(360)
        self.global_search.textChanged.connect(self._on_global_search)

        self.theme_toggle_btn = QtWidgets.QPushButton("Light Mode")
        self.theme_toggle_btn.setObjectName("SecondaryBtn")
        self.theme_toggle_btn.clicked.connect(self.toggle_theme)

        self.auto_refresh_chk = QtWidgets.QCheckBox("Auto-refresh")
        self.auto_refresh_chk.toggled.connect(self._toggle_auto_refresh)

        self.conn_badge = QtWidgets.QLabel("Offline")
        self.notif_badge = QtWidgets.QLabel("Alerts: 0")
        self.notif_badge.setStyleSheet(
            "background: #7f1d1d; color: #fecaca; padding: 4px 10px; border-radius: 10px; font-weight: 700;"
        )
        self.user_chip = QtWidgets.QLabel("Guest")
        self.sync_btn = QtWidgets.QPushButton("Refresh & Sync")
        self.sync_btn.clicked.connect(self.refresh_all_async)

        tb_lay.addWidget(self.collapse_btn)
        tb_lay.addWidget(self.global_search, 1)
        tb_lay.addStretch()
        tb_lay.addWidget(self.theme_toggle_btn)
        tb_lay.addWidget(self.auto_refresh_chk)
        tb_lay.addWidget(self.conn_badge)
        tb_lay.addWidget(self.notif_badge)
        tb_lay.addWidget(self.user_chip)
        tb_lay.addWidget(self.sync_btn)
        right_col.addWidget(top_bar)

        content_wrap = QtWidgets.QWidget()
        cw_lay = QtWidgets.QVBoxLayout(content_wrap)
        cw_lay.setContentsMargins(14, 14, 14, 14)

        self.stack = QtWidgets.QStackedWidget()
        self.dashboard_view = DashboardView(
            on_alert_action=self._handle_alert_action,
            on_view_all_alerts=lambda: self.sidebar.setCurrentRow(6),
            on_escalate_alert=self._handle_escalate_alert,
            on_scan_network=self._quick_scan_network,
            on_scan_wifi=self._quick_scan_wifi,
            on_notify=self.notify,
        )
        self.endpoints_view = EndpointsView(
            on_revoke_agent=self._handle_revoke_agent,
            on_dispatch_action=self._handle_dispatch_command,
            connect_url_hint=self.connect_url_hint,
            enrollment_token_hint=self.enrollment_token_hint,
            on_inspect_device=self.api.get_device_detail,
            on_notify=self.notify,
            on_approve_agent=self._handle_approve_agent,
            on_deny_agent=self._handle_deny_agent,
            on_download_bundle=self.api.download_agent_bundle,
        )
        self.network_view = NetworkView(
            on_scan_network=self.api.scan_local_network,
            on_notify=self.notify,
        )
        self.wireless_view = WirelessView(
            on_add_ap=self._handle_add_ap,
            on_remove_ap=self._handle_remove_ap,
            on_scan_wifi=self.api.scan_local_wifi,
            on_notify=self.notify,
        )
        self.detection_view = DetectionAIView(
            on_apply_mode=self._handle_apply_mode,
            on_toggle_rule=self._handle_toggle_rule,
            on_set_threshold=self._handle_set_rule_threshold,
        )
        self.ai_analytics_view = AIAnalyticsView(on_retrain=self._handle_retrain_ml)
        self.incidents_view = IncidentsView(
            on_update_incident=self._handle_incident_action,
            on_add_note=self.api.add_incident_note,
            on_fetch_notes=self.api.get_incident_notes,
            on_notify=self.notify,
        )
        self.integrity_view = IntegrityView()
        self.command_view = CommandCenterView(
            on_dispatch=self._handle_dispatch_command,
            on_notify=self.notify,
        )
        self.reports_view = ReportsForensicsView(
            on_export_bundle=lambda p: self.api.export_forensics(p),
            on_verify_bundle=self.api.verify_forensics_bundle,
            on_export_report=self._handle_export_report,
        )
        self.settings_view = SettingsView(
            backend_url=self.api.backend_url,
            on_login=self._handle_login,
            on_toggle_theme=self.set_dark_mode,
            on_create_user=self._handle_create_user,
            on_update_user=self._handle_update_user,
        )
        self.about_view = AboutView()

        for view in (
            self.dashboard_view,
            self.endpoints_view,
            self.network_view,
            self.wireless_view,
            self.detection_view,
            self.ai_analytics_view,
            self.incidents_view,
            self.integrity_view,
            self.command_view,
            self.reports_view,
            self.settings_view,
            self.about_view,
        ):
            self.stack.addWidget(view)

        self.sidebar.currentRowChanged.connect(self.stack.setCurrentIndex)
        cw_lay.addWidget(self.stack, 1)
        right_col.addWidget(content_wrap, 1)
        root.addLayout(right_col, 1)
        self.setCentralWidget(central)
        self.statusBar().showMessage("Ready — Monitoring active.", 5000)

    def notify(self, message: str) -> None:
        self.statusBar().showMessage(message, 6000)

    def _quick_scan_network(self) -> None:
        self.sidebar.setCurrentRow(2)
        self.network_view.trigger_scan()

    def _quick_scan_wifi(self) -> None:
        self.sidebar.setCurrentRow(3)
        self.wireless_view.trigger_scan()

    def toggle_sidebar(self) -> None:
        self._sidebar_collapsed = not self._sidebar_collapsed
        self.sidebar_frame.setFixedWidth(68 if self._sidebar_collapsed else 242)
        self.brand_text.setVisible(not self._sidebar_collapsed)
        self.health_card.setVisible(not self._sidebar_collapsed)

    def toggle_theme(self) -> None:
        self.set_dark_mode(not self.is_dark)

    def set_dark_mode(self, dark: bool) -> None:
        self.is_dark = dark
        self.theme = get_theme(dark)
        self.setStyleSheet(build_stylesheet(self.theme))
        self.theme_toggle_btn.setText("Light Mode" if dark else "Dark Mode")
        self.settings_view.dark_chk.blockSignals(True)
        self.settings_view.dark_chk.setChecked(dark)
        self.settings_view.dark_chk.blockSignals(False)

        self.logo_widget.set_theme(self.theme)
        self.heartbeat_wave.set_theme(self.theme)
        self.dashboard_view.apply_theme(self.theme)
        self.endpoints_view.apply_theme(self.theme)
        self.network_view.apply_theme(self.theme)
        self.wireless_view.apply_theme(self.theme)
        self.incidents_view.apply_theme(self.theme)

    def _toggle_auto_refresh(self, checked: bool) -> None:
        if checked:
            self._timer.start()
        else:
            self._timer.stop()

    def _on_global_search(self, text: str) -> None:
        self.endpoints_view.search_input.setText(text)
        self.dashboard_view.set_search_filter(text)
        self.network_view.set_search_filter(text)

    def _handle_alert_action(self, alert_id: str, new_status: str) -> None:
        self.api.update_alert_status(alert_id, new_status)
        self.refresh_all()

    def _handle_escalate_alert(self, alert_id: str) -> None:
        self.api.escalate_alert(alert_id)
        self.refresh_all()

    def _handle_incident_action(self, incident_id: str, new_status: str) -> None:
        self.api.update_incident_status(incident_id, new_status)
        self.refresh_all()

    def _handle_revoke_agent(self, agent_id: str) -> None:
        self.api.revoke_agent(agent_id)
        self.refresh_all()

    def _handle_approve_agent(self, agent_id: str) -> None:
        self.api.approve_agent(agent_id)
        self.notify(f"Granted seat permission to '{agent_id}'.")
        self.refresh_all()

    def _handle_deny_agent(self, agent_id: str) -> None:
        self.api.deny_agent(agent_id)
        self.notify(f"Denied seat permission for '{agent_id}'.")
        self.refresh_all()

    def _handle_dispatch_command(self, agent_id: str, action: str) -> None:
        self.api.issue_command(agent_id, action, confirm=True)
        self.refresh_all()

    def _handle_add_ap(self, ssid: str, bssid: str, encryption: str) -> None:
        self.api.add_approved_ap(ssid, bssid, encryption)
        self.refresh_all()

    def _handle_remove_ap(self, ap_id: str) -> None:
        self.api.delete_approved_ap(ap_id)
        self.refresh_all()

    def _handle_apply_mode(self, mode: str) -> None:
        self.api.update_detection_mode(mode)
        self.notify(f"Detection mode changed to '{mode}'.")
        self.refresh_all()

    def _handle_toggle_rule(self, rule_id: str, enabled: bool) -> None:
        self.api.toggle_rule(rule_id, enabled)
        self.notify(f"Rule {rule_id} {'enabled' if enabled else 'disabled'}.")
        self.refresh_all()

    def _handle_set_rule_threshold(self, rule_id: str, threshold: int) -> None:
        self.api.configure_rule(rule_id, threshold=threshold)
        self.notify(f"Updated threshold for {rule_id} to {threshold}.")
        self.refresh_all()

    def _handle_retrain_ml(self, dataset_name: str, rf_n: int, if_n: int) -> None:
        self.api.retrain_ml(dataset_name, rf_n, if_n)
        self.notify(f"Retrained Smart AI models on '{dataset_name}'.")
        self.refresh_all()

    def _handle_export_report(self, domain: str, fmt: str) -> tuple[bool, dict[str, Any]]:
        res = self.api.export_structured_report(domain, fmt)
        self.refresh_all()
        return res

    def _handle_create_user(self, username: str, password: str, role: str) -> str:
        ok, res = self.api.create_user(username, password, role)
        self.refresh_all()
        return f"Created user {username} ({role})" if ok else f"Failed: {res}"

    def _handle_update_user(
        self, user_id: str, role: str | None = None, is_active: bool | None = None
    ) -> str:
        ok, res = self.api.update_user(user_id, role=role, is_active=is_active)
        self.refresh_all()
        if ok:
            return f"Updated user {res.get('username', user_id)} (role={res.get('role')}, active={res.get('is_active')})"
        return f"Failed to update user: {res}"

    def _handle_login(self, url: str, username: str, password: str) -> str:
        self.api.set_backend_url(url)
        try:
            res = self.api.login(username, password)
            self.refresh_all()
            return f"Signed in as {res['username']} (role: {res['role']})"
        except Exception as exc:
            return f"Sign-in failed: {exc}"

    def _update_top_badges(self, open_alerts: int) -> None:
        pending = self.api.cache.pending_count()
        self.command_view.set_online_state(self.api.online)
        if self.api.online:
            self.conn_badge.setText(f"Online (Sync: {pending})")
            self.conn_badge.setStyleSheet("color: #10b981; font-weight: 700; padding: 4px 8px;")
            self.user_chip.setText(f"{self.api.username or 'User'} ({self.api.role or 'viewer'})")
        else:
            self.conn_badge.setText(f"Offline Cache (Sync: {pending})")
            self.conn_badge.setStyleSheet("color: #f59e0b; font-weight: 700; padding: 4px 8px;")
        self.notif_badge.setText(f"Alerts: {open_alerts}")
        healthy = open_alerts == 0
        self.heartbeat_wave.set_healthy(healthy)
        self.health_title.setText("<b>System Healthy</b>" if healthy else f"<b>{open_alerts} Active Alert(s)</b>")
        self.health_title.setStyleSheet(f"color: {'#34d399' if healthy else '#f87171'}; font-size: 12px;")
        self.health_sub.setText("All systems operational" if healthy else "Investigate Threats & Incidents")

    def _apply_snapshot(self, s: dict[str, Any]) -> None:
        disc = s.get("discovered") or {}
        disc_hosts = disc.get("hosts", []) if isinstance(disc, dict) else []
        virt = disc.get("virtualization", {}) if isinstance(disc, dict) else {}
        nearby_wifi = s.get("nearby_wifi") or []

        self.dashboard_view.update_data(
            self.api.username or "Administrator",
            s["overview"],
            s["devices"],
            s["agents"],
            s["events"],
            s["alerts"],
            s["approved_aps"],
            discovered_hosts=disc_hosts,
            nearby_wifi=nearby_wifi,
        )
        pending_agents = s.get("pending_agents") or []
        self.endpoints_view.update_data(
            s["devices"],
            s["agents"],
            self.global_search.text(),
            virtualization=virt,
            pending_agents=pending_agents,
        )
        waiting_seats = sum(1 for p in pending_agents if p.get("status") == "pending")
        vm_item = self.sidebar.item(1)
        if vm_item is not None:
            vm_item.setText(
                f"Computers & VMs ({waiting_seats} pending)"
                if waiting_seats
                else "Computers & VMs"
            )
        self.network_view.update_data(s["events"], discovered_hosts=disc_hosts)
        self.wireless_view.update_data(s["approved_aps"], s["events"], nearby_wifi=nearby_wifi)
        self.detection_view.update_data(s["ml_info"], s["rules"])
        self.ai_analytics_view.update_data(s["ml_info"], s["ml_evals"], s["ml_preds"])
        self.incidents_view.update_data(s["incidents"], s["alerts"])
        self.integrity_view.update_data(s["integrity"])
        self.command_view.update_data(s["agents"], s["cmds"])
        self.reports_view.update_data(s["reports"], s["audits"])
        self.settings_view.update_users(s["users"])
        self._update_top_badges(int(s["overview"].get("open_alerts", 0)))

    def refresh_all_async(self) -> None:
        """Non-blocking background refresh using QThread so UI remains responsive."""
        if self._active_worker is not None and self._active_worker.isRunning():
            return
        worker = _SyncWorker(self.api)
        worker.finished_snapshot.connect(self._apply_snapshot)
        self._active_worker = worker
        worker.start()

    def refresh_all(self) -> None:
        """Synchronous refresh used on initial load and after explicit mutations."""
        if self.api.token:
            self.api.sync_pending_actions()
        snapshot = {
            "overview": self.api.get_overview(),
            "devices": self.api.get_devices(),
            "agents": self.api.get_agents(),
            "pending_agents": self.api.get_pending_agents(),
            "events": self.api.get_events(),
            "alerts": self.api.get_alerts(),
            "incidents": self.api.get_incidents(),
            "approved_aps": self.api.get_approved_aps(),
            "rules": self.api.get_rules(),
            "ml_info": self.api.get_ml_status(),
            "ml_evals": self.api.get_ml_evaluations(),
            "ml_preds": self.api.get_ml_predictions(),
            "integrity": self.api.get_integrity_summary(),
            "cmds": self.api.get_commands(),
            "reports": self.api.get_reports_history(),
            "audits": self.api.get_audit_logs(),
            "users": self.api.get_users() if self.api.role == "admin" else [],
            "discovered": self.api.get_discovered_hosts(),
            "nearby_wifi": self.api.get_nearby_wifi(),
        }
        self._apply_snapshot(snapshot)

    def closeEvent(self, event: Any) -> None:
        self._timer.stop()
        if self._active_worker is not None and self._active_worker.isRunning():
            self._active_worker.wait(2000)
        bw = getattr(self.detection_view, "_bench_worker", None)
        if bw is not None and bw.isRunning():
            bw.wait(2000)
        nw = getattr(self.network_view, "_scan_worker", None)
        if nw is not None and nw.isRunning():
            nw.wait(2000)
        ww = getattr(self.wireless_view, "_scan_worker", None)
        if ww is not None and ww.isRunning():
            ww.wait(2000)
        super().closeEvent(event)
