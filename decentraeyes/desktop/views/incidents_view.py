"""Incident Response SOC War Room view matching Reference Image 4."""

from __future__ import annotations

from typing import Any, Callable

from decentraeyes.desktop.qt_compat import QtWidgets
from decentraeyes.desktop.themes import DARK_THEME, ThemePalette
from decentraeyes.desktop.views import populate_table


class IncidentsView(QtWidgets.QWidget):
    """Correlated Incident War Room: event stream, attack chain stepper, affected assets, SOC notes, playbook."""

    def __init__(
        self,
        on_update_incident: Callable[[str, str], None],
        on_add_note: Callable[[str, str], None] | None = None,
        on_fetch_notes: Callable[[str], list[dict[str, Any]]] | None = None,
        on_notify: Callable[[str], None] | None = None,
    ) -> None:
        super().__init__()
        self._on_update_incident = on_update_incident
        self._on_add_note = on_add_note
        self._on_fetch_notes = on_fetch_notes
        self._on_notify = on_notify
        self._theme = DARK_THEME
        self._incidents: list[dict[str, Any]] = []
        self._alerts: list[dict[str, Any]] = []
        self._selected_incident_id: str | None = None
        self._soc_notes: list[str] = []
        self._stage_labels: list[QtWidgets.QLabel] = []
        self._build_ui()

    def _build_ui(self) -> None:
        root = QtWidgets.QVBoxLayout(self)
        root.setSpacing(10)

        # 1. Top Critical Incident Banner
        self.banner_frame = QtWidgets.QFrame()
        b_lay = QtWidgets.QHBoxLayout(self.banner_frame)
        self.banner_title = QtWidgets.QLabel("NO ACTIVE CRITICAL INCIDENTS")
        self.banner_title.setStyleSheet("font-size: 15px; font-weight: 800; color: #ffffff;")
        self.banner_meta = QtWidgets.QLabel("Select an incident from the table or stream below")
        self.banner_meta.setStyleSheet("color: #f1f5f9; font-size: 12px;")
        b_lay.addWidget(self.banner_title)
        b_lay.addStretch()
        b_lay.addWidget(self.banner_meta)
        root.addWidget(self.banner_frame)

        # 2. 3-Column SOC Layout
        cols = QtWidgets.QHBoxLayout()
        cols.setSpacing(10)

        # Left column: Confirmed Malicious Activity stream
        left_card = QtWidgets.QFrame()
        left_card.setObjectName("Card")
        left_card.setFixedWidth(280)
        l_lay = QtWidgets.QVBoxLayout(left_card)
        l_lay.addWidget(QtWidgets.QLabel("<b>Confirmed Malicious Activity</b>"))
        self.activity_list = QtWidgets.QListWidget()
        self.activity_list.setWordWrap(True)
        l_lay.addWidget(self.activity_list, 1)
        cols.addWidget(left_card)

        # Center column: Attack Chain Progress + Affected Assets / Incidents + SOC Notes
        center_col = QtWidgets.QVBoxLayout()

        chain_card = QtWidgets.QFrame()
        chain_card.setObjectName("Card")
        ch_lay = QtWidgets.QVBoxLayout(chain_card)
        ch_lay.addWidget(QtWidgets.QLabel("<b>Attack Chain Progress</b>"))
        step_row = QtWidgets.QHBoxLayout()
        for idx, stage in enumerate(
            ("1. Initial Access / Recon", "2. Credential / Brute Force", "3. Execution / Tamper", "4. Wireless / Impact"),
            start=1,
        ):
            lbl = QtWidgets.QLabel(f"● {stage}")
            lbl.setStyleSheet("padding: 8px 10px; border-radius: 8px; background: #1e293b; color: #94a3b8; font-weight: 700;")
            self._stage_labels.append(lbl)
            step_row.addWidget(lbl)
            if idx < 4:
                arr = QtWidgets.QLabel("→")
                arr.setStyleSheet("font-weight: bold;")
                step_row.addWidget(arr)
        ch_lay.addLayout(step_row)
        center_col.addWidget(chain_card)

        assets_card = QtWidgets.QFrame()
        assets_card.setObjectName("Card")
        a_lay = QtWidgets.QVBoxLayout(assets_card)
        a_lay.addWidget(QtWidgets.QLabel("<b>Correlated Incidents &amp; Affected Assets</b>"))
        self.incidents_table = QtWidgets.QTableWidget()
        self.incidents_table.setSelectionBehavior(
            QtWidgets.QAbstractItemView.SelectionBehavior.SelectRows
        )
        self.incidents_table.itemSelectionChanged.connect(self._on_incident_selected)
        a_lay.addWidget(self.incidents_table, 1)
        center_col.addWidget(assets_card, 2)

        soc_card = QtWidgets.QFrame()
        soc_card.setObjectName("Card")
        s_lay = QtWidgets.QVBoxLayout(soc_card)
        s_head = QtWidgets.QHBoxLayout()
        s_head.addWidget(QtWidgets.QLabel("<b>SOC Communication &amp; Investigation Notes</b>"))
        s_head.addStretch()
        self.note_input = QtWidgets.QLineEdit()
        self.note_input.setPlaceholderText("Add analyst note...")
        add_note_btn = QtWidgets.QPushButton("Add Note")
        add_note_btn.clicked.connect(self._add_note)
        s_head.addWidget(self.note_input, 1)
        s_head.addWidget(add_note_btn)
        s_lay.addLayout(s_head)
        self.soc_notes_box = QtWidgets.QTextEdit()
        self.soc_notes_box.setReadOnly(True)
        self.soc_notes_box.setMaximumHeight(120)
        s_lay.addWidget(self.soc_notes_box)
        center_col.addWidget(soc_card, 1)

        cols.addLayout(center_col, 1)

        # Right column: Response Playbook
        right_card = QtWidgets.QFrame()
        right_card.setObjectName("Card")
        right_card.setFixedWidth(260)
        r_lay = QtWidgets.QVBoxLayout(right_card)
        r_lay.addWidget(QtWidgets.QLabel("<b>Response Playbook</b>"))
        self.playbook_list = QtWidgets.QListWidget()
        self.playbook_list.addItems(
            [
                "1. Verify Ed25519 event signatures",
                "2. Inspect affected endpoints & processes",
                "3. Correlate source IP across logs",
                "4. Mark Contained or Escalate",
                "5. Export signed forensic bundle",
            ]
        )
        r_lay.addWidget(self.playbook_list, 1)

        contain_btn = QtWidgets.QPushButton("Execute Containment")
        contain_btn.setObjectName("DangerBtn")
        contain_btn.clicked.connect(lambda: self._update_selected("contained"))
        inv_btn = QtWidgets.QPushButton("Mark Investigating")
        inv_btn.clicked.connect(lambda: self._update_selected("investigating"))
        res_btn = QtWidgets.QPushButton("Resolve Incident")
        res_btn.setObjectName("SuccessBtn")
        res_btn.clicked.connect(lambda: self._update_selected("resolved"))
        close_btn = QtWidgets.QPushButton("Close Case")
        close_btn.setObjectName("SecondaryBtn")
        close_btn.clicked.connect(lambda: self._update_selected("closed"))

        r_lay.addWidget(contain_btn)
        r_lay.addWidget(inv_btn)
        r_lay.addWidget(res_btn)
        r_lay.addWidget(close_btn)
        cols.addWidget(right_card)

        root.addLayout(cols, 1)

    def apply_theme(self, theme: ThemePalette) -> None:
        self._theme = theme

    def _add_note(self) -> None:
        txt = self.note_input.text().strip()
        if not txt:
            QtWidgets.QMessageBox.information(self, "Empty Note", "Please type a note before clicking Add Note.")
            return
        if self._selected_incident_id and self._on_add_note is not None:
            self._on_add_note(self._selected_incident_id, txt)
            self._refresh_notes(self._selected_incident_id)
            if self._on_notify:
                self._on_notify("Saved note to incident case.")
        else:
            QtWidgets.QMessageBox.information(
                self, "Select an Incident", "Select an incident row first so your note can be saved to that case."
            )
        self.note_input.clear()

    def _refresh_notes(self, incident_id: str) -> None:
        if self._on_fetch_notes is None:
            return
        notes = self._on_fetch_notes(incident_id)
        if notes:
            self.soc_notes_box.setPlainText(
                "\n".join(f"[{n['created_at'][:19]}] {n['author']}: {n['note']}" for n in notes)
            )
        else:
            self.soc_notes_box.setPlainText("No saved investigation notes for this incident yet.")

    def _update_selected(self, new_status: str) -> None:
        row = self.incidents_table.currentRow()
        if row < 0 and len(self._incidents) == 1:
            row = 0
        if 0 <= row < len(self._incidents):
            inc_id = self._incidents[row]["incident_id"]
            self._on_update_incident(inc_id, new_status)
            if self._on_notify:
                self._on_notify(f"Incident {inc_id[:8]} updated to '{new_status}'.")
        else:
            QtWidgets.QMessageBox.information(
                self, "Select an Incident", "Please select an incident row from the table first."
            )

    def _on_incident_selected(self) -> None:
        row = self.incidents_table.currentRow()
        if 0 <= row < len(self._incidents):
            self._highlight_incident(self._incidents[row])

    def _highlight_incident(self, inc: dict[str, Any]) -> None:
        self._selected_incident_id = inc["incident_id"]
        self._refresh_notes(inc["incident_id"])
        sev = inc.get("severity", "medium").upper()
        st = inc.get("status", "open").upper()
        is_active = inc.get("status") in {"open", "investigating"}
        bg = "#991b1b" if is_active and sev in {"HIGH", "CRITICAL"} else ("#92400e" if is_active else "#065f46")
        self.banner_frame.setStyleSheet(f"background: {bg}; border-radius: 10px; padding: 8px;")
        self.banner_title.setText(f"{sev} INCIDENT {st} - {inc['title']}")
        self.banner_meta.setText(
            f"Incident ID: {inc['incident_id'][:12]} | Key: {inc['correlation_key']} | "
            f"Affected Devices: {len(inc['affected_devices'])} | Alerts: {len(inc['alert_ids'])}"
        )

        linked = [a for a in self._alerts if a["alert_id"] in set(inc.get("alert_ids", []))]
        rules_text = " ".join(a.get("rule_or_model", "") + " " + a.get("title", "") for a in linked).lower()
        active_stages = [
            "scan" in rules_text or "recon" in rules_text or "rogue" in rules_text,
            "brute" in rules_text or "login" in rules_text,
            "process" in rules_text or "fim" in rules_text or "file" in rules_text,
            "evil" in rules_text or "deauth" in rules_text or "arp" in rules_text or "stat" in rules_text,
        ]
        if not any(active_stages) and linked:
            active_stages[0] = True
        for lbl, active in zip(self._stage_labels, active_stages):
            if active:
                lbl.setStyleSheet("padding: 8px 10px; border-radius: 8px; background: #92400e; color: #fde68a; font-weight: 800; border: 1px solid #f59e0b;")
            else:
                lbl.setStyleSheet("padding: 8px 10px; border-radius: 8px; background: #1e293b; color: #94a3b8; font-weight: 600;")

    def update_data(self, incidents: list[dict[str, Any]], alerts: list[dict[str, Any]]) -> None:
        self._incidents = incidents
        self._alerts = alerts

        self.activity_list.clear()
        for a in alerts[:25]:
            self.activity_list.addItem(
                f"[{a['severity'].upper()}] {a['title']}\nAgent: {a['agent_id']} • {a['detection_layer']}"
            )

        populate_table(
            self.incidents_table,
            ["Incident ID", "Severity", "Status", "Correlation Key", "Affected Devices", "Alerts", "Summary"],
            [
                [
                    inc["incident_id"][:8],
                    inc["severity"].upper(),
                    inc["status"],
                    inc["correlation_key"],
                    ", ".join(inc["affected_devices"]),
                    len(inc["alert_ids"]),
                    inc["summary"],
                ]
                for inc in incidents
            ],
        )

        if incidents:
            self._highlight_incident(incidents[0])
        else:
            self.banner_frame.setStyleSheet("background: #065f46; border-radius: 10px; padding: 8px;")
            self.banner_title.setText("NO ACTIVE INCIDENTS")
            self.banner_meta.setText("All systems monitored normally.")
        self.soc_notes_box.setPlainText("\n".join(self._soc_notes))
