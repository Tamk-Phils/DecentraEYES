"""Active Intrusion Prevention System (IPS): firewall blocking, process/host containment & rollback."""

from __future__ import annotations

import ipaddress
import shutil
import subprocess
import sys
from datetime import datetime, timezone
from typing import Any
from uuid import uuid4

from sqlalchemy.orm import Session

from decentraeyes.agents.local_discovery import _get_default_gateways
from decentraeyes.backend.database import CommandRow, DeviceRow, PreventionActionRow, TrustedBaselineRow


class IPSManager:
    """Executes safe, auditable intrusion prevention actions with allowlist protection."""

    VALID_POLICIES = {"monitor_only", "balanced_auto_prevent", "strict_auto_prevent"}
    HIGH_CONFIDENCE_AUTO_RULES = {
        "R001_BRUTE_FORCE_LOGIN",
        "R004_PORT_SCAN",
        "R005_ARP_SPOOF",
        "R010_OUTBOUND_C2_BEACON",
    }

    def __init__(self, policy: str = "balanced_auto_prevent") -> None:
        self.policy = policy if policy in self.VALID_POLICIES else "balanced_auto_prevent"

    @staticmethod
    def is_protected_ip(ip_str: str | None, db: Session | None = None) -> tuple[bool, str]:
        if not ip_str:
            return True, "No IP specified"
        try:
            addr = ipaddress.ip_address(ip_str)
            if addr.is_loopback or addr.is_unspecified or addr.is_multicast:
                return True, f"Protected system address ({ip_str})"
        except ValueError:
            return True, f"Invalid IP format ({ip_str})"
        if ip_str in _get_default_gateways():
            return True, f"Protected local network gateway ({ip_str})"
        if db is not None:
            trusted = (
                db.query(TrustedBaselineRow)
                .filter(TrustedBaselineRow.scope == "ip", TrustedBaselineRow.pattern_key == ip_str)
                .first()
            )
            if trusted is not None:
                return True, f"Allowlisted trusted IP ({ip_str})"
        return False, ""

    @staticmethod
    def _apply_os_firewall_block(ip_str: str) -> tuple[str, str]:
        """Apply a drop rule via nft/iptables/netsh when privileged, otherwise report safe queue/dry-run."""
        if sys.platform == "win32":
            cmd = [
                "netsh",
                "advfirewall",
                "firewall",
                "add",
                "rule",
                f"name=DecentraEYES_Block_{ip_str}",
                "dir=in",
                "action=block",
                f"remoteip={ip_str}",
            ]
        elif shutil.which("nft"):
            cmd = ["nft", "add", "rule", "inet", "filter", "input", "ip", "saddr", ip_str, "drop"]
        elif shutil.which("iptables"):
            cmd = ["iptables", "-I", "INPUT", "-s", ip_str, "-j", "DROP"]
        else:
            return "simulated_dry_run", f"Recorded block for {ip_str} (no host firewall CLI in container)"

        try:
            proc = subprocess.run(cmd, capture_output=True, text=True, timeout=4, check=False)
            if proc.returncode == 0:
                return "active", f"Firewall drop rule installed for {ip_str}"
            return "simulated_dry_run", (
                f"IPS block logged & queued to endpoint agent (OS firewall requires root: {(proc.stderr or proc.stdout).strip()[:120]})"
            )
        except OSError as exc:
            return "simulated_dry_run", f"IPS block recorded (agent-enforced): {exc}"

    @staticmethod
    def _remove_os_firewall_block(ip_str: str) -> str:
        if sys.platform == "win32":
            cmd = ["netsh", "advfirewall", "firewall", "delete", "rule", f"name=DecentraEYES_Block_{ip_str}"]
        elif shutil.which("iptables"):
            cmd = ["iptables", "-D", "INPUT", "-s", ip_str, "-j", "DROP"]
        else:
            return f"Released IPS block record for {ip_str}"
        try:
            proc = subprocess.run(cmd, capture_output=True, text=True, timeout=4, check=False)
            if proc.returncode == 0:
                return f"Removed firewall rule for {ip_str}"
        except OSError:
            pass
        return f"Released IPS block record for {ip_str}"

    def block_ip(
        self,
        db: Session,
        ip_address: str,
        device_id: str,
        reason: str,
        executed_by: str,
        mode: str = "manual",
        alert_id: str | None = None,
        incident_id: str | None = None,
        agent_id: str | None = None,
    ) -> dict[str, Any]:
        protected, p_reason = self.is_protected_ip(ip_address, db)
        if protected:
            return {"blocked": False, "skipped_reason": p_reason}

        # Avoid duplicate active block for the same IP
        existing = (
            db.query(PreventionActionRow)
            .filter(
                PreventionActionRow.target_type == "ip",
                PreventionActionRow.target_value == ip_address,
                PreventionActionRow.status.in_(["active", "simulated_dry_run"]),
            )
            .first()
        )
        if existing is not None:
            return {
                "blocked": True,
                "already_active": True,
                "action_id": existing.action_id,
                "status": existing.status,
                "target_value": ip_address,
            }

        fw_status, fw_note = self._apply_os_firewall_block(ip_address)
        row = PreventionActionRow(
            action_id=str(uuid4()),
            alert_id=alert_id,
            incident_id=incident_id,
            device_id=device_id,
            agent_id=agent_id,
            target_type="ip",
            target_value=ip_address,
            action="block_ip",
            mode=mode,
            status=fw_status,
            reason=f"{reason} | {fw_note}",
            executed_by=executed_by,
        )
        db.add(row)

        # Also dispatch enforcement command to connected endpoint/network agent if present
        target_agent = agent_id or device_id
        if target_agent:
            db.add(
                CommandRow(
                    command_id=str(uuid4()),
                    agent_id=target_agent,
                    action="flag_device",
                    parameters_json=f'{{"block_ip": "{ip_address}", "reason": "ips_auto_block"}}',
                    issued_by=f"ips:{executed_by}",
                    status="queued",
                )
            )
        return {
            "blocked": True,
            "action_id": row.action_id,
            "status": row.status,
            "target_value": ip_address,
            "note": fw_note,
        }

    def unblock(self, db: Session, action_id: str, actor: str) -> dict[str, Any] | None:
        row = db.query(PreventionActionRow).filter(PreventionActionRow.action_id == action_id).first()
        if row is None:
            return None
        note = ""
        if row.target_type == "ip":
            note = self._remove_os_firewall_block(row.target_value)
        elif row.target_type == "host":
            dev = db.query(DeviceRow).filter(DeviceRow.device_id == row.target_value).first()
            if dev is not None and dev.status == "isolated":
                dev.status = "online"
            note = f"Host {row.target_value} removed from isolation"
        row.status = "rolled_back"
        row.released_at = datetime.now(timezone.utc)
        row.reason = f"{row.reason} | Released by {actor}: {note}"
        return {"action_id": row.action_id, "status": row.status, "target_value": row.target_value, "note": note}

    def evaluate_auto_prevention(
        self,
        db: Session,
        device_id: str,
        agent_id: str,
        alert_id: str,
        rule_or_model: str,
        severity: str,
        confidence: float,
        source_ip: str | None,
        incident_id: str | None = None,
    ) -> dict[str, Any] | None:
        """Automatically contain high-confidence attacks according to the configured IPS policy."""
        if self.policy == "monitor_only":
            return None
        if self.policy == "balanced_auto_prevent":
            qualifies = (
                rule_or_model in self.HIGH_CONFIDENCE_AUTO_RULES
                and severity in {"high", "critical"}
                and confidence >= 0.90
            )
        else:  # strict_auto_prevent
            qualifies = severity in {"high", "critical"} and confidence >= 0.85

        if not qualifies or not source_ip:
            return None

        return self.block_ip(
            db=db,
            ip_address=source_ip,
            device_id=device_id,
            agent_id=agent_id,
            alert_id=alert_id,
            incident_id=incident_id,
            mode="auto",
            reason=f"Auto-IPS triggered by {rule_or_model} (severity={severity}, conf={confidence:.2f})",
            executed_by="ips_auto_engine",
        )
