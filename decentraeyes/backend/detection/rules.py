"""Layer 1: Readable, stateful & stateless detection rules."""

from __future__ import annotations

from collections import defaultdict, deque
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone

from decentraeyes.common.schemas import Severity, TelemetryEvent

SUSPICIOUS_PROC_MARKERS = (
    "hydra",
    "nmap",
    "masscan",
    "mimikatz",
    "xmrig",
    "nc -e",
    "ncat -e",
    "bash -i",
    "powershell -enc",
    "ettercap",
    "arpspoof",
    "aireplay-ng",
    "mdk4",
)

WEAK_ENCRYPTION_TYPES = {"OPEN", "NONE", "WEP", "WPA-TKIP", "TKIP"}
SUSPICIOUS_C2_PORTS = {4444, 1337, 31337, 5555, 6667, 9001}


@dataclass(slots=True)
class RuleDefinition:
    rule_id: str
    name: str
    description: str
    default_severity: Severity
    enabled: bool = True
    threshold: int | None = None


@dataclass(slots=True)
class DetectionFinding:
    title: str
    description: str
    explanation: str
    severity: Severity
    detection_layer: str
    rule_or_model: str
    confidence: float = 1.0
    source_ip: str | None = None


class RuleDetector:
    """Evaluates incoming verified telemetry against transparent security rules."""

    def __init__(
        self,
        failed_login_threshold: int = 5,
        failed_login_window_sec: int = 120,
        port_scan_threshold: int = 15,
        deauth_flood_threshold: int = 20,
    ) -> None:
        self.failed_login_threshold = failed_login_threshold
        self.failed_login_window_sec = failed_login_window_sec
        self.port_scan_threshold = port_scan_threshold
        self.deauth_flood_threshold = deauth_flood_threshold

        self._failed_logins: dict[tuple[str, str], deque[datetime]] = defaultdict(deque)
        self._port_touches: dict[tuple[str, str], deque[tuple[datetime, int]]] = defaultdict(
            deque
        )

        self.rules: dict[str, RuleDefinition] = {
            "R001_BRUTE_FORCE_LOGIN": RuleDefinition(
                "R001_BRUTE_FORCE_LOGIN",
                "Repeated Failed Logins",
                "Detects multiple failed login attempts from one source within a short window.",
                Severity.HIGH,
            ),
            "R002_SUSPICIOUS_PROCESS": RuleDefinition(
                "R002_SUSPICIOUS_PROCESS",
                "Suspicious Process or Command",
                "Detects known offensive tooling or suspicious reverse-shell command lines.",
                Severity.HIGH,
            ),
            "R003_FIM_CHANGE": RuleDefinition(
                "R003_FIM_CHANGE",
                "Critical File Integrity Change",
                "Detects unexpected modification, creation, or deletion of monitored files.",
                Severity.HIGH,
            ),
            "R004_PORT_SCAN": RuleDefinition(
                "R004_PORT_SCAN",
                "Network Port Scan",
                "Detects scanning across many destination ports from a single source IP.",
                Severity.HIGH,
            ),
            "R005_ARP_SPOOF": RuleDefinition(
                "R005_ARP_SPOOF",
                "ARP Spoofing / MAC Conflict",
                "Detects conflicting IP-to-MAC mappings indicative of ARP cache poisoning.",
                Severity.CRITICAL,
            ),
            "R006_ROGUE_AP": RuleDefinition(
                "R006_ROGUE_AP",
                "Rogue Wi-Fi Access Point",
                "Detects an access point whose BSSID is absent from the approved list.",
                Severity.HIGH,
            ),
            "R007_EVIL_TWIN_AP": RuleDefinition(
                "R007_EVIL_TWIN_AP",
                "Possible Evil Twin Access Point",
                "Detects an approved SSID broadcast from an unapproved BSSID or downgraded security.",
                Severity.CRITICAL,
            ),
            "R008_DEAUTH_FLOOD": RuleDefinition(
                "R008_DEAUTH_FLOOD",
                "Wi-Fi Deauthentication Flood",
                "Detects an excessive burst of 802.11 deauthentication/disassociation frames.",
                Severity.HIGH,
            ),
            "R009_WEAK_WIFI_ENCRYPTION": RuleDefinition(
                "R009_WEAK_WIFI_ENCRYPTION",
                "Weak Wireless Encryption",
                "Detects Open, WEP, or TKIP Wi-Fi networks that expose wireless traffic.",
                Severity.MEDIUM,
            ),
            "R010_OUTBOUND_C2_BEACON": RuleDefinition(
                "R010_OUTBOUND_C2_BEACON",
                "Direct C2 / Backdoor Connection",
                "Detects outbound network connections to known reverse-shell or C2 backdoor ports.",
                Severity.CRITICAL,
            ),
            "R011_DNS_TUNNELING": RuleDefinition(
                "R011_DNS_TUNNELING",
                "Suspicious DNS Exfiltration / Tunneling",
                "Detects abnormally long encoded DNS subdomain queries indicative of data exfiltration.",
                Severity.HIGH,
            ),
        }

    def list_rules(self) -> list[dict[str, object]]:
        thresholds = {
            "R001_BRUTE_FORCE_LOGIN": self.failed_login_threshold,
            "R004_PORT_SCAN": self.port_scan_threshold,
            "R008_DEAUTH_FLOOD": self.deauth_flood_threshold,
        }
        return [
            {
                "rule_id": r.rule_id,
                "name": r.name,
                "description": r.description,
                "severity": r.default_severity.value,
                "enabled": r.enabled,
                "threshold": thresholds.get(r.rule_id, r.threshold),
            }
            for r in self.rules.values()
        ]

    def set_rule_enabled(self, rule_id: str, enabled: bool) -> bool:
        if rule_id not in self.rules:
            return False
        self.rules[rule_id].enabled = enabled
        return True

    def configure_rule(
        self, rule_id: str, enabled: bool | None = None, threshold: int | None = None
    ) -> bool:
        if rule_id not in self.rules:
            return False
        if enabled is not None:
            self.rules[rule_id].enabled = enabled
        if threshold is not None:
            self.rules[rule_id].threshold = threshold
            if rule_id == "R001_BRUTE_FORCE_LOGIN":
                self.failed_login_threshold = threshold
            elif rule_id == "R004_PORT_SCAN":
                self.port_scan_threshold = threshold
            elif rule_id == "R008_DEAUTH_FLOOD":
                self.deauth_flood_threshold = threshold
        return True

    def _is_enabled(self, rule_id: str) -> bool:
        rule = self.rules.get(rule_id)
        return bool(rule and rule.enabled)

    def evaluate(
        self,
        event: TelemetryEvent,
        approved_aps: list[dict[str, str]] | None = None,
    ) -> list[DetectionFinding]:
        """Evaluate a telemetry event against all enabled rules."""
        findings: list[DetectionFinding] = []
        ts = event.timestamp
        if ts.tzinfo is None:
            ts = ts.replace(tzinfo=timezone.utc)
        payload = event.payload
        src_ip = event.source_ip or payload.get("source_ip")

        # R001: Brute-force login detection
        if event.event_type == "auth_login_failed" and self._is_enabled("R001_BRUTE_FORCE_LOGIN"):
            key = (event.device_id, str(src_ip or "local"))
            bucket = self._failed_logins[key]
            bucket.append(ts)
            cutoff = ts - timedelta(seconds=self.failed_login_window_sec)
            while bucket and bucket[0] < cutoff:
                bucket.popleft()
            if len(bucket) >= self.failed_login_threshold:
                findings.append(
                    DetectionFinding(
                        title=f"Brute-force login attempts on {event.device_id}",
                        description=(
                            f"{len(bucket)} failed login attempts within "
                            f"{self.failed_login_window_sec}s from {src_ip or 'local'}."
                        ),
                        explanation=(
                            f"Rule R001_BRUTE_FORCE_LOGIN triggered: observed {len(bucket)} "
                            f"failed logins (>= threshold {self.failed_login_threshold}) targeting "
                            f"user '{event.username or payload.get('username', 'unknown')}' from {src_ip or 'local'}."
                        ),
                        severity=Severity.HIGH,
                        detection_layer="rule",
                        rule_or_model="R001_BRUTE_FORCE_LOGIN",
                        confidence=0.95,
                        source_ip=src_ip,
                    )
                )

        # R002: Suspicious process creation
        if event.event_type == "process_created" and self._is_enabled("R002_SUSPICIOUS_PROCESS"):
            proc_name = str(payload.get("name", "")).lower()
            cmdline = str(payload.get("cmdline", "")).lower()
            combined = f"{proc_name} {cmdline}"
            matched = [m for m in SUSPICIOUS_PROC_MARKERS if m in combined]
            if matched or payload.get("suspicious", False):
                findings.append(
                    DetectionFinding(
                        title=f"Suspicious process detected on {event.device_id}",
                        description=f"Process '{payload.get('name', 'unknown')}' flagged by signature rule.",
                        explanation=(
                            f"Rule R002_SUSPICIOUS_PROCESS triggered: command '{cmdline[:160]}' "
                            f"matched markers {matched or ['sensor_flag']}."
                        ),
                        severity=Severity.HIGH,
                        detection_layer="rule",
                        rule_or_model="R002_SUSPICIOUS_PROCESS",
                        confidence=0.92,
                        source_ip=src_ip,
                    )
                )

        # R003: File Integrity Monitoring
        if event.event_type == "file_integrity_change" and self._is_enabled("R003_FIM_CHANGE"):
            file_path = payload.get("path", "unknown")
            change_type = payload.get("change_type", "modified")
            if payload.get("authorized", False) is False:
                findings.append(
                    DetectionFinding(
                        title=f"Unauthorized file {change_type} on {event.device_id}",
                        description=f"Monitored path '{file_path}' changed ({change_type}).",
                        explanation=(
                            f"Rule R003_FIM_CHANGE triggered: SHA-256 hash changed for '{file_path}' "
                            f"(old={payload.get('old_hash', 'n/a')}, new={payload.get('new_hash', 'n/a')})."
                        ),
                        severity=Severity.HIGH,
                        detection_layer="rule",
                        rule_or_model="R003_FIM_CHANGE",
                        confidence=0.98,
                        source_ip=src_ip,
                    )
                )

        # R004: Port Scan
        if event.event_type in {"net_port_scan", "net_flow_summary"} and self._is_enabled("R004_PORT_SCAN"):
            unique_ports = int(payload.get("unique_dst_ports", 0) or 0)
            dst_port = payload.get("dst_port")
            if src_ip and dst_port is not None:
                pkey = (event.device_id, str(src_ip))
                pbucket = self._port_touches[pkey]
                pbucket.append((ts, int(dst_port)))
                pcutoff = ts - timedelta(seconds=60)
                while pbucket and pbucket[0][0] < pcutoff:
                    pbucket.popleft()
                unique_ports = max(unique_ports, len({p for _, p in pbucket}))
            if event.event_type == "net_port_scan" or unique_ports >= self.port_scan_threshold:
                findings.append(
                    DetectionFinding(
                        title=f"Port scan detected from {src_ip or 'unknown'}",
                        description=f"Source touched {unique_ports} distinct destination ports.",
                        explanation=(
                            f"Rule R004_PORT_SCAN triggered: source IP {src_ip} probed "
                            f"{unique_ports} unique ports (>= threshold {self.port_scan_threshold})."
                        ),
                        severity=Severity.HIGH,
                        detection_layer="rule",
                        rule_or_model="R004_PORT_SCAN",
                        confidence=0.94,
                        source_ip=src_ip,
                    )
                )

        # R010: Direct C2 / Backdoor Outbound Port
        dst_port_val = payload.get("dst_port") or payload.get("remote_port")
        if (
            dst_port_val is not None
            and int(dst_port_val) in SUSPICIOUS_C2_PORTS
            and self._is_enabled("R010_OUTBOUND_C2_BEACON")
        ):
            findings.append(
                DetectionFinding(
                    title=f"Direct C2/backdoor port connection ({dst_port_val}) on {event.device_id}",
                    description=f"Traffic observed to known backdoor port {dst_port_val} ({event.destination_ip or src_ip or 'remote'}).",
                    explanation=(
                        f"Rule R010_OUTBOUND_C2_BEACON triggered: port {dst_port_val} is in known C2/reverse-shell port list."
                    ),
                    severity=Severity.CRITICAL,
                    detection_layer="rule",
                    rule_or_model="R010_OUTBOUND_C2_BEACON",
                    confidence=0.96,
                    source_ip=event.destination_ip or src_ip,
                )
            )

        # R011: DNS Exfiltration / Tunneling
        dns_q = str(payload.get("dns_query", "") or "")
        if dns_q and len(dns_q) >= 65 and self._is_enabled("R011_DNS_TUNNELING"):
            findings.append(
                DetectionFinding(
                    title=f"Suspicious long DNS query on {event.device_id}",
                    description=f"Oversized DNS query ({len(dns_q)} chars) indicative of tunneling/exfiltration.",
                    explanation=(
                        f"Rule R011_DNS_TUNNELING triggered: query '{dns_q[:80]}...' exceeds 65-character threshold."
                    ),
                    severity=Severity.HIGH,
                    detection_layer="rule",
                    rule_or_model="R011_DNS_TUNNELING",
                    confidence=0.91,
                    source_ip=src_ip,
                )
            )

        # R005: ARP Spoofing
        if event.event_type == "net_arp_spoof" and self._is_enabled("R005_ARP_SPOOF"):
            findings.append(
                DetectionFinding(
                    title=f"ARP spoofing detected for {payload.get('target_ip', src_ip or 'LAN')}",
                    description=(
                        f"Conflicting MAC addresses observed: {payload.get('old_mac')} vs {payload.get('new_mac')}."
                    ),
                    explanation=(
                        f"Rule R005_ARP_SPOOF triggered: IP {payload.get('target_ip', src_ip)} "
                        f"changed MAC binding from {payload.get('old_mac')} to {payload.get('new_mac')}."
                    ),
                    severity=Severity.CRITICAL,
                    detection_layer="rule",
                    rule_or_model="R005_ARP_SPOOF",
                    confidence=0.97,
                    source_ip=src_ip or payload.get("target_ip"),
                )
            )

        # Wireless rules (R006, R007, R008, R009)
        if event.event_type.startswith("wifi_"):
            bssid = (event.bssid or payload.get("bssid") or "").upper()
            ssid = event.ssid or payload.get("ssid") or ""
            enc = str(payload.get("encryption", "")).upper()
            approved = approved_aps or []
            approved_bssids = {ap["bssid"].upper() for ap in approved}
            approved_by_ssid = {ap["ssid"]: ap for ap in approved}

            is_evil_twin = event.event_type == "wifi_evil_twin" or (
                bool(ssid)
                and ssid in approved_by_ssid
                and bool(bssid)
                and bssid != approved_by_ssid[ssid]["bssid"].upper()
            )
            if is_evil_twin and self._is_enabled("R007_EVIL_TWIN_AP"):
                findings.append(
                    DetectionFinding(
                        title=f"Possible Evil Twin AP for SSID '{ssid}'",
                        description=f"SSID '{ssid}' seen from unapproved BSSID {bssid}.",
                        explanation=(
                            f"Rule R007_EVIL_TWIN_AP triggered: approved SSID '{ssid}' is registered "
                            f"to {approved_by_ssid.get(ssid, {}).get('bssid', 'known BSSID')}, "
                            f"but beacon observed from {bssid} (encryption={enc or 'unknown'})."
                        ),
                        severity=Severity.CRITICAL,
                        detection_layer="rule",
                        rule_or_model="R007_EVIL_TWIN_AP",
                        confidence=0.96,
                    )
                )
            elif (
                event.event_type == "wifi_rogue_ap"
                or (
                    event.event_type == "wifi_ap_observed"
                    and approved
                    and bssid
                    and bssid not in approved_bssids
                )
            ) and self._is_enabled("R006_ROGUE_AP"):
                findings.append(
                    DetectionFinding(
                        title=f"Rogue Wi-Fi Access Point '{ssid or bssid}'",
                        description=f"Unapproved BSSID {bssid} detected in monitored airspace.",
                        explanation=(
                            f"Rule R006_ROGUE_AP triggered: BSSID {bssid} (SSID='{ssid}') "
                            f"is not in the administrator's approved AP list."
                        ),
                        severity=Severity.HIGH,
                        detection_layer="rule",
                        rule_or_model="R006_ROGUE_AP",
                        confidence=0.93,
                    )
                )

            deauth_count = int(payload.get("deauth_count", 0) or 0)
            if (
                event.event_type == "wifi_deauth_flood"
                or deauth_count >= self.deauth_flood_threshold
            ) and self._is_enabled("R008_DEAUTH_FLOOD"):
                findings.append(
                    DetectionFinding(
                        title=f"Wi-Fi Deauthentication Flood on {bssid or ssid or 'wireless'}",
                        description=f"Burst of {deauth_count} deauthentication frames observed.",
                        explanation=(
                            f"Rule R008_DEAUTH_FLOOD triggered: {deauth_count} deauth frames "
                            f"(>= threshold {self.deauth_flood_threshold}) targeting BSSID {bssid or 'unknown'}."
                        ),
                        severity=Severity.HIGH,
                        detection_layer="rule",
                        rule_or_model="R008_DEAUTH_FLOOD",
                        confidence=0.95,
                    )
                )

            if (
                event.event_type == "wifi_weak_encryption" or enc in WEAK_ENCRYPTION_TYPES
            ) and self._is_enabled("R009_WEAK_WIFI_ENCRYPTION"):
                findings.append(
                    DetectionFinding(
                        title=f"Weak Wi-Fi encryption ({enc or 'OPEN'}) on '{ssid or bssid}'",
                        description=f"Access point {bssid} advertises weak or open security ({enc}).",
                        explanation=(
                            f"Rule R009_WEAK_WIFI_ENCRYPTION triggered: encryption '{enc}' is "
                            "vulnerable to eavesdropping or credential interception."
                        ),
                        severity=Severity.MEDIUM,
                        detection_layer="rule",
                        rule_or_model="R009_WEAK_WIFI_ENCRYPTION",
                        confidence=0.90,
                    )
                )

        return findings
