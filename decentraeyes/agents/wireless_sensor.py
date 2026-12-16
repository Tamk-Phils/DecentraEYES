"""Dedicated Linux wireless security sensor (Kismet + 802.11 frame inspection)."""

from __future__ import annotations

import argparse
import os
import subprocess
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import httpx

from decentraeyes.agents.base import BaseAgent
from decentraeyes.backend.detection.rules import WEAK_ENCRYPTION_TYPES
from decentraeyes.common.config import get_settings
from decentraeyes.common.schemas import AgentType, Severity, TelemetryEvent


@dataclass(slots=True)
class ObservedAccessPoint:
    ssid: str
    bssid: str
    encryption: str
    channel: int = 1
    signal_dbm: int = -50
    deauth_count: int = 0


def check_monitor_mode_support(interface: str) -> dict[str, Any]:
    """Check whether a Linux wireless interface reports monitor-mode capability via `iw`."""
    try:
        proc = subprocess.run(
            ["iw", "dev", interface, "info"],
            capture_output=True,
            text=True,
            timeout=5,
            check=False,
        )
        out = proc.stdout + proc.stderr
        return {
            "interface": interface,
            "available": proc.returncode == 0,
            "is_monitor": "type monitor" in out.lower(),
            "raw": out.strip(),
        }
    except OSError as exc:
        return {"interface": interface, "available": False, "is_monitor": False, "raw": str(exc)}


class WirelessSensor(BaseAgent):
    """Monitors 802.11 Wi-Fi via Kismet REST API and emits signed wireless telemetry."""

    def __init__(
        self,
        agent_id: str,
        backend_url: str,
        private_key_path: Path | str,
        queue_db_path: Path | str,
        kismet_url: str = "http://127.0.0.1:2501",
        kismet_user: str = "",
        kismet_password: str = "",
        approved_aps: list[dict[str, str]] | None = None,
        deauth_threshold: int = 20,
        **kwargs: Any,
    ) -> None:
        super().__init__(
            agent_id=agent_id,
            agent_type=AgentType.WIRELESS_SENSOR,
            backend_url=backend_url,
            private_key_path=private_key_path,
            queue_db_path=queue_db_path,
            **kwargs,
        )
        self.kismet_url = kismet_url.rstrip("/")
        self.kismet_auth = (kismet_user, kismet_password) if kismet_user else None
        self.approved_aps = approved_aps or []
        self.deauth_threshold = deauth_threshold

    def parse_kismet_devices(self, kismet_devices: list[dict[str, Any]]) -> list[ObservedAccessPoint]:
        """Convert Kismet `/devices/views/phydot11_accesspoints/devices.json` items into ObservedAccessPoint."""
        aps: list[ObservedAccessPoint] = []
        for dev in kismet_devices:
            bssid = str(dev.get("kismet.device.base.macaddr", dev.get("bssid", ""))).upper()
            if not bssid:
                continue
            dot11 = dev.get("dot11.device", {}) or {}
            ssid_map = dot11.get("dot11.device.last_beaconed_ssid_record", {}) or {}
            ssid = str(
                ssid_map.get("dot11.advertisedssid.ssid")
                or dev.get("kismet.device.base.name")
                or dev.get("ssid")
                or ""
            )
            enc = str(
                ssid_map.get("dot11.advertisedssid.crypt_set")
                or dev.get("kismet.device.base.crypt")
                or dev.get("encryption")
                or "WPA2-PSK"
            ).upper()
            channel = int(dev.get("kismet.device.base.channel", dev.get("channel", 1)) or 1)
            sig = int(
                dev.get("kismet.device.base.signal", {}).get("kismet.common.signal.last_signal", -50)
                if isinstance(dev.get("kismet.device.base.signal"), dict)
                else dev.get("signal_dbm", -50)
            )
            deauth = int(dev.get("deauth_count", dot11.get("dot11.device.num_deauths", 0)) or 0)
            aps.append(
                ObservedAccessPoint(
                    ssid=ssid,
                    bssid=bssid,
                    encryption=enc,
                    channel=channel,
                    signal_dbm=sig,
                    deauth_count=deauth,
                )
            )
        return aps

    def fetch_kismet_devices(self) -> list[ObservedAccessPoint]:
        """Fetch live access-point observations from local Kismet REST server."""
        try:
            resp = httpx.get(
                f"{self.kismet_url}/devices/views/phydot11_accesspoints/devices.json",
                auth=self.kismet_auth,
                timeout=5.0,
            )
            resp.raise_for_status()
            data = resp.json()
            if isinstance(data, list):
                return self.parse_kismet_devices(data)
        except httpx.HTTPError:
            return []
        return []

    def evaluate_observations(self, observations: list[ObservedAccessPoint]) -> list[TelemetryEvent]:
        """Classify observed Wi-Fi APs against approved list and deauth thresholds."""
        approved_bssids = {ap["bssid"].upper() for ap in self.approved_aps}
        approved_by_ssid = {ap["ssid"]: ap["bssid"].upper() for ap in self.approved_aps}
        events: list[TelemetryEvent] = []

        for ap in observations:
            bssid = ap.bssid.upper()
            payload = {
                "ssid": ap.ssid,
                "bssid": bssid,
                "encryption": ap.encryption,
                "channel": ap.channel,
                "signal_dbm": ap.signal_dbm,
                "deauth_count": ap.deauth_count,
            }

            if ap.deauth_count >= self.deauth_threshold:
                events.append(
                    self.build_event(
                        event_type="wifi_deauth_flood",
                        severity_hint=Severity.HIGH,
                        bssid=bssid,
                        ssid=ap.ssid,
                        payload=payload,
                    )
                )

            if ap.ssid and ap.ssid in approved_by_ssid and bssid != approved_by_ssid[ap.ssid]:
                events.append(
                    self.build_event(
                        event_type="wifi_evil_twin",
                        severity_hint=Severity.CRITICAL,
                        bssid=bssid,
                        ssid=ap.ssid,
                        payload=payload,
                    )
                )
            elif self.approved_aps and bssid not in approved_bssids:
                events.append(
                    self.build_event(
                        event_type="wifi_rogue_ap",
                        severity_hint=Severity.HIGH,
                        bssid=bssid,
                        ssid=ap.ssid,
                        payload=payload,
                    )
                )
            elif ap.encryption.upper() in WEAK_ENCRYPTION_TYPES:
                events.append(
                    self.build_event(
                        event_type="wifi_weak_encryption",
                        severity_hint=Severity.MEDIUM,
                        bssid=bssid,
                        ssid=ap.ssid,
                        payload=payload,
                    )
                )
            else:
                events.append(
                    self.build_event(
                        event_type="wifi_ap_observed",
                        severity_hint=Severity.LOW,
                        bssid=bssid,
                        ssid=ap.ssid,
                        payload=payload,
                    )
                )

        return events

    def run_once(self) -> int:
        obs = self.fetch_kismet_devices()
        events = self.evaluate_observations(obs)
        sent = 0
        for ev in events:
            ok, _ = self.send_or_queue(ev)
            if ok:
                sent += 1
        return sent


def main() -> None:
    parser = argparse.ArgumentParser(description="DecentraEYES Wireless Security Sensor")
    parser.add_argument("--agent-id", default=os.getenv("DECENTRAEYES_AGENT_ID", "wifi-sensor-1"))
    parser.add_argument("--interval", type=float, default=10.0)
    parser.add_argument("--check-interface", action="store_true")
    parser.add_argument("--once", action="store_true")
    parser.add_argument("--enroll-token", default=os.getenv("DECENTRAEYES_ENROLLMENT_TOKEN", ""))
    args = parser.parse_args()

    cfg = get_settings()
    if args.check_interface:
        print(check_monitor_mode_support(cfg.wifi_interface))
        return

    key_path = Path(os.getenv("DECENTRAEYES_AGENT_PRIVATE_KEY_PATH", f"./keys/{args.agent_id}.pem"))
    sensor = WirelessSensor(
        agent_id=args.agent_id,
        backend_url=cfg.backend_url,
        private_key_path=key_path,
        queue_db_path=cfg.agent_queue_db,
        kismet_url=cfg.kismet_url,
        kismet_user=cfg.kismet_user,
        kismet_password=cfg.kismet_password,
    )
    if args.enroll_token:
        sensor.register(enrollment_token=args.enroll_token)

    try:
        while True:
            sensor.run_once()
            if args.once:
                break
            time.sleep(args.interval)
    finally:
        sensor.close()


if __name__ == "__main__":
    main()
