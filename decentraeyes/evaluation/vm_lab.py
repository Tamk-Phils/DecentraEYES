"""Multi-VM lab runner (Ubuntu VM + Windows VM + Network Probe + Wireless Sensor) for local testing."""

from __future__ import annotations

import threading
from pathlib import Path
from typing import Any

import httpx

from decentraeyes.agents.base import BaseAgent
from decentraeyes.common.schemas import AgentRegistrationRequest, AgentType, ApprovedAPCreate, Severity, TelemetryEvent


class VirtualMachineLab:
    """Runs realistic Ubuntu VM and Windows VM endpoint agents plus network/wireless sensors locally."""

    def __init__(self, base_url: str, admin_token: str, runtime_dir: Path) -> None:
        self.base_url = base_url.rstrip("/")
        self.admin_token = admin_token
        self.runtime_dir = runtime_dir
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        self.agents: list[BaseAgent] = []

    def _register_custom(
        self,
        agent: BaseAgent,
        hostname: str,
        os_name: str,
        ip_address: str,
    ) -> None:
        req = AgentRegistrationRequest(
            agent_id=agent.agent_id,
            hostname=hostname,
            os_name=os_name,
            agent_type=agent.agent_type,
            public_key_pem=agent.keypair.public_key_pem,
            ip_address=ip_address,
        )
        with httpx.Client(trust_env=False, timeout=5.0) as client:
            r = client.post(
                f"{self.base_url}/api/v1/agents/register",
                json=req.model_dump(mode="json"),
                headers={"Authorization": f"Bearer {self.admin_token}"},
            )
            r.raise_for_status()

    def start(self) -> None:
        keys_dir = self.runtime_dir / "vm_keys"
        q_dir = self.runtime_dir / "vm_queues"

        ubuntu_vm = BaseAgent(
            agent_id="ubuntu-vm-01",
            agent_type=AgentType.ENDPOINT_LINUX,
            backend_url=self.base_url,
            private_key_path=keys_dir / "ubuntu-vm-01.pem",
            queue_db_path=q_dir / "ubuntu-vm-01.db",
        )
        win_vm = BaseAgent(
            agent_id="win11-vm-01",
            agent_type=AgentType.ENDPOINT_WINDOWS,
            backend_url=self.base_url,
            private_key_path=keys_dir / "win11-vm-01.pem",
            queue_db_path=q_dir / "win11-vm-01.db",
        )
        net_probe = BaseAgent(
            agent_id="net-probe-vm",
            agent_type=AgentType.NETWORK_COLLECTOR,
            backend_url=self.base_url,
            private_key_path=keys_dir / "net-probe-vm.pem",
            queue_db_path=q_dir / "net-probe-vm.db",
        )
        wifi_sensor = BaseAgent(
            agent_id="wifi-sensor-vm",
            agent_type=AgentType.WIRELESS_SENSOR,
            backend_url=self.base_url,
            private_key_path=keys_dir / "wifi-sensor-vm.pem",
            queue_db_path=q_dir / "wifi-sensor-vm.db",
        )

        self._register_custom(ubuntu_vm, "ubuntu-vm-01", "Ubuntu 24.04.2 LTS", "10.14.95.135")
        self._register_custom(win_vm, "WIN11-LAB-01", "Windows 11 Pro (10.0.26200)", "10.14.94.25")
        self._register_custom(net_probe, "net-probe-gw", "Ubuntu 24.04 (Mirror Port)", "10.14.94.1")
        self._register_custom(wifi_sensor, "wifi-sensor-01", "Kali Linux (wlan0mon)", "10.14.94.5")
        self.agents = [ubuntu_vm, win_vm, net_probe, wifi_sensor]

        with httpx.Client(trust_env=False, timeout=5.0) as client:
            client.post(
                f"{self.base_url}/api/v1/wireless/approved-aps",
                json=ApprovedAPCreate(
                    ssid="DecentraLab-WiFi",
                    bssid="AA:BB:CC:11:22:33",
                    encryption="WPA2-PSK",
                    channel=6,
                ).model_dump(),
                headers={"Authorization": f"Bearer {self.admin_token}"},
            )

        self._seed_initial_vm_events(ubuntu_vm, win_vm, net_probe, wifi_sensor)

        def _loop() -> None:
            tick = 0
            while not self._stop.is_set():
                tick += 1
                try:
                    ubuntu_vm.send_or_queue(
                        ubuntu_vm.build_event(
                            "host_metrics",
                            payload={"cpu_percent": 22.0 + (tick % 9), "memory_percent": 44.0, "disk_percent": 31.0},
                        )
                    )
                    win_vm.send_or_queue(
                        win_vm.build_event(
                            "host_metrics",
                            payload={"cpu_percent": 28.0 + (tick % 11), "memory_percent": 52.0, "disk_percent": 48.0},
                        )
                    )
                    net_probe.send_or_queue(
                        net_probe.build_event(
                            "net_flow_summary",
                            source_ip="10.14.94.25",
                            destination_ip="10.14.95.135",
                            payload={
                                "bytes_total": 2400 + (tick % 5) * 350,
                                "packet_count": 20 + (tick % 7),
                                "unique_dst_ports": 2,
                                "duration_sec": 1.4,
                                "protocol": "TCP",
                            },
                        )
                    )
                except Exception:
                    pass
                self._stop.wait(6.0)

        self._thread = threading.Thread(target=_loop, daemon=True)
        self._thread.start()

    def _seed_initial_vm_events(
        self,
        ubuntu_vm: BaseAgent,
        win_vm: BaseAgent,
        net_probe: BaseAgent,
        wifi_sensor: BaseAgent,
    ) -> None:
        # Normal baselines
        ubuntu_vm.send_or_queue(
            ubuntu_vm.build_event("host_metrics", payload={"cpu_percent": 19.5, "memory_percent": 41.0, "disk_percent": 31.0})
        )
        win_vm.send_or_queue(
            win_vm.build_event("host_metrics", payload={"cpu_percent": 24.0, "memory_percent": 49.0, "disk_percent": 48.0})
        )
        wifi_sensor.send_or_queue(
            wifi_sensor.build_event(
                "wifi_ap_observed",
                ssid="DecentraLab-WiFi",
                bssid="AA:BB:CC:11:22:33",
                payload={"ssid": "DecentraLab-WiFi", "bssid": "AA:BB:CC:11:22:33", "encryption": "WPA2-PSK", "channel": 6, "deauth_count": 0},
            )
        )

        # Simulated coordinated incident across Windows VM, Ubuntu VM, Network, and Wi-Fi
        for _ in range(5):
            win_vm.send_or_queue(
                win_vm.build_event(
                    "auth_login_failed",
                    severity_hint=Severity.MEDIUM,
                    source_ip="192.168.56.99",
                    username="Administrator",
                    payload={"windows_event_id": 4625, "service": "windows_security"},
                )
            )
        ubuntu_vm.send_or_queue(
            ubuntu_vm.build_event(
                "file_integrity_change",
                severity_hint=Severity.HIGH,
                source_ip="192.168.56.99",
                payload={"path": "/etc/ssh/sshd_config", "change_type": "modified", "old_hash": "7c9e2a...", "new_hash": "9f11b4...", "authorized": False},
            )
        )
        net_probe.send_or_queue(
            net_probe.build_event(
                "net_port_scan",
                severity_hint=Severity.HIGH,
                source_ip="192.168.56.99",
                payload={"source_ip": "192.168.56.99", "unique_dst_ports": 52, "bytes_total": 16500, "packet_count": 210, "protocol": "TCP"},
            )
        )
        wifi_sensor.send_or_queue(
            wifi_sensor.build_event(
                "wifi_deauth_flood",
                severity_hint=Severity.HIGH,
                bssid="DE:AD:BE:EF:99:99",
                ssid="DecentraLab-WiFi",
                payload={"ssid": "DecentraLab-WiFi", "bssid": "DE:AD:BE:EF:99:99", "encryption": "OPEN", "channel": 6, "deauth_count": 64},
            )
        )

        # 1 forged event rejected by Ed25519 verification
        tampered = ubuntu_vm.sign(
            TelemetryEvent(
                agent_id="ubuntu-vm-01",
                device_id="ubuntu-vm-01",
                source_type=AgentType.ENDPOINT_LINUX,
                event_type="host_metrics",
                payload={"cpu_percent": 15.0},
            )
        )
        tampered.event.payload["cpu_percent"] = 99.0
        with httpx.Client(trust_env=False, timeout=5.0) as client:
            client.post(f"{self.base_url}/api/v1/events/ingest", json=tampered.model_dump(mode="json"))

    def stop(self) -> None:
        self._stop.set()
        for ag in self.agents:
            ag.close()
