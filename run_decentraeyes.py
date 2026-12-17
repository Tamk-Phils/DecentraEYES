#!/usr/bin/env python3
"""Single-command launcher that starts the DecentraEYES backend, live agent, and Desktop UI."""

from __future__ import annotations

import argparse
import os
import secrets
import shutil
import signal
import socket
import subprocess
import sys
import threading
import time
import webbrowser
from pathlib import Path
from uuid import uuid4

import httpx
import uvicorn

from decentraeyes.agents.base import BaseAgent
from decentraeyes.agents.endpoint_linux import LinuxEndpointAgent
from decentraeyes.agents.endpoint_windows import WindowsEndpointAgent
from decentraeyes.agents.wireless_sensor import WirelessSensor
from decentraeyes.backend.app import create_app
from decentraeyes.backend.auth import hash_password
from decentraeyes.backend.database import DatabaseManager, UserRow
from decentraeyes.common.config import Settings
from decentraeyes.common.schemas import AgentType, ApprovedAPCreate, TelemetryEvent, UserRole
from decentraeyes.evaluation.vm_lab import VirtualMachineLab

try:
    from decentraeyes.desktop.client import DesktopApiClient
    from decentraeyes.desktop.main_window import DecentraEYESMainWindow
    from decentraeyes.desktop.qt_compat import QT_BINDING, QtWidgets
    HAS_QT = True
except ImportError:
    QT_BINDING = "WebBrowser"
    HAS_QT = False


def _detect_lan_ip() -> str:
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.connect(("10.255.255.255", 1))
            return str(s.getsockname()[0])
    except OSError:
        return "127.0.0.1"


def _install_linux_desktop_icon(repo_root: Path) -> None:
    """Install the DecentraEYES Shield-Eye icon and desktop entry so OS docks/taskbars show the logo."""
    if sys.platform != "linux":
        return
    icon_src = repo_root / "electron-app" / "assets" / "icon.png"
    if not icon_src.is_file():
        return
    try:
        icon_dir = Path.home() / ".local" / "share" / "icons" / "hicolor" / "512x512" / "apps"
        app_dir = Path.home() / ".local" / "share" / "applications"
        icon_dir.mkdir(parents=True, exist_ok=True)
        app_dir.mkdir(parents=True, exist_ok=True)
        icon_dst = icon_dir / "decentraeyes.png"
        shutil.copy2(icon_src, icon_dst)
        desktop_path = app_dir / "decentraeyes.desktop"
        desktop_path.write_text(
            "\n".join(
                [
                    "[Desktop Entry]",
                    "Type=Application",
                    "Name=DecentraEYES",
                    "Comment=DecentraEYES Enterprise Control Centre",
                    f"Icon={icon_dst}",
                    "Terminal=false",
                    "Categories=Utility;Security;",
                    "StartupWMClass=DecentraEYES",
                    "",
                ]
            ),
            encoding="utf-8",
        )
    except OSError:
        pass


def _pick_free_port(preferred: int = 8000) -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        if sock.connect_ex(("127.0.0.1", preferred)) != 0:
            return preferred
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def _wait_for_backend(base_url: str, timeout_sec: float = 10.0) -> None:
    deadline = time.time() + timeout_sec
    with httpx.Client(trust_env=False, timeout=1.0) as client:
        while time.time() < deadline:
            try:
                r = client.get(f"{base_url}/api/v1/health")
                if r.status_code == 200:
                    return
            except httpx.HTTPError:
                pass
            time.sleep(0.15)
    raise RuntimeError(f"Backend at {base_url} did not become healthy within {timeout_sec}s")


def _seed_demo_telemetry(
    base_url: str,
    admin_token: str,
    runtime_dir: Path,
) -> None:
    """Populate initial approved AP, network/wireless/FIM events, correlated incident, and 1 forged rejection."""
    headers = {"Authorization": f"Bearer {admin_token}"}
    with httpx.Client(trust_env=False, timeout=5.0) as client:
        client.post(
            f"{base_url}/api/v1/wireless/approved-aps",
            json=ApprovedAPCreate(
                ssid="DecentraLab-WiFi",
                bssid="AA:BB:CC:11:22:33",
                encryption="WPA2-PSK",
                channel=6,
                notes="Approved office access point",
            ).model_dump(),
            headers=headers,
        )

    net_agent = BaseAgent(
        agent_id="net-collector-demo",
        agent_type=AgentType.NETWORK_COLLECTOR,
        backend_url=base_url,
        private_key_path=runtime_dir / "keys" / "net-collector-demo.pem",
        queue_db_path=runtime_dir / "net_queue.db",
    )
    wifi_agent = BaseAgent(
        agent_id="wifi-sensor-demo",
        agent_type=AgentType.WIRELESS_SENSOR,
        backend_url=base_url,
        private_key_path=runtime_dir / "keys" / "wifi-sensor-demo.pem",
        queue_db_path=runtime_dir / "wifi_queue.db",
    )
    net_agent.register(admin_token=admin_token, ip_address="10.0.1.2")
    wifi_agent.register(admin_token=admin_token, ip_address="10.0.1.3")

    # Normal baseline network & wireless traffic
    for i in range(6):
        net_agent.send_or_queue(
            net_agent.build_event(
                "net_flow_summary",
                source_ip="10.0.1.20",
                destination_ip="10.0.1.10",
                payload={
                    "bytes_total": 1800 + i * 120,
                    "packet_count": 14 + i,
                    "unique_dst_ports": 2,
                    "duration_sec": 1.2,
                },
            )
        )
    wifi_agent.send_or_queue(
        wifi_agent.build_event(
            "wifi_ap_observed",
            ssid="DecentraLab-WiFi",
            bssid="AA:BB:CC:11:22:33",
            payload={
                "ssid": "DecentraLab-WiFi",
                "bssid": "AA:BB:CC:11:22:33",
                "encryption": "WPA2-PSK",
                "channel": 6,
                "deauth_count": 0,
            },
        )
    )

    # Simulated correlated attack: port scan from 192.168.56.99 + Evil Twin AP
    net_agent.send_or_queue(
        net_agent.build_event(
            "net_port_scan",
            source_ip="192.168.56.99",
            payload={
                "source_ip": "192.168.56.99",
                "unique_dst_ports": 48,
                "bytes_total": 14000,
                "packet_count": 180,
            },
        )
    )
    wifi_agent.send_or_queue(
        wifi_agent.build_event(
            "wifi_evil_twin",
            ssid="DecentraLab-WiFi",
            bssid="DE:AD:BE:EF:99:99",
            payload={
                "ssid": "DecentraLab-WiFi",
                "bssid": "DE:AD:BE:EF:99:99",
                "encryption": "OPEN",
                "channel": 6,
                "deauth_count": 35,
            },
        )
    )

    # Deliberately tampered event to demonstrate cryptographic integrity rejection
    tampered_env = net_agent.sign(
        TelemetryEvent(
            agent_id="net-collector-demo",
            device_id="net-collector-demo",
            source_type=AgentType.NETWORK_COLLECTOR,
            event_type="net_flow_summary",
            source_ip="192.168.56.99",
            payload={"bytes_total": 500, "demo_simulated": True},
        )
    )
    tampered_env.event.payload["bytes_total"] = 999999
    with httpx.Client(trust_env=False, timeout=5.0) as client:
        client.post(
            f"{base_url}/api/v1/events/ingest",
            json=tampered_env.model_dump(mode="json"),
        )

    net_agent.close()
    wifi_agent.close()


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Launch the complete DecentraEYES stack (Backend + Agent + Desktop GUI)."
    )
    parser.add_argument("--port", type=int, default=8000, help="Preferred backend port")
    parser.add_argument(
        "--lan",
        action="store_true",
        help="Bind backend to 0.0.0.0 so other machines on your LAN can connect (default enabled)",
    )
    parser.add_argument(
        "--local-only",
        action="store_true",
        help="Restrict backend to 127.0.0.1 loopback only (disable remote connections)",
    )
    parser.add_argument(
        "--runtime-dir",
        type=Path,
        default=Path("./.decentraeyes_runtime"),
        help="Directory for local SQLite DBs, keys, and caches",
    )
    parser.add_argument(
        "--seed-demo",
        action="store_true",
        help="Optionally populate simulated demo telemetry (default is 100%% real data only)",
    )
    parser.add_argument(
        "--reset",
        action="store_true",
        help="Wipe existing runtime SQLite databases and start fresh",
    )
    parser.add_argument(
        "--vm-lab",
        action="store_true",
        help="Run simulated Ubuntu VM + Windows VM + Network Probe + Wi-Fi Sensor locally",
    )
    parser.add_argument(
        "--light",
        action="store_true",
        help="Start the Desktop UI in Light Mode (toggleable in top bar)",
    )
    parser.add_argument(
        "--electron",
        action="store_true",
        help="Launch the Electron Desktop Control Centre with mandatory authentication",
    )
    parser.add_argument(
        "--qt",
        action="store_true",
        help="Launch legacy Qt Control Centre instead of the Electron / Web Control Centre",
    )
    parser.add_argument(
        "--headless-smoke",
        action="store_true",
        help="Run a quick headless GUI + backend smoke check and exit 0",
    )
    args = parser.parse_args()

    runtime_dir = args.runtime_dir.resolve()
    if args.reset and runtime_dir.exists():
        shutil.rmtree(runtime_dir)
    runtime_dir.mkdir(parents=True, exist_ok=True)
    port = _pick_free_port(args.port)
    allow_remote = not args.local_only
    bind_host = "0.0.0.0" if allow_remote else "127.0.0.1"
    lan_ip = _detect_lan_ip() if allow_remote else "127.0.0.1"
    base_url = f"http://127.0.0.1:{port}"
    connect_url = f"http://{lan_ip}:{port}"

    enroll_file = runtime_dir / "enrollment_token.txt"
    if os.getenv("DECENTRAEYES_ENROLLMENT_TOKEN"):
        enroll_token = os.environ["DECENTRAEYES_ENROLLMENT_TOKEN"]
    elif enroll_file.exists():
        enroll_token = enroll_file.read_text(encoding="utf-8").strip()
    else:
        enroll_token = secrets.token_urlsafe(16)
        enroll_file.write_text(enroll_token, encoding="utf-8")
    os.environ["DECENTRAEYES_ENROLLMENT_TOKEN"] = enroll_token

    demo_user = "admin"
    demo_pass = os.getenv("DECENTRAEYES_DEMO_PASSWORD") or secrets.token_urlsafe(12)
    jwt_secret = os.getenv("DECENTRAEYES_JWT_SECRET") or secrets.token_hex(32)

    cfg = Settings(
        database_url=f"sqlite:///{runtime_dir / 'backend.db'}",
        jwt_secret=jwt_secret,
        host=bind_host,
        port=port,
        backend_url=base_url,
        desktop_cache_db=runtime_dir / "desktop_cache.db",
    )
    dbm = DatabaseManager(cfg.database_url)
    app = create_app(settings=cfg, db_manager=dbm)

    # Ensure demo admin exists with current session password
    with dbm.SessionLocal() as s:
        existing = s.query(UserRow).filter(UserRow.username == demo_user).first()
        if existing is None:
            s.add(
                UserRow(
                    user_id=str(uuid4()),
                    username=demo_user,
                    password_hash=hash_password(demo_pass),
                    role=UserRole.ADMIN.value,
                )
            )
        else:
            existing.password_hash = hash_password(demo_pass)
        s.commit()

    server = uvicorn.Server(
        uvicorn.Config(app, host=bind_host, port=port, log_level="warning")
    )
    server.install_signal_handlers = lambda: None  # type: ignore[method-assign]
    server_thread = threading.Thread(target=server.run, daemon=True)
    server_thread.start()
    _wait_for_backend(base_url)

    with httpx.Client(trust_env=False, timeout=5.0) as local_http:
        login_resp = local_http.post(
            f"{base_url}/api/v1/auth/login",
            json={"username": demo_user, "password": demo_pass},
        )
        login_resp.raise_for_status()
        admin_token = login_resp.json()["access_token"]

    # Create a monitored sample config file inside runtime_dir for real FIM tracking
    watched_file = runtime_dir / "monitored_policy.conf"
    if not watched_file.exists():
        watched_file.write_text("ssh_password_auth=no\nfirewall=enabled\n", encoding="utf-8")

    agent_cls = WindowsEndpointAgent if sys.platform == "win32" else LinuxEndpointAgent
    local_agent_id = f"local-{socket.gethostname()}"
    agent_kwargs = {
        "agent_id": local_agent_id,
        "backend_url": base_url,
        "private_key_path": runtime_dir / "keys" / f"{local_agent_id}.pem",
        "queue_db_path": runtime_dir / "agent_queue.db",
        "watch_paths": [watched_file],
    }
    if sys.platform != "win32":
        auth_log = Path("/var/log/auth.log")
        agent_kwargs["auth_log_path"] = auth_log if (auth_log.exists() and os.access(auth_log, os.R_OK)) else None
    local_agent = agent_cls(**agent_kwargs)
    local_agent.register(admin_token=admin_token, ip_address="127.0.0.1")
    local_agent.run_once()

    # If a real local Kismet server is running on :2501, attach real WirelessSensor automatically
    live_wifi_sensor: WirelessSensor | None = None
    try:
        with httpx.Client(trust_env=False, timeout=1.0) as kclient:
            kr = kclient.get(f"{cfg.kismet_url.rstrip('/')}/system/status.json")
            if kr.status_code < 500:
                live_wifi_sensor = WirelessSensor(
                    agent_id=f"wifi-{socket.gethostname()}",
                    backend_url=base_url,
                    private_key_path=runtime_dir / "keys" / f"wifi-{socket.gethostname()}.pem",
                    queue_db_path=runtime_dir / "wifi_real_queue.db",
                    kismet_url=cfg.kismet_url,
                    kismet_user=cfg.kismet_user,
                    kismet_password=cfg.kismet_password,
                )
                live_wifi_sensor.register(admin_token=admin_token, ip_address="127.0.0.1")
                live_wifi_sensor.run_once()
    except httpx.HTTPError:
        pass

    vm_lab: VirtualMachineLab | None = None
    if args.vm_lab:
        vm_lab = VirtualMachineLab(base_url=base_url, admin_token=admin_token, runtime_dir=runtime_dir)
        vm_lab.start()
    elif args.seed_demo:
        with httpx.Client(trust_env=False, timeout=5.0) as local_http:
            agents_list = local_http.get(
                f"{base_url}/api/v1/agents",
                headers={"Authorization": f"Bearer {admin_token}"},
            ).json()
        if not any(a.get("agent_id") == "net-collector-demo" for a in agents_list):
            _seed_demo_telemetry(base_url, admin_token, runtime_dir)

    stop_event = threading.Event()

    def _agent_loop() -> None:
        # Run initial fast LAN & Wi-Fi discovery right after startup
        try:
            with httpx.Client(trust_env=False, timeout=15.0) as disc_http:
                hdrs = {"Authorization": f"Bearer {admin_token}"}
                disc_http.post(f"{base_url}/api/v1/network/scan-local?active_probe=true", headers=hdrs)
                disc_http.post(f"{base_url}/api/v1/wireless/scan-local", headers=hdrs)
        except httpx.HTTPError:
            pass

        tick = 0
        while not stop_event.is_set():
            tick += 1
            try:
                if tick % 5 == 0:
                    local_agent.run_once()
                    if live_wifi_sensor is not None:
                        live_wifi_sensor.run_once()
                else:
                    local_agent.poll_and_execute_commands()
            except Exception:
                pass
            stop_event.wait(1.0)

    agent_thread = threading.Thread(target=_agent_loop, daemon=True)
    agent_thread.start()

    mode_desc = (
        "VM LAB SIMULATION"
        if args.vm_lab
        else ("DEMO + REAL LOCAL AGENT" if args.seed_demo else "REAL DATA ONLY (Live Host & Enrolled Agents)")
    )
    print("=" * 64)
    print("DecentraEYES Full Stack Running")
    print(f"  Backend API : {connect_url} (Swagger: {connect_url}/docs)")
    print(f"  Web Console : {base_url}/console/")
    print(f"  Web Portal  : {connect_url}/download")
    print(f"  Enroll Token: {enroll_token}")
    print(f"  Desktop UI  : {'Legacy Qt Control Centre' if args.qt else 'DecentraEYES Control Centre (Electron / Web App)'}")
    print(f"  Admin Login : {demo_user} / {demo_pass}")
    print(f"  Local Agent : {local_agent_id} (FIM file: {watched_file})")
    print(f"  Mode        : {mode_desc}")
    print("=" * 64)

    repo_root = Path(__file__).resolve().parent
    _install_linux_desktop_icon(repo_root)

    if not args.qt:
        electron_dir = repo_root / "electron-app"
        npx_bin = shutil.which("npx")
        local_electron = electron_dir / "node_modules" / ".bin" / ("electron.cmd" if sys.platform == "win32" else "electron")
        if electron_dir.exists() and local_electron.exists():
            cmd = [str(local_electron), "."]
            if args.headless_smoke:
                os.environ["DECENTRAEYES_ELECTRON_SMOKE"] = "1"
                cmd.append("--no-sandbox")
            env = dict(os.environ)
            env.pop("ELECTRON_RUN_AS_NODE", None)
            env["DECENTRAEYES_BACKEND_URL"] = base_url
            try:
                proc = subprocess.run(cmd, cwd=electron_dir, env=env, check=False)
                sys.exit(proc.returncode)
            finally:
                stop_event.set()
                if vm_lab is not None:
                    vm_lab.stop()
                if live_wifi_sensor is not None:
                    live_wifi_sensor.close()
                local_agent.close()
                server.should_exit = True
        elif args.electron and npx_bin:
            cmd = [npx_bin, "electron", "."]
            env = dict(os.environ)
            env.pop("ELECTRON_RUN_AS_NODE", None)
            env["DECENTRAEYES_BACKEND_URL"] = base_url
            subprocess.run(cmd, cwd=electron_dir, env=env, check=False)
            stop_event.set()
            server.should_exit = True
            return
        elif args.headless_smoke:
            print(f"Headless Control Centre smoke OK: {base_url}/console/")
            stop_event.set()
            local_agent.close()
            server.should_exit = True
            return
        else:
            console_url = f"{base_url}/console/"
            browser_bin = shutil.which("google-chrome") or shutil.which("chromium") or shutil.which("chromium-browser")
            if browser_bin:
                subprocess.Popen(
                    [browser_bin, f"--app={console_url}", "--class=DecentraEYES", "--name=DecentraEYES"],
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                )
            else:
                try:
                    webbrowser.open(console_url)
                except Exception:
                    pass
            signal.signal(signal.SIGINT, signal.SIG_DFL)
            try:
                while not stop_event.is_set():
                    time.sleep(0.5)
            except KeyboardInterrupt:
                pass
            finally:
                stop_event.set()
                if vm_lab is not None:
                    vm_lab.stop()
                if live_wifi_sensor is not None:
                    live_wifi_sensor.close()
                local_agent.close()
                server.should_exit = True
            return

    if not HAS_QT:
        raise RuntimeError("Qt requested (--qt) but PyQt6/PySide6 is not installed.")

    if args.headless_smoke:
        os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

    qt_app = QtWidgets.QApplication(sys.argv)
    desktop_client = DesktopApiClient(
        backend_url=base_url,
        cache_db_path=cfg.desktop_cache_db,
    )
    desktop_client.login(demo_user, demo_pass)
    window = DecentraEYESMainWindow(
        desktop_client,
        enable_auto_refresh=not args.headless_smoke,
        connect_url_hint=connect_url,
        enrollment_token_hint=enroll_token,
        dark_mode=not args.light,
    )
    if not args.headless_smoke:
        window.auto_refresh_chk.setChecked(True)
    window.refresh_all()

    try:
        if args.headless_smoke:
            window.show()
            qt_app.processEvents()
            print(
                f"Headless smoke OK: tabs={window.stack.count()}, "
                f"devices={window.kpi_labels['total_devices'].text()}, "
                f"open_alerts={window.kpi_labels['open_alerts'].text()}, "
                f"theme={'dark' if window.is_dark else 'light'}"
            )
            window.close()
        else:
            signal.signal(signal.SIGINT, signal.SIG_DFL)
            window.show()
            sys.exit(qt_app.exec())
    finally:
        stop_event.set()
        if vm_lab is not None:
            vm_lab.stop()
        if live_wifi_sensor is not None:
            live_wifi_sensor.close()
        local_agent.close()
        desktop_client.close()
        server.should_exit = True


if __name__ == "__main__":
    main()
