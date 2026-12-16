#!/usr/bin/env python3
"""Connect this laptop/VM to a DecentraEYES Hub, request seat permission, and monitor live."""

from __future__ import annotations

import argparse
import os
import signal
import socket
import sys
import time
from pathlib import Path

from decentraeyes.agents.endpoint_linux import LinuxEndpointAgent
from decentraeyes.agents.endpoint_windows import WindowsEndpointAgent


def _detect_local_ip(hub_url: str) -> str:
    try:
        host = hub_url.split("://", 1)[-1].split("/", 1)[0].split(":", 1)[0]
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.connect((host, 80))
            return str(s.getsockname()[0])
    except OSError:
        return "127.0.0.1"


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Connect this computer to a DecentraEYES Hub and request seat permission."
    )
    parser.add_argument(
        "--hub",
        required=True,
        help="URL of the main DecentraEYES computer (e.g. http://192.168.1.120:8000)",
    )
    parser.add_argument(
        "--agent-id",
        default=f"{'win' if sys.platform == 'win32' else 'linux'}-{socket.gethostname()}",
        help="Unique name for this computer",
    )
    parser.add_argument(
        "--enroll-token",
        default=os.getenv("DECENTRAEYES_ENROLLMENT_TOKEN", ""),
        help="Optional enrollment token (if omitted, requests seat permission on the Hub UI)",
    )
    parser.add_argument(
        "--data-dir",
        type=Path,
        default=Path.home() / ".decentraeyes_agent",
        help="Directory for this computer's signing key and offline queue",
    )
    parser.add_argument("--interval", type=float, default=5.0, help="Telemetry interval (seconds)")
    parser.add_argument("--once", action="store_true", help="Send one cycle after approval and exit")
    args = parser.parse_args()

    args.data_dir.mkdir(parents=True, exist_ok=True)
    watched_file = args.data_dir / "watched_policy.conf"
    if not watched_file.exists():
        watched_file.write_text("remote_agent=enabled\n", encoding="utf-8")

    watch_env = [p.strip() for p in os.getenv("DECENTRAEYES_WATCH_PATHS", "").split(",") if p.strip()]
    watch_paths = watch_env or [watched_file]

    agent_cls = WindowsEndpointAgent if sys.platform == "win32" else LinuxEndpointAgent
    kwargs = {
        "agent_id": args.agent_id,
        "backend_url": args.hub.rstrip("/"),
        "private_key_path": args.data_dir / f"{args.agent_id}.pem",
        "queue_db_path": args.data_dir / f"{args.agent_id}_queue.db",
        "watch_paths": watch_paths,
    }
    if sys.platform != "win32":
        auth_log = Path("/var/log/auth.log")
        kwargs["auth_log_path"] = auth_log if (auth_log.exists() and os.access(auth_log, os.R_OK)) else None

    agent = agent_cls(**kwargs)
    local_ip = _detect_local_ip(args.hub)

    try:
        if args.enroll_token:
            print(f"[{args.agent_id}] Registering with enrollment token at {args.hub}...")
            agent.register(enrollment_token=args.enroll_token, ip_address=local_ip)
            print(f"[{args.agent_id}] Registered and active!")
        else:
            print(f"[{args.agent_id}] Requesting seat permission from {args.hub} (IP: {local_ip})...")
            res = agent.request_seat(ip_address=local_ip)
            if not res.get("approved"):
                print(
                    f"[{args.agent_id}] Waiting for the Hub administrator to click 'Grant Permission' "
                    f"in Computers & VMs..."
                )
                ok = agent.wait_for_seat_approval(poll_interval=2.0, timeout_sec=600.0)
                if not ok:
                    print(f"[{args.agent_id}] Seat request was denied or timed out.")
                    sys.exit(1)
            print(f"[{args.agent_id}] Seat permission GRANTED! Starting live remote monitoring...")

        signal.signal(signal.SIGINT, signal.SIG_DFL)
        while True:
            sent = agent.run_once()
            print(f"[{args.agent_id}] Sent {sent} signed event(s) | queue={agent.queue.count()}")
            if args.once:
                break
            time.sleep(args.interval)
    finally:
        agent.close()


if __name__ == "__main__":
    main()
