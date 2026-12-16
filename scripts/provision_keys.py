#!/usr/bin/env python3
"""Provision Ed25519 signing keys, enrollment tokens, and TLS/mTLS certificates."""

from __future__ import annotations

import argparse
import secrets
from pathlib import Path

from decentraeyes.common.certs import generate_tls_bundle
from decentraeyes.common.crypto import load_or_create_keypair


def main() -> None:
    parser = argparse.ArgumentParser(description="Provision DecentraEYES Ed25519 and TLS/mTLS keys.")
    parser.add_argument("--agent-id", default="ubuntu-vm-01", help="Agent identifier (e.g. ubuntu-vm-01)")
    parser.add_argument("--out-dir", type=Path, default=Path("./keys"), help="Key output directory")
    parser.add_argument("--generate-enroll-token", action="store_true", help="Print a fresh enrollment token")
    parser.add_argument("--tls-out", type=Path, default=None, help="Directory to generate CA/server/client TLS/mTLS bundle")
    args = parser.parse_args()

    key_path = args.out_dir / f"{args.agent_id}.pem"
    pair = load_or_create_keypair(key_path)
    print(f"Agent ID   : {args.agent_id}")
    print(f"Key ID     : {pair.key_id}")
    print(f"Private Key: {key_path}")
    print(f"Public Key : {key_path.with_suffix('.pub.pem')}")
    if args.generate_enroll_token:
        print(f"Enroll Tok : {secrets.token_urlsafe(24)}")
    if args.tls_out is not None:
        bundle = generate_tls_bundle(args.tls_out)
        for label, p in bundle.items():
            print(f"TLS {label:<12}: {p}")


if __name__ == "__main__":
    main()
