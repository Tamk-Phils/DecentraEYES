"""X.509 CA, server TLS, and client mTLS certificate provisioning for DecentraEYES."""

from __future__ import annotations

import ipaddress
from datetime import datetime, timedelta, timezone
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID


def generate_tls_bundle(
    out_dir: Path,
    server_ips: list[str] | None = None,
    server_hosts: list[str] | None = None,
) -> dict[str, Path]:
    """Generate a Root CA, server TLS cert/key, and agent client mTLS cert/key."""
    out_dir.mkdir(parents=True, exist_ok=True)
    now = datetime.now(timezone.utc)

    # 1. Root CA
    ca_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    ca_name = x509.Name(
        [
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, "DecentraEYES"),
            x509.NameAttribute(NameOID.COMMON_NAME, "DecentraEYES Local Root CA"),
        ]
    )
    ca_cert = (
        x509.CertificateBuilder()
        .subject_name(ca_name)
        .issuer_name(ca_name)
        .public_key(ca_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=5))
        .not_valid_after(now + timedelta(days=3650))
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .sign(ca_key, hashes.SHA256())
    )

    # 2. Server TLS Cert
    srv_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    srv_name = x509.Name(
        [
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, "DecentraEYES"),
            x509.NameAttribute(NameOID.COMMON_NAME, "decentraeyes-backend"),
        ]
    )
    san_items: list[x509.GeneralName] = [
        x509.DNSName(h) for h in (server_hosts or ["localhost", "decentraeyes-hub"])
    ]
    for ip_s in server_ips or ["127.0.0.1"]:
        try:
            san_items.append(x509.IPAddress(ipaddress.ip_address(ip_s)))
        except ValueError:
            continue

    srv_cert = (
        x509.CertificateBuilder()
        .subject_name(srv_name)
        .issuer_name(ca_name)
        .public_key(srv_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=5))
        .not_valid_after(now + timedelta(days=825))
        .add_extension(x509.SubjectAlternativeName(san_items), critical=False)
        .add_extension(
            x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False
        )
        .sign(ca_key, hashes.SHA256())
    )

    # 3. Client mTLS Cert for Agents
    cli_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    cli_name = x509.Name(
        [
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, "DecentraEYES"),
            x509.NameAttribute(NameOID.COMMON_NAME, "decentraeyes-agent"),
        ]
    )
    cli_cert = (
        x509.CertificateBuilder()
        .subject_name(cli_name)
        .issuer_name(ca_name)
        .public_key(cli_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=5))
        .not_valid_after(now + timedelta(days=825))
        .add_extension(
            x509.ExtendedKeyUsage([ExtendedKeyUsageOID.CLIENT_AUTH]), critical=False
        )
        .sign(ca_key, hashes.SHA256())
    )

    paths = {
        "ca_cert": out_dir / "ca.crt.pem",
        "server_cert": out_dir / "server.crt.pem",
        "server_key": out_dir / "server.key.pem",
        "client_cert": out_dir / "agent_client.crt.pem",
        "client_key": out_dir / "agent_client.key.pem",
    }
    paths["ca_cert"].write_bytes(ca_cert.public_bytes(serialization.Encoding.PEM))
    paths["server_cert"].write_bytes(srv_cert.public_bytes(serialization.Encoding.PEM))
    paths["server_key"].write_bytes(
        srv_key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    paths["client_cert"].write_bytes(cli_cert.public_bytes(serialization.Encoding.PEM))
    paths["client_key"].write_bytes(
        cli_key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    return paths
