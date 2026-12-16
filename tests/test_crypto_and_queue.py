"""Tests for Ed25519 signing, tamper detection, FIM hashing, and SQLite offline queue."""

from __future__ import annotations

from pathlib import Path

from decentraeyes.common.crypto import (
    generate_ed25519_keypair,
    hash_file_sha256,
    load_or_create_keypair,
    sign_event,
    verify_event_envelope,
)
from decentraeyes.common.queue import PersistentEventQueue
from decentraeyes.common.schemas import AgentType, TelemetryEvent


def test_event_signing_and_tamper_detection() -> None:
    keys = generate_ed25519_keypair()
    other_keys = generate_ed25519_keypair()
    ev = TelemetryEvent(
        agent_id="linux-1",
        device_id="linux-1",
        source_type=AgentType.ENDPOINT_LINUX,
        event_type="auth_login_failed",
        source_ip="10.0.0.50",
        username="admin",
        payload={"service": "sshd"},
    )
    envelope = sign_event(ev, keys.private_key_pem)

    ok, reason = verify_event_envelope(envelope, keys.public_key_pem)
    assert ok is True
    assert reason == "verified"

    # Tamper payload after signing -> must fail hash check
    tampered = envelope.model_copy(deep=True)
    tampered.event.username = "root"
    ok_t, reason_t = verify_event_envelope(tampered, keys.public_key_pem)
    assert ok_t is False
    assert reason_t == "tampered_hash"

    # Wrong public key -> must fail signature check
    ok_k, reason_k = verify_event_envelope(envelope, other_keys.public_key_pem)
    assert ok_k is False
    assert reason_k == "invalid_signature"


def test_keypair_persistence_and_file_hash(tmp_path: Path) -> None:
    key_path = tmp_path / "agent.pem"
    p1 = load_or_create_keypair(key_path)
    p2 = load_or_create_keypair(key_path)
    assert p1.key_id == p2.key_id
    assert p1.private_key_pem == p2.private_key_pem

    sample_file = tmp_path / "passwd.txt"
    sample_file.write_text("root:x:0:0:root:/root:/bin/bash\n", encoding="utf-8")
    h1 = hash_file_sha256(sample_file)
    sample_file.write_text("root:x:0:0:root:/root:/bin/sh\n", encoding="utf-8")
    h2 = hash_file_sha256(sample_file)
    assert h1 != h2


def test_persistent_queue_fifo_and_dedup(tmp_path: Path) -> None:
    keys = generate_ed25519_keypair()
    q = PersistentEventQueue(tmp_path / "q.db")

    envs = []
    for i in range(3):
        ev = TelemetryEvent(
            agent_id="a1",
            device_id="d1",
            source_type=AgentType.ENDPOINT_LINUX,
            event_type="host_metrics",
            sequence=i + 1,
            payload={"cpu_percent": 10.0 + i},
        )
        envs.append(sign_event(ev, keys.private_key_pem))

    assert q.enqueue(envs[0]) is True
    assert q.enqueue(envs[0]) is False  # Duplicate event_id ignored
    assert q.enqueue(envs[1]) is True
    assert q.enqueue(envs[2]) is True
    assert q.count() == 3

    batch = q.peek_batch(limit=2)
    assert [b[1].event.sequence for b in batch] == [1, 2]
    q.mark_delivered([batch[0][0], batch[1][0]])
    assert q.count() == 1
    rem = q.peek_batch(limit=5)
    assert rem[0][1].event.sequence == 3
