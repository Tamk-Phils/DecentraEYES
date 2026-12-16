"""Environment-driven configuration for DecentraEYES components."""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path


def _env_bool(name: str, default: bool = False) -> bool:
    raw = os.getenv(name)
    if raw is None:
        return default
    return raw.strip().lower() in {"1", "true", "yes", "on"}


@dataclass(slots=True)
class Settings:
    """Centralized configuration loaded from environment variables."""

    database_url: str = field(
        default_factory=lambda: os.getenv(
            "DECENTRAEYES_DATABASE_URL", "sqlite:///./decentraeyes_backend.db"
        )
    )
    jwt_secret: str = field(
        default_factory=lambda: os.getenv(
            "DECENTRAEYES_JWT_SECRET", "decentraeyes-dev-only-secret-change-me"
        )
    )
    supabase_url: str = field(
        default_factory=lambda: os.getenv("DECENTRAEYES_SUPABASE_URL", "")
    )
    supabase_anon_key: str = field(
        default_factory=lambda: os.getenv("DECENTRAEYES_SUPABASE_ANON_KEY", "")
    )
    supabase_jwt_secret: str = field(
        default_factory=lambda: os.getenv("DECENTRAEYES_SUPABASE_JWT_SECRET", "")
    )
    host: str = field(default_factory=lambda: os.getenv("DECENTRAEYES_HOST", "127.0.0.1"))
    port: int = field(default_factory=lambda: int(os.getenv("DECENTRAEYES_PORT", "8000")))
    tls_cert: str = field(default_factory=lambda: os.getenv("DECENTRAEYES_TLS_CERT", ""))
    tls_key: str = field(default_factory=lambda: os.getenv("DECENTRAEYES_TLS_KEY", ""))
    tls_ca_cert: str = field(
        default_factory=lambda: os.getenv("DECENTRAEYES_TLS_CA_CERT", "")
    )
    require_mtls: bool = field(
        default_factory=lambda: _env_bool("DECENTRAEYES_REQUIRE_MTLS", False)
    )
    detection_mode: str = field(
        default_factory=lambda: os.getenv("DECENTRAEYES_DETECTION_MODE", "hybrid")
    )
    max_event_skew_seconds: int = field(
        default_factory=lambda: int(
            os.getenv("DECENTRAEYES_MAX_EVENT_SKEW_SECONDS", "300")
        )
    )
    backend_url: str = field(
        default_factory=lambda: os.getenv(
            "DECENTRAEYES_BACKEND_URL", "http://127.0.0.1:8000"
        )
    )
    agent_queue_db: Path = field(
        default_factory=lambda: Path(
            os.getenv("DECENTRAEYES_AGENT_QUEUE_DB", "./decentraeyes_agent_queue.db")
        )
    )
    desktop_cache_db: Path = field(
        default_factory=lambda: Path(
            os.getenv("DECENTRAEYES_DESKTOP_CACHE_DB", "./decentraeyes_desktop_cache.db")
        )
    )
    kismet_url: str = field(
        default_factory=lambda: os.getenv("DECENTRAEYES_KISMET_URL", "http://127.0.0.1:2501")
    )
    kismet_user: str = field(default_factory=lambda: os.getenv("DECENTRAEYES_KISMET_USER", ""))
    kismet_password: str = field(
        default_factory=lambda: os.getenv("DECENTRAEYES_KISMET_PASSWORD", "")
    )
    wifi_interface: str = field(
        default_factory=lambda: os.getenv("DECENTRAEYES_WIFI_INTERFACE", "wlan0mon")
    )


def get_settings() -> Settings:
    """Return a fresh Settings instance reflecting current environment variables."""
    return Settings()
