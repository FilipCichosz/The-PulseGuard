"""Runtime configuration, read from environment variables only (no secrets in code)."""
from __future__ import annotations

import os
from dataclasses import dataclass, field


def _env(name: str, default: str) -> str:
    return os.environ.get(name, default)


@dataclass(frozen=True)
class Settings:
    kafka_bootstrap: str = field(default_factory=lambda: _env("KAFKA_BOOTSTRAP", "localhost:19092"))
    raw_topic: str = field(default_factory=lambda: _env("RAW_TOPIC", "raw-events"))
    alerts_topic: str = field(default_factory=lambda: _env("ALERTS_TOPIC", "alerts"))

    ch_host: str = field(default_factory=lambda: _env("CLICKHOUSE_HOST", "localhost"))
    ch_port: int = field(default_factory=lambda: int(_env("CLICKHOUSE_PORT", "8123")))
    ch_user: str = field(default_factory=lambda: _env("CLICKHOUSE_USER", "pulseguard"))
    # Password must come from the environment / a secret. Empty default = fail closed on auth.
    ch_password: str = field(default_factory=lambda: _env("CLICKHOUSE_PASSWORD", ""))
    ch_database: str = field(default_factory=lambda: _env("CLICKHOUSE_DB", "pulseguard"))

    model_path: str = field(default_factory=lambda: _env("MODEL_PATH", "models/pulseguard_model.joblib"))
    window_seconds: int = field(default_factory=lambda: int(_env("WINDOW_SECONDS", "300")))
    detect_interval_seconds: int = field(default_factory=lambda: int(_env("DETECT_INTERVAL_SECONDS", "30")))
    dedupe_seconds: int = field(default_factory=lambda: int(_env("ALERT_DEDUPE_SECONDS", "600")))

    ollama_url: str = field(default_factory=lambda: _env("OLLAMA_URL", ""))
    ollama_model: str = field(default_factory=lambda: _env("OLLAMA_MODEL", "llama3.2:3b"))


def settings() -> Settings:
    return Settings()
