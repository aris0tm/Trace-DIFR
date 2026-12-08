"""Configuration and path management for TRACE v2.0."""

from __future__ import annotations

import os
from pathlib import Path
from pydantic import BaseModel, Field


def default_trace_home() -> Path:
    env_home = os.environ.get("TRACE_HOME")
    if env_home:
        return Path(env_home)
    return Path.home() / ".trace"


class TraceConfig(BaseModel):
    trace_home: Path = Field(default_factory=default_trace_home)
    vault_dir: Path = Field(default_factory=lambda: default_trace_home() / "vault")
    models_dir: Path = Field(default_factory=lambda: default_trace_home() / "models")
    cache_dir: Path = Field(default_factory=lambda: default_trace_home() / "cache")
    ollama_url: str = "http://localhost:11434"
    max_file_size_bytes: int = 100 * 1024 * 1024  # 100 MB safety guard
    enable_external_ti: bool = False

    def ensure_dirs(self) -> None:
        self.trace_home.mkdir(parents=True, exist_ok=True)
        self.models_dir.mkdir(parents=True, exist_ok=True)
        self.cache_dir.mkdir(parents=True, exist_ok=True)
