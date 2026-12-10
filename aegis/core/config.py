"""Configuration loading: defaults from code, overrides from JSON config files."""
from __future__ import annotations

import json
from pathlib import Path
from typing import Optional

from .models import ScanConfig, ScopeConfig

DEFAULT_CONFIG_PATH = Path(__file__).resolve().parents[2] / "config" / "default.json"


def load_config(
    target: str,
    config_path: Optional[str] = None,
    overrides: Optional[dict] = None,
) -> ScanConfig:
    """Build a ScanConfig. Precedence: overrides > config file > defaults."""
    data: dict = {}
    path = Path(config_path) if config_path else DEFAULT_CONFIG_PATH
    if path.exists():
        data = json.loads(path.read_text(encoding="utf-8"))
    if overrides:
        data.update({k: v for k, v in overrides.items() if v is not None})
    scope_data = data.pop("scope", {}) or {}
    scope = ScopeConfig(**scope_data)
    if scope and not scope.allowed_hosts:
        # Default scope: the target host itself, nothing else.
        from urllib.parse import urlparse

        host = urlparse(target).hostname or ""
        scope.allowed_hosts = [host] if host else []
    cfg = ScanConfig(target=target, scope=scope, **{k: v for k, v in data.items() if k != "scope"})
    return cfg
