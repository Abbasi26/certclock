"""Load a scan configuration. Unknown keys are reported, not ignored silently."""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path

import yaml

_KNOWN = {
    "database",
    "output_dir",
    "hosts_file",
    "file_paths",
    "owners_file",
    "windows_json",
    "adcs_csv",
    "linux_json",
    "tls_timeout_seconds",
    "horizon_days",
    "warn_days",
    "crit_days",
    "weak_rsa_bits",
    "max_validity_days",
    "notify_within_days",
    "webhook",
}


@dataclass
class AdcsSource:
    path: str
    issuer: str = ""


@dataclass
class Config:
    database: str = "certclock.db"
    output_dir: str = "certclock-out"
    hosts_file: str | None = None
    file_paths: list[str] = field(default_factory=list)
    owners_file: str | None = None
    windows_json: list[str] = field(default_factory=list)
    adcs_csv: list[AdcsSource] = field(default_factory=list)
    linux_json: list[str] = field(default_factory=list)
    tls_timeout_seconds: float = 8.0
    horizon_days: int = 90
    warn_days: int = 30
    crit_days: int = 7
    weak_rsa_bits: int = 2048
    max_validity_days: int = 100
    notify_within_days: int = 30
    webhook_enabled: bool = False
    webhook_url: str = ""
    webhook_format: str = "generic"
    webhook_only_on_change: bool = False
    warnings: list[str] = field(default_factory=list)

    @property
    def base_dir(self) -> Path | None:
        return getattr(self, "_base_dir", None)

    def resolve(self, value: str | None) -> str | None:
        if value is None or not value:
            return value
        path = Path(value)
        base = self.base_dir
        if base is not None and not path.is_absolute():
            return str((base / path).resolve())
        return str(path)


def _yaml_location(exc: yaml.YAMLError) -> str:
    mark = getattr(exc, "problem_mark", None)
    problem = getattr(exc, "problem", None) or "parse error"
    if mark is None:
        return str(problem)
    return f"{problem} at line {mark.line + 1}, column {mark.column + 1}"


def load_config(path: str | Path) -> Config:
    file_path = Path(path)
    try:
        raw = yaml.safe_load(file_path.read_text(encoding="utf-8"))
    except yaml.YAMLError as exc:
        raise ValueError(f"{path}: not valid YAML ({_yaml_location(exc)})") from exc
    if raw is None:
        raw = {}
    if not isinstance(raw, dict):
        raise ValueError(f"{path}: config must be a mapping")
    if any(not isinstance(key, str) for key in raw):
        raise ValueError(f"{path}: config keys must be strings")
    unknown = sorted(set(raw) - _KNOWN)
    config = Config()
    config._base_dir = file_path.parent.resolve()  # noqa: SLF001 - used by resolve()
    if unknown:
        config.warnings.append(
            "ignored unknown config keys: " + ", ".join(unknown)
        )
    config.database = str(raw.get("database", config.database))
    config.output_dir = str(raw.get("output_dir", config.output_dir))
    hosts = raw.get("hosts_file")
    config.hosts_file = str(hosts) if hosts else None
    config.file_paths = _source_paths(raw, "file_paths")
    owners = raw.get("owners_file")
    config.owners_file = str(owners) if owners else None
    config.windows_json = _source_paths(raw, "windows_json")
    config.linux_json = _source_paths(raw, "linux_json")
    config.adcs_csv = [_adcs(item) for item in _source_list(raw, "adcs_csv")]
    config.tls_timeout_seconds = float(raw.get("tls_timeout_seconds", config.tls_timeout_seconds))
    config.horizon_days = int(raw.get("horizon_days", config.horizon_days))
    config.warn_days = int(raw.get("warn_days", config.warn_days))
    config.crit_days = int(raw.get("crit_days", config.crit_days))
    config.weak_rsa_bits = int(raw.get("weak_rsa_bits", config.weak_rsa_bits))
    config.max_validity_days = int(raw.get("max_validity_days", config.max_validity_days))
    if config.max_validity_days < 0:
        raise ValueError("max_validity_days must be 0 (off) or a positive number of days")
    config.notify_within_days = int(raw.get("notify_within_days", config.notify_within_days))
    webhook = raw.get("webhook")
    if webhook is None:
        webhook = {}
    if not isinstance(webhook, dict):
        raise ValueError("webhook must be a mapping")
    enabled = webhook.get("enabled", False)
    if not isinstance(enabled, bool):
        raise ValueError("webhook.enabled must be a boolean")
    config.webhook_enabled = enabled
    config.webhook_url = str(webhook.get("url") or "")
    config.webhook_format = str(webhook.get("format") or "generic")
    only_on_change = webhook.get("only_on_change", False)
    if not isinstance(only_on_change, bool):
        raise ValueError("webhook.only_on_change must be a boolean")
    config.webhook_only_on_change = only_on_change
    return config


def _source_list(raw: dict, name: str) -> list:
    value = raw.get(name)
    if value is None:
        return []
    if not isinstance(value, list):
        raise ValueError(f"{name} must be a list")
    return value


def _source_paths(raw: dict, name: str) -> list[str]:
    items = _source_list(raw, name)
    for index, item in enumerate(items, start=1):
        if not isinstance(item, str) or not item.strip():
            raise ValueError(f"{name} entry {index} must be a non-empty path string")
    return items


def _adcs(item) -> AdcsSource:
    if isinstance(item, str):
        return AdcsSource(path=item)
    if isinstance(item, dict) and item.get("path"):
        return AdcsSource(path=str(item["path"]), issuer=str(item.get("issuer") or ""))
    raise ValueError("adcs_csv entries must be a path or {path, issuer}")
