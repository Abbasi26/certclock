"""Persist webhook notification levels for change-only delivery."""

from __future__ import annotations

import hashlib
import json
import os
from dataclasses import dataclass
from pathlib import Path
import tempfile
from typing import Callable

from certclock.models import Report

_VERSION = 1
_LEVELS = {"OK", "WARN", "CRIT"}
_CONTEXT_KEYS = {
    "crit_days",
    "warn_days",
    "notify_within_days",
    "target_hash",
}


@dataclass(frozen=True, order=True)
class NotificationChange:
    fingerprint: str
    previous: str | None
    current: str

    def to_dict(self) -> dict[str, str | None]:
        return {
            "fingerprint": self.fingerprint,
            "previous": self.previous,
            "current": self.current,
        }


@dataclass
class NotificationPlan:
    state_path: Path
    context: dict[str, int | str]
    levels: dict[str, str]
    changes: list[NotificationChange]
    needs_save: bool

    def document(self) -> dict:
        return {"version": _VERSION, "context": self.context, "levels": self.levels}


def notification_state_path(database: str | Path) -> Path:
    path = Path(database)
    return path.with_name(f"{path.name}.notify-state.json")


def plan_notification(
    report: Report,
    database: str | Path,
    url: str,
    webhook_format: str,
) -> NotificationPlan:
    _validate_report(report)
    if report.gaps:
        raise RuntimeError(
            "change-only notification rejected an incomplete collection; nothing was sent or saved"
        )
    path = notification_state_path(database)
    context = _context(report, url, webhook_format)
    stored = _load(path)
    previous = stored["levels"] if stored and stored["context"] == context else {}
    levels = {
        cert.fingerprint: _level(cert.days_remaining, report.crit_days, report.warn_days)
        for cert in report.certificates
    }
    changes = []
    for fingerprint, current in sorted(levels.items()):
        old = previous.get(fingerprint)
        if (old is None and current != "OK") or (old is not None and old != current):
            changes.append(NotificationChange(fingerprint, old, current))
    desired = {"version": _VERSION, "context": context, "levels": levels}
    return NotificationPlan(path, context, levels, changes, stored != desired)


def save_notification_state(plan: NotificationPlan) -> None:
    if not plan.needs_save:
        return
    plan.state_path.parent.mkdir(parents=True, exist_ok=True)
    temporary: Path | None = None
    try:
        descriptor, name = tempfile.mkstemp(
            prefix=f".{plan.state_path.name}.",
            suffix=".tmp",
            dir=plan.state_path.parent,
        )
        temporary = Path(name)
        with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
            json.dump(plan.document(), handle, indent=2, sort_keys=True)
            handle.write("\n")
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temporary, plan.state_path)
    except OSError as exc:
        raise RuntimeError(f"could not save notification state {plan.state_path}: {exc}") from exc
    finally:
        if temporary is not None:
            temporary.unlink(missing_ok=True)


def deliver_notification(
    plan: NotificationPlan,
    url: str,
    payload: dict,
    sender: Callable[[str, dict], int],
) -> int | None:
    if not plan.changes:
        save_notification_state(plan)
        return None
    status = sender(url, payload)
    if not 200 <= status < 300:
        raise RuntimeError(f"webhook returned HTTP {status}; notification state was not saved")
    save_notification_state(plan)
    return status


def _level(days_remaining: int, crit_days: int, warn_days: int) -> str:
    if days_remaining <= crit_days:
        return "CRIT"
    if days_remaining <= warn_days:
        return "WARN"
    return "OK"


def _context(report: Report, url: str, webhook_format: str) -> dict[str, int | str]:
    target = hashlib.sha256(f"{url}\0{webhook_format}".encode()).hexdigest()
    return {
        "crit_days": report.crit_days,
        "warn_days": report.warn_days,
        "notify_within_days": report.notify_within_days,
        "target_hash": target,
    }


def _validate_report(report: Report) -> None:
    if not 0 <= report.crit_days <= report.warn_days <= report.notify_within_days:
        raise ValueError(
            "change-only notification requires 0 <= crit_days <= warn_days <= notify_within_days"
        )


def _load(path: Path) -> dict | None:
    if not path.exists():
        return None
    try:
        document = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, json.JSONDecodeError) as exc:
        raise ValueError(f"could not read notification state {path}: {exc}") from exc
    if (
        not isinstance(document, dict)
        or type(document.get("version")) is not int
        or document["version"] != _VERSION
    ):
        raise ValueError(f"notification state {path} has an unsupported schema version")
    context = document.get("context")
    levels = document.get("levels")
    if not isinstance(context, dict) or not isinstance(levels, dict):
        raise ValueError(f"notification state {path} is invalid")
    numeric = ("crit_days", "warn_days", "notify_within_days")
    if (
        set(context) != _CONTEXT_KEYS
        or any(type(context.get(key)) is not int for key in numeric)
        or not isinstance(context.get("target_hash"), str)
        or len(context["target_hash"]) != 64
    ):
        raise ValueError(f"notification state {path} has an invalid context")
    if any(not isinstance(key, str) or value not in _LEVELS for key, value in levels.items()):
        raise ValueError(f"notification state {path} contains an invalid level")
    return document
