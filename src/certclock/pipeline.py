"""Run collectors, explain the inventory, and write reports."""

from __future__ import annotations

import datetime as dt
from dataclasses import dataclass
from pathlib import Path

from certclock.config import Config
from certclock.dates import utcnow
from certclock.explain import explain
from certclock.hosts import load_hosts
from certclock.inventory import Inventory
from certclock.models import Report
from certclock.notify_state import (
    NotificationPlan,
    deliver_notification,
    plan_notification,
)
from certclock.outputs import write_reports
from certclock.outputs.webhook import payload_for, send_webhook
from certclock.owners import assign_owners, load_owners


@dataclass
class ScanResult:
    report: Report
    files: dict[str, Path]
    webhook_sent: bool
    database: Path
    webhook_reason: str | None = None


def scan(
    config: Config,
    *,
    send: bool = False,
    only_on_change: bool = False,
    now: dt.datetime | None = None,
) -> ScanResult:
    """Replace the database with one read-only collection, then write reports.

    ``send`` is the only switch that contacts a webhook. The preview file is
    written either way and is not transmitted on its own.
    """

    moment = now or utcnow()
    database = Path(config.resolve(config.database) or config.database)
    output_dir = Path(config.resolve(config.output_dir) or config.output_dir)
    collectors = collectors_from_config(config)
    with Inventory(database) as inventory:
        inventory.wipe()
        for warning in config.warnings:
            inventory.add_warning("config", warning)
            inventory.conn.commit()
        for collector in collectors:
            inventory.ingest(collector.collect(), moment)
        report = build_report(inventory, config, moment)
        change_mode = only_on_change or config.webhook_only_on_change
        plan = None
        if change_mode:
            plan = plan_notification(
                report, database, config.webhook_url, config.webhook_format
            )
        files = write_reports(
            report,
            output_dir,
            webhook_changes=plan.changes if plan is not None else None,
        )
        sent = False
        reason = None
        if send:
            sent = _send(config, report, plan)
            if plan is not None and not sent:
                reason = "unchanged"
    return ScanResult(
        report=report,
        files=files,
        webhook_sent=sent,
        database=database,
        webhook_reason=reason,
    )


def build_report(inventory: Inventory, config: Config, now: dt.datetime) -> Report:
    rules = []
    owners_file = config.resolve(config.owners_file)
    if owners_file:
        rules = load_owners(owners_file)
    stored = inventory.certificates()
    rows = explain(
        stored,
        now,
        weak_rsa_bits=config.weak_rsa_bits,
        max_validity_days=config.max_validity_days,
        owners=assign_owners(stored, rules),
    )
    return Report(
        generated_at=now,
        certificates=rows,
        gaps=inventory.gaps(),
        warnings=inventory.warnings(),
        horizon_days=config.horizon_days,
        warn_days=config.warn_days,
        crit_days=config.crit_days,
        notify_within_days=config.notify_within_days,
    )


def collectors_from_config(config: Config) -> list:
    from certclock.collectors.adcs import AdcsCollector
    from certclock.collectors.files import FileCollector
    from certclock.collectors.linux_json import LinuxJsonCollector
    from certclock.collectors.tls import TlsCollector
    from certclock.collectors.windows_store import WindowsStoreCollector

    collectors = []
    if config.hosts_file:
        hosts_path = config.resolve(config.hosts_file)
        collectors.append(
            TlsCollector(load_hosts(hosts_path or ""), timeout=config.tls_timeout_seconds)
        )
    if config.file_paths:
        collectors.append(FileCollector([config.resolve(path) or path for path in config.file_paths]))
    if config.windows_json:
        collectors.append(
            WindowsStoreCollector([config.resolve(path) or path for path in config.windows_json])
        )
    if config.adcs_csv:
        collectors.append(
            AdcsCollector(
                [
                    {"path": config.resolve(item.path) or item.path, "issuer": item.issuer}
                    for item in config.adcs_csv
                ]
            )
        )
    if config.linux_json:
        collectors.append(
            LinuxJsonCollector([config.resolve(path) or path for path in config.linux_json])
        )
    return collectors


def _send(config: Config, report: Report, plan: NotificationPlan | None = None) -> bool:
    if not config.webhook_enabled or not config.webhook_url:
        raise RuntimeError(
            "webhook is off. Set webhook.enabled and webhook.url, or pass --url. "
            "Nothing was sent."
        )
    payload = payload_for(
        report,
        config.webhook_format,
        changes=plan.changes if plan is not None else None,
    )
    if plan is not None:
        status = deliver_notification(plan, config.webhook_url, payload, send_webhook)
        return status is not None
    status = send_webhook(config.webhook_url, payload)
    if not 200 <= status < 300:
        raise RuntimeError(f"webhook returned HTTP {status}")
    return True
