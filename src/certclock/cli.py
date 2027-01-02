"""Command line for CertClock. Collection is read-only; only --send transmits anything."""

from __future__ import annotations

import argparse
import json
import math
import sqlite3
import sys
from importlib.resources import files
from pathlib import Path

from certclock import __version__
from certclock.collectors.adcs import AdcsCollector
from certclock.collectors.files import FileCollector
from certclock.collectors.linux_json import LinuxJsonCollector
from certclock.collectors.tls import TlsCollector
from certclock.collectors.windows_store import WindowsStoreCollector
from certclock.config import Config, load_config
from certclock.dates import parse_datetime, utcnow
from certclock.demo import format_summary, run_demo
from certclock.hosts import load_hosts
from certclock.intune_connector import evaluate as evaluate_intune
from certclock.intune_connector import format_text as format_intune
from certclock.intune_connector import load_export as load_intune_export
from certclock.inventory import Inventory
from certclock.notify_state import deliver_notification, plan_notification
from certclock.outputs import report_paths, write_reports
from certclock.outputs.checkmk import render_checkmk
from certclock.outputs.webhook import payload_for, preview_document, send_webhook
from certclock.pipeline import build_report, scan

_BUNDLED = (
    "Get-CertClockStore.ps1",
    "Get-CertClockIntuneConnector.ps1",
    "collect_linux_certs.py",
    "certclock-linux.yml",
)


def main(argv: list[str] | None = None) -> int:
    parser = _parser()
    args = parser.parse_args(argv)
    try:
        return args.func(args)
    except (OSError, ValueError, RuntimeError, sqlite3.Error) as exc:
        print(f"certclock: {exc}", file=sys.stderr)
        return 1


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="certclock",
        description=(
            "Agentless certificate expiry radar. Reads certificates from TLS "
            "endpoints, files, Windows store exports, ADCS CSV, and Linux JSON, "
            "then puts them on one local timeline."
        ),
    )
    parser.add_argument("--version", action="version", version=f"certclock {__version__}")
    commands = parser.add_subparsers(dest="command", required=True)

    demo = commands.add_parser("demo", help="render a fictional inventory in under a minute")
    demo.add_argument("--out", default="certclock-demo", help="output directory")
    demo.add_argument(
        "--offline",
        action="store_true",
        help="skip the loopback TLS servers and use files plus imports only",
    )
    demo.set_defaults(func=_cmd_demo)

    scan_cmd = commands.add_parser("scan", help="collect everything in a config file and write reports")
    scan_cmd.add_argument("--config", required=True)
    scan_cmd.add_argument(
        "--send",
        action="store_true",
        help="after writing the preview, POST the webhook (off unless you pass this)",
    )
    scan_cmd.add_argument(
        "--only-on-change",
        action="store_true",
        help="send only new certificate levels and later level changes",
    )
    scan_cmd.set_defaults(func=_cmd_scan)

    report = commands.add_parser("report", help="write reports from an existing inventory")
    _add_report_args(report)
    report.set_defaults(func=_cmd_report)

    checkmk = commands.add_parser("checkmk", help="print a Checkmk local check to stdout")
    _add_db_args(checkmk)
    checkmk.set_defaults(func=_cmd_checkmk)

    check = commands.add_parser(
        "check",
        help="pass/fail gate for CI or cron: exit 2 on CRIT/expired, 1 on WARN with --fail-on warn",
    )
    check.add_argument("--db", default=None, help="read an existing inventory")
    host_group = check.add_mutually_exclusive_group()
    host_group.add_argument(
        "--host",
        action="append",
        default=[],
        help="host[:port] [sni], smtp://host[:port] [sni] or imap://host[:port] [sni] (defaults: 443/25/143); repeatable",
    )
    host_group.add_argument(
        "--hosts-file", default=None, help="read TLS or SMTP STARTTLS endpoints from a hosts file"
    )
    check.add_argument("--path", action="append", default=[], help="certificate file or directory; repeatable")
    check.add_argument("--owners", default=None)
    check.add_argument("--warn-days", type=int, default=30)
    check.add_argument("--crit-days", type=int, default=7)
    check.add_argument(
        "--max-validity-days",
        type=int,
        default=100,
        help="flag end-entity certificates valid for longer than this; 0 turns it off",
    )
    check.add_argument("--timeout", type=_positive_timeout, default=8.0)
    check.add_argument(
        "--require-complete",
        action="store_true",
        help="exit 3 if the inventory is empty or has collection gaps or warnings",
    )
    check.add_argument("--fail-on", default="crit", choices=("warn", "crit", "never"))
    check.add_argument("--format", default="text", choices=("text", "json", "markdown", "checkmk", "prometheus"))
    check.add_argument(
        "--limit",
        type=_nonnegative_int,
        default=50,
        help="maximum certificates in markdown table (default: 50; 0 means unlimited)",
    )
    check.set_defaults(func=_cmd_check)

    notify = commands.add_parser("notify", help="preview or send a webhook")
    _add_db_args(notify)
    notify.add_argument("--url", default="")
    notify.add_argument("--format", default="generic", choices=("generic", "slack", "teams"))
    mode = notify.add_mutually_exclusive_group(required=True)
    mode.add_argument("--preview", action="store_true")
    mode.add_argument("--send", action="store_true", help="POST the payload. Implies a preview on stdout first.")
    notify.add_argument(
        "--only-on-change",
        action="store_true",
        help="send only new certificate levels and later level changes",
    )
    notify.set_defaults(func=_cmd_notify)

    collect = commands.add_parser("collect", help="read TLS endpoints or certificate files into the inventory")
    collect_sub = collect.add_subparsers(dest="kind", required=True)
    tls = collect_sub.add_parser("tls")
    _add_db_args(tls, with_thresholds=False)
    tls.add_argument("--hosts", required=True)
    tls.add_argument("--timeout", type=_positive_timeout, default=8.0)
    tls.add_argument("--fresh", action="store_true")
    tls.set_defaults(func=_cmd_collect_tls)
    files_cmd = collect_sub.add_parser("files")
    _add_db_args(files_cmd, with_thresholds=False)
    files_cmd.add_argument("--path", action="append", required=True)
    files_cmd.add_argument("--fresh", action="store_true")
    files_cmd.set_defaults(func=_cmd_collect_files)

    import_cmd = commands.add_parser("import", help="import a collector export")
    import_sub = import_cmd.add_subparsers(dest="kind", required=True)
    windows = import_sub.add_parser("windows")
    _add_import_args(windows)
    windows.set_defaults(func=_cmd_import_windows)
    adcs = import_sub.add_parser("adcs")
    _add_import_args(adcs)
    adcs.add_argument("--issuer", default="", help="issuer DN used when the CSV has none")
    adcs.set_defaults(func=_cmd_import_adcs)
    linux = import_sub.add_parser("linux")
    _add_import_args(linux)
    linux.set_defaults(func=_cmd_import_linux)

    intune = commands.add_parser(
        "intune-connector",
        help="rate a Certificate Connector for Microsoft Intune event export: exit 2 on failure, 1 on warning",
    )
    intune.add_argument("--path", required=True, help="JSON written by Get-CertClockIntuneConnector.ps1")
    intune.add_argument("--window-hours", type=int, default=24)
    intune.add_argument("--format", default="text", choices=("text", "json"))
    intune.add_argument("--as-of", default="", help="evaluate as of this UTC time (ISO-8601) instead of now")
    intune.set_defaults(func=_cmd_intune_connector)

    export = commands.add_parser("export-collectors", help="copy the PowerShell and Ansible collectors")
    export.add_argument("--dest", required=True)
    export.set_defaults(func=_cmd_export)
    return parser


def _add_db_args(parser: argparse.ArgumentParser, *, with_thresholds: bool = True) -> None:
    parser.add_argument("--db", required=True)
    parser.add_argument("--owners", default=None)
    if with_thresholds:
        parser.add_argument("--horizon-days", type=int, default=90)
        parser.add_argument("--warn-days", type=int, default=30)
        parser.add_argument("--crit-days", type=int, default=7)
        parser.add_argument("--within", type=int, default=30, help="notification window in days")
        parser.add_argument("--weak-rsa-bits", type=int, default=2048)
        parser.add_argument(
            "--max-validity-days",
            type=int,
            default=100,
            help="flag end-entity certificates valid for longer than this; 0 turns it off",
        )


def _add_report_args(parser: argparse.ArgumentParser) -> None:
    _add_db_args(parser)
    parser.add_argument("--out", required=True)
    parser.add_argument(
        "--limit",
        type=_nonnegative_int,
        default=50,
        help="maximum certificates in report.md (default: 50; 0 means unlimited)",
    )


def _positive_timeout(value: str) -> float:
    try:
        seconds = float(value)
    except ValueError:
        raise argparse.ArgumentTypeError("must be a finite number of seconds greater than zero") from None
    if not math.isfinite(seconds) or seconds <= 0:
        raise argparse.ArgumentTypeError("must be a finite number of seconds greater than zero")
    return seconds


def _nonnegative_int(value: str) -> int:
    parsed = int(value)
    if parsed < 0:
        raise argparse.ArgumentTypeError("must be a non-negative integer")
    return parsed


def _add_import_args(parser: argparse.ArgumentParser) -> None:
    _add_db_args(parser, with_thresholds=False)
    parser.add_argument("path")
    parser.add_argument("--fresh", action="store_true", help="wipe the inventory before this import")


def _cmd_demo(args: argparse.Namespace) -> int:
    result = run_demo(args.out, live=not args.offline)
    sys.stdout.write(format_summary(result))
    if result.elapsed_seconds > 60:
        print("certclock: demo exceeded 60 seconds", file=sys.stderr)
        return 1
    return 0


def _cmd_scan(args: argparse.Namespace) -> int:
    config = load_config(args.config)
    result = scan(config, send=args.send, only_on_change=args.only_on_change)
    _print_scan(
        result.report,
        result.files,
        result.webhook_sent,
        config,
        result.webhook_reason,
    )
    return 0


def _cmd_report(args: argparse.Namespace) -> int:
    _require_db(args.db)
    database = Path(args.db)
    resolved_db = database.resolve()
    for target in report_paths(args.out).values():
        matches_db = target.resolve() == resolved_db
        if not matches_db:
            try:
                matches_db = target.samefile(database)
            except FileNotFoundError:
                pass
        if matches_db:
            raise ValueError(f"report output would overwrite the inventory database: {target}")
    report = _load_report(args)
    files = write_reports(report, args.out, markdown_limit=args.limit)
    _print_paths(files)
    return 0


def _cmd_checkmk(args: argparse.Namespace) -> int:
    if not Path(args.db).is_file():
        # Checkmk local check: state 3 (UNKNOWN) instead of a silent OK on an empty inventory.
        sys.stdout.write(f'3 "CertClock summary" - UNKNOWN - database not found: {args.db}\n')
        return 0
    try:
        report = _load_report(args)
    except sqlite3.Error:
        sys.stdout.write('3 "CertClock summary" - UNKNOWN - cannot read inventory database\n')
        return 0
    sys.stdout.write(render_checkmk(report))
    return 0


def _cmd_check(args: argparse.Namespace) -> int:
    from certclock.check import EXIT_ERROR, input_issues, render, run_check

    try:
        outcome = run_check(
            db=args.db,
            hosts=args.host,
            paths=args.path,
            owners=args.owners,
            warn_days=args.warn_days,
            crit_days=args.crit_days,
            max_validity_days=args.max_validity_days,
            timeout=args.timeout,
            fail_on=args.fail_on,
            hosts_file=args.hosts_file,
            require_complete=args.require_complete,
        )
    except (OSError, ValueError, RuntimeError, sqlite3.Error) as exc:
        print(f"certclock: {exc}", file=sys.stderr)
        return EXIT_ERROR
    sys.stdout.write(render(outcome, args.format, limit=args.limit))
    if args.require_complete and outcome.exit_code == EXIT_ERROR:
        print("certclock: incomplete inventory: " + "; ".join(input_issues(outcome.report)), file=sys.stderr)
    return outcome.exit_code


def _cmd_notify(args: argparse.Namespace) -> int:
    report = _load_report(args)
    plan = None
    if args.only_on_change:
        plan = plan_notification(report, args.db, args.url, args.format)
    preview = preview_document(report, changes=plan.changes if plan is not None else None)
    print(json.dumps(preview, indent=2))
    if not args.send:
        print("webhook_sent: no")
        return 0
    url = args.url
    if not url:
        raise RuntimeError("pass --url to send. Nothing was sent.")
    payload = payload_for(
        report, args.format, changes=plan.changes if plan is not None else None
    )
    if plan is not None:
        status = deliver_notification(plan, url, payload, send_webhook)
        if status is None:
            print("webhook_sent: no (unchanged)")
            return 0
    else:
        status = send_webhook(url, payload)
        if not 200 <= status < 300:
            raise RuntimeError(f"webhook returned HTTP {status}")
    print(f"webhook_sent: yes\nhttp_status: {status}")
    return 0


def _cmd_collect_tls(args: argparse.Namespace) -> int:
    collector = TlsCollector(load_hosts(args.hosts), timeout=args.timeout)
    return _ingest(args.db, args.fresh, collector)


def _cmd_collect_files(args: argparse.Namespace) -> int:
    return _ingest(args.db, args.fresh, FileCollector(args.path))


def _cmd_import_windows(args: argparse.Namespace) -> int:
    return _ingest(args.db, args.fresh, WindowsStoreCollector([args.path]))


def _cmd_import_adcs(args: argparse.Namespace) -> int:
    return _ingest(args.db, args.fresh, AdcsCollector([{"path": args.path, "issuer": args.issuer}]))


def _cmd_import_linux(args: argparse.Namespace) -> int:
    return _ingest(args.db, args.fresh, LinuxJsonCollector([args.path]))


def _cmd_intune_connector(args: argparse.Namespace) -> int:
    now = parse_datetime(args.as_of) if args.as_of else utcnow()
    health = evaluate_intune(load_intune_export(args.path), now, window_hours=args.window_hours)
    if args.format == "json":
        print(json.dumps(health.to_dict(), indent=2))
    else:
        print(format_intune(health))
    return health.exit_code


def _cmd_export(args: argparse.Namespace) -> int:
    destination = Path(args.dest)
    destination.mkdir(parents=True, exist_ok=True)
    bundled = files("certclock").joinpath("bundled")
    exports = [(destination / name, bundled.joinpath(name).read_bytes()) for name in _BUNDLED]
    missing = set()
    for target, content in exports:
        if target.is_symlink() or (
            target.exists() and (not target.is_file() or target.read_bytes() != content)
        ):
            raise ValueError(f"refusing to overwrite {target}; choose a different --dest")
        if not target.exists():
            missing.add(target)
    for target, content in exports:
        if target in missing:
            with target.open("xb") as output:
                output.write(content)
            if target.suffix == ".py":
                target.chmod(0o755)
        print(target)
    return 0


def _ingest(database: str, fresh: bool, collector) -> int:
    with Inventory(database) as inventory:
        result = collector.collect()
        if fresh:
            inventory.replace_snapshot([result], utcnow())
        else:
            inventory.ingest(result, utcnow())
        count = len(inventory.certificates())
        warnings = inventory.warnings()
    print(f"certificates: {count}")
    for warning in warnings:
        print(f"warning: {warning}", file=sys.stderr)
    return 0


def _require_db(path: str) -> None:
    if not Path(path).is_file():
        raise ValueError(f"database not found: {path} (run certclock scan or collect first)")


def _load_report(args: argparse.Namespace):
    _require_db(args.db)
    config = Config(
        database=args.db,
        owners_file=getattr(args, "owners", None),
        horizon_days=getattr(args, "horizon_days", 90),
        warn_days=getattr(args, "warn_days", 30),
        crit_days=getattr(args, "crit_days", 7),
        notify_within_days=getattr(args, "within", 30),
        weak_rsa_bits=getattr(args, "weak_rsa_bits", 2048),
        max_validity_days=getattr(args, "max_validity_days", 100),
    )
    config._base_dir = Path.cwd()  # noqa: SLF001
    with Inventory(args.db) as inventory:
        return build_report(inventory, config, utcnow())


def _print_scan(
    report, files, sent: bool, config: Config, reason: str | None = None
) -> None:
    summary = report.summary()
    print(f"certificates: {summary['total']}")
    print(f"expired: {summary['expired']}")
    print(f"within_7: {summary['within_7']}")
    print(f"within_30: {summary['within_30']}")
    print(f"within_90: {summary['within_90']}")
    print(f"later: {summary['later']}")
    _print_paths(files)
    if sent:
        print("webhook_sent: yes")
    elif reason == "unchanged":
        print("webhook_sent: no (unchanged)")
    elif config.webhook_enabled:
        print("webhook_sent: no (pass --send to transmit the preview)")
    else:
        print("webhook_sent: no")
    for warning in report.warnings:
        print(f"warning: {warning}", file=sys.stderr)


def _print_paths(files: dict[str, Path]) -> None:
    for label, path in files.items():
        print(f"{label}: {path}")
