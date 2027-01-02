"""`certclock check` exit codes and the Markdown report."""

from __future__ import annotations

import datetime as dt
import json
from pathlib import Path

import pytest

from certclock.check import EXIT_CRIT, EXIT_ERROR, EXIT_OK, EXIT_WARN, run_check
from certclock.cli import main
from certclock.dates import utcnow
from certclock.localtls import LocalTlsServer
from certclock.mint import mint


def _cert_file(directory: Path, name: str, days: int) -> Path:
    now = utcnow()
    minted = mint(
        name,
        not_before=now - dt.timedelta(days=5),
        not_after=now + dt.timedelta(days=days, hours=12),
    )
    path = directory / f"{name}.pem"
    path.write_bytes(minted.pem)
    return path


def test_check_ok_when_everything_is_far_out(tmp_path: Path, capsys):
    _cert_file(tmp_path, "far.example.test", 200)
    assert main(["check", "--path", str(tmp_path)]) == EXIT_OK
    out = capsys.readouterr().out
    assert out.startswith("OK: 1 certificates")


def test_check_warn_only_fails_with_fail_on_warn(tmp_path: Path, capsys):
    _cert_file(tmp_path, "soon.example.test", 20)
    assert main(["check", "--path", str(tmp_path)]) == EXIT_OK
    assert main(["check", "--path", str(tmp_path), "--fail-on", "warn"]) == EXIT_WARN
    out = capsys.readouterr().out
    assert "WARN" in out and "soon.example.test" in out


def test_check_crit_and_expired_fail(tmp_path: Path, capsys):
    _cert_file(tmp_path, "soon.example.test", 20)
    _cert_file(tmp_path, "gone.example.test", -3)
    assert main(["check", "--path", str(tmp_path), "--format", "json"]) == EXIT_CRIT
    document = json.loads(capsys.readouterr().out)
    assert document["status"] == "crit"
    assert document["exit_code"] == EXIT_CRIT
    names = [item["common_name"] for item in document["flagged"]]
    assert names == ["gone.example.test", "soon.example.test"]
    assert document["flagged"][0]["days_remaining"] < 0


def test_check_fail_on_never_always_exits_zero(tmp_path: Path):
    _cert_file(tmp_path, "gone.example.test", -3)
    assert main(["check", "--path", str(tmp_path), "--fail-on", "never"]) == EXIT_OK


def test_check_custom_thresholds(tmp_path: Path):
    _cert_file(tmp_path, "mid.example.test", 45)
    assert main(["check", "--path", str(tmp_path), "--fail-on", "warn"]) == EXIT_OK
    assert main(["check", "--path", str(tmp_path), "--warn-days", "60", "--fail-on", "warn"]) == EXIT_WARN
    assert main(["check", "--path", str(tmp_path), "--warn-days", "60", "--crit-days", "50"]) == EXIT_CRIT


def test_check_usage_errors_exit_3(tmp_path: Path, capsys):
    assert main(["check"]) == EXIT_ERROR
    assert main(["check", "--path", str(tmp_path), "--warn-days", "5", "--crit-days", "10"]) == EXIT_ERROR
    assert main(["check", "--host", "bad:port:x"]) == EXIT_ERROR
    assert "certclock:" in capsys.readouterr().err


def test_check_hosts_file_reuses_load_hosts(tmp_path: Path, capsys):
    _cert_file(tmp_path, "far.example.test", 200)
    hosts = tmp_path / "hosts.txt"
    hosts.write_text(
        "# comment\n127.0.0.1:443 far.example.test\n", encoding="utf-8"
    )
    assert main(["check", "--hosts-file", str(hosts), "--timeout", "5"]) == EXIT_OK
    assert "far.example.test" in capsys.readouterr().out


def test_check_hosts_file_and_host_are_mutually_exclusive(tmp_path: Path, capsys):
    _cert_file(tmp_path, "far.example.test", 200)
    hosts = tmp_path / "hosts.txt"
    hosts.write_text("127.0.0.1:443 far.example.test\n", encoding="utf-8")
    with pytest.raises(SystemExit) as exc_info:
        main(["check", "--hosts-file", str(hosts), "--host", "x.example.test:443"])
    assert exc_info.value.code == 2
    assert "not allowed" in capsys.readouterr().err.lower()


def test_check_hosts_file_missing_file_errors(tmp_path: Path, capsys):
    assert main(["check", "--hosts-file", str(tmp_path / "nope.txt")]) == EXIT_ERROR
    assert "certclock:" in capsys.readouterr().err


def test_check_unreadable_db_exits_3(tmp_path: Path, capsys):
    """check --db with a non-SQLite file returns exit 3 and prints error."""
    not_a_db = tmp_path / "not_a_db.txt"
    not_a_db.write_text("this is not a sqlite database", encoding="utf-8")

    code = main(["check", "--db", str(not_a_db)])
    assert code == EXIT_ERROR
    err = capsys.readouterr().err
    assert "certclock:" in err
    # Should not raise an unhandled exception
    assert "Traceback" not in err


def test_check_reads_loopback_tls(tmp_path: Path, capsys):
    now = utcnow()
    minted = mint(
        "edge.example.test",
        not_before=now - dt.timedelta(days=1),
        not_after=now + dt.timedelta(days=3, hours=1),
    )
    with LocalTlsServer(minted.pem, minted.key_pem) as server:
        code = main(["check", "--host", f"127.0.0.1:{server.port} edge.example.test", "--timeout", "5"])
    assert code == EXIT_CRIT
    assert "edge.example.test" in capsys.readouterr().out


def test_check_reads_smtp_starttls(capsys, smtp_server, monkeypatch):
    from certclock.collectors import tls

    now = utcnow()
    minted = mint(
        "mail.example.test",
        not_before=now - dt.timedelta(days=1),
        not_after=now + dt.timedelta(days=3, hours=1),
    )
    monkeypatch.setattr(tls.shutil, "which", lambda _name: None)
    with smtp_server(minted) as server:
        code = main(
            [
                "check",
                "--host",
                f"smtp://127.0.0.1:{server.port} mail.example.test",
                "--timeout",
                "2",
            ]
        )
    assert code == EXIT_CRIT
    assert "mail.example.test" in capsys.readouterr().out


def test_check_against_existing_db_with_markdown(tmp_path: Path, capsys):
    demo = tmp_path / "demo"
    assert main(["demo", "--offline", "--out", str(demo)]) == 0
    capsys.readouterr()
    db_path = demo / "certclock.db"
    db_size = db_path.stat().st_size
    db_mtime = db_path.stat().st_mtime
    assert main(["check", "--db", str(db_path), "--format", "markdown"]) == EXIT_CRIT
    out = capsys.readouterr().out
    assert out.startswith("# CertClock report")
    assert "| Expired |" in out
    assert "| CRIT |" in out
    # DB unchanged
    assert db_path.stat().st_size == db_size
    assert db_path.stat().st_mtime == db_mtime


def test_check_markdown_shows_gate_status(tmp_path: Path, capsys):
    """check --format markdown prints a one-line gate summary (label + exit code)."""
    # Zertifikat innerhalb der crit-Tage (7 Tage) -> CRIT, exit 2
    _cert_file(tmp_path, "soon.example.test", 5)
    db = tmp_path / "demo.db"
    assert main(["collect", "files", "--db", str(db), "--path", str(tmp_path / "soon.example.test.pem")]) == 0
    capsys.readouterr()

    code = main(["check", "--db", str(db), "--format", "markdown"])
    assert code == EXIT_CRIT
    out = capsys.readouterr().out
    lines = out.splitlines()
    assert lines[0] == "# CertClock report"
    assert lines[1] == "**certclock check: CRIT** (exit 2) — 1 certificates"

    # OK-Fall: Ablauf weit in der Zukunft -> OK, exit 0
    ok_db = tmp_path / "ok.db"
    _cert_file(tmp_path, "far.example.test", 200)
    assert main(["collect", "files", "--db", str(ok_db), "--path", str(tmp_path / "far.example.test.pem")]) == 0
    capsys.readouterr()
    code = main(["check", "--db", str(ok_db), "--format", "markdown"])
    assert code == EXIT_OK
    out = capsys.readouterr().out
    lines = out.splitlines()
    assert lines[0] == "# CertClock report"
    assert lines[1] == "**certclock check: OK** (exit 0) — 1 certificates"


def test_check_markdown_limit_option(tmp_path: Path, capsys):
    """check --format markdown --limit N limits the certificate table."""
    # Create 5 certificates: 3 within 30 days (WARN), 2 beyond (OK)
    for i in range(5):
        _cert_file(tmp_path, f"cert{i}.example.test", 10 + i * 10)
    db = tmp_path / "limit.db"
    paths = [str(tmp_path / f"cert{i}.example.test.pem") for i in range(5)]
    # collect files requires --path for each file
    collect_args = ["collect", "files", "--db", str(db)]
    for p in paths:
        collect_args.extend(["--path", p])
    assert main(collect_args) == 0
    capsys.readouterr()

    # Limit to 2 certificates
    code = main(["check", "--db", str(db), "--format", "markdown", "--limit", "2"])
    assert code == EXIT_OK
    out = capsys.readouterr().out
    # Should have 2 certificate rows total (first 2 in sorted order)
    cert_rows = [line for line in out.splitlines() if line.startswith(("| WARN |", "| OK |"))]
    assert len(cert_rows) == 2, f"Expected 2 cert rows, got {len(cert_rows)}: {cert_rows}"
    # Should show the "more certificates not shown" note
    assert "3 more certificates not shown" in out

    # Limit 0 = unlimited
    capsys.readouterr()
    code = main(["check", "--db", str(db), "--format", "markdown", "--limit", "0"])
    assert code == EXIT_OK
    out = capsys.readouterr().out
    cert_rows = [line for line in out.splitlines() if line.startswith(("| WARN |", "| OK |"))]
    assert len(cert_rows) == 5, f"Expected 5 cert rows, got {len(cert_rows)}"
    assert "more certificates not shown" not in out


def test_report_writes_markdown_file(tmp_path: Path):
    demo = tmp_path / "demo"
    assert main(["demo", "--offline", "--out", str(demo)]) == 0
    out = tmp_path / "out"
    assert main(["report", "--db", str(demo / "certclock.db"), "--out", str(out)]) == 0
    text = (out / "report.md").read_text(encoding="utf-8")
    assert "## Certificates by expiry" in text
    assert "BEGIN" not in text


def test_markdown_escapes_pipes_and_limits_rows(tmp_path: Path):
    from certclock.outputs.markdown import render_markdown
    from certclock.models import Report, ReportCert

    now = utcnow()

    def cert(i: int) -> ReportCert:
        return ReportCert(
            fingerprint=f"{i:064x}", serial="1", subject=f"CN=a|b{i}", subject_cn=f"a|b{i}",
            issuer="CN=x", not_before=now, not_after=now + dt.timedelta(days=i), days_remaining=i,
            bucket="later", sans=[], key_type="ec", key_size=256, signature_algorithm="sha256",
            self_signed=True, is_ca=False, owner=None, service=None, owner_note=None,
            dependency_note=None, problems=[], sources=[],
        )

    report = Report(now, [cert(100 + i) for i in range(5)], [], [], 90, 30, 7, 30)
    text = render_markdown(report, limit=2)
    assert "a\\|b100" in text
    assert "3 more certificates not shown" in text


@pytest.mark.parametrize("fmt", ["text", "json", "markdown", "checkmk", "prometheus"])
def test_check_formats_do_not_leak_keys(tmp_path: Path, capsys, fmt: str):
    now = utcnow()
    minted = mint("bundle.example.test", not_before=now, not_after=now + dt.timedelta(days=2))
    (tmp_path / "bundle.pem").write_bytes(minted.pem + minted.key_pem)
    main(["check", "--path", str(tmp_path), "--format", fmt])
    assert "PRIVATE KEY" not in capsys.readouterr().out


def test_markdown_report_shows_issuer_column(tmp_path: Path, capsys):
    """The report table names the issuing CA and marks it when it expires first."""
    from certclock.inventory import Inventory
    from certclock.outputs.markdown import render_markdown
    from certclock.pipeline import build_report
    from certclock.config import Config

    now = utcnow()
    issuing = mint(
        "Example Laboratory Issuing CA",
        not_before=now - dt.timedelta(days=10),
        not_after=now + dt.timedelta(days=20),
        is_ca=True,
    )
    leaf = mint(
        "leaf.example.test",
        not_before=now - dt.timedelta(days=5),
        not_after=now + dt.timedelta(days=120),
        issuer=issuing,
    )
    config = Config(database="", horizon_days=90, warn_days=30, crit_days=7, notify_within_days=30, weak_rsa_bits=2048)
    config._base_dir = Path.cwd()  # noqa: SLF001
    with Inventory(tmp_path / "out.db") as inventory:
        from certclock.models import CollectionResult, Observation

        inventory.ingest(
            CollectionResult(
                observations=[
                    Observation(source="file", detail="leaf.pem", der=leaf.der),
                    Observation(source="file", detail="ca.pem", der=issuing.der),
                ],
                replaced_sources=("file",),
            ),
            now,
        )
        report = build_report(inventory, config, now)
    text = render_markdown(report)
    assert "| Status | Common name | Issuer |" in text
    assert "Example Laboratory Issuing CA (expires first)" in text
    assert "leaf.example.test" in text


def test_check_format_checkmk_matches_checkmk_command(tmp_path: Path, capsys):
    """check --format checkmk produces the same output as the checkmk command."""
    demo = tmp_path / "demo"
    assert main(["demo", "--offline", "--out", str(demo)]) == 0
    capsys.readouterr()
    db_path = demo / "certclock.db"

    # Run check --format checkmk with --fail-on never to match checkmk's always-0 behavior
    code_check = main(["check", "--db", str(db_path), "--format", "checkmk", "--fail-on", "never"])
    out_check = capsys.readouterr().out

    # Run checkmk command
    code_checkmk = main(["checkmk", "--db", str(db_path)])
    out_checkmk = capsys.readouterr().out

    assert code_check == code_checkmk == EXIT_OK
    assert out_check == out_checkmk
    assert "CertClock summary" in out_check
    assert "expires_in_days=" in out_check


def test_check_format_prometheus(tmp_path: Path, capsys):
    """check --format prometheus emits Prometheus textfile metrics and exits 0."""
    demo = tmp_path / "demo"
    assert main(["demo", "--offline", "--out", str(demo)]) == 0
    capsys.readouterr()
    db_path = demo / "certclock.db"

    code = main(["check", "--db", str(db_path), "--format", "prometheus", "--fail-on", "never"])
    assert code == EXIT_OK
    out = capsys.readouterr().out
    assert "# HELP certclock_certificates Certificates in the latest local snapshot." in out
    assert 'certclock_certificates{bucket="total"}' in out
    assert "# HELP certclock_certificate_days_remaining Days until expiry. Negative means expired." in out
    assert "certclock_certificate_days_remaining{" in out
    assert "# HELP certclock_certificate_problem 1 when the certificate has this finding." in out
    assert "certclock_certificate_problem{" in out


def test_check_invalid_format_rejected(tmp_path: Path, capsys):
    """Invalid --format value is rejected by argparse (exit 2)."""
    _cert_file(tmp_path, "far.example.test", 200)
    try:
        main(["check", "--path", str(tmp_path), "--format", "invalid"])
    except SystemExit as e:
        assert e.code == 2  # argparse exits with 2 for invalid choices
    err = capsys.readouterr().err
    assert "invalid choice" in err or "unrecognized" in err


def test_check_db_read_only_no_host_path(tmp_path: Path, capsys):
    """--db alone reads production DB and never writes to it."""
    prod_db = tmp_path / "prod.db"
    _cert_file(tmp_path, "prod.example.test", 200)
    assert main(["collect", "files", "--db", str(prod_db), "--path", str(tmp_path / "prod.example.test.pem")]) == 0
    prod_size = prod_db.stat().st_size
    prod_mtime = prod_db.stat().st_mtime

    # Run check --db only
    assert main(["check", "--db", str(prod_db)]) == EXIT_OK

    # DB unchanged
    assert prod_db.stat().st_size == prod_size
    assert prod_db.stat().st_mtime == prod_mtime


def test_check_db_with_host_does_not_write_prod_db(tmp_path: Path, capsys):
    """--db with --host merges in memory; production DB untouched."""
    prod_db = tmp_path / "prod.db"
    _cert_file(tmp_path, "prod.example.test", 200)
    assert main(["collect", "files", "--db", str(prod_db), "--path", str(tmp_path / "prod.example.test.pem")]) == 0
    prod_size = prod_db.stat().st_size
    prod_mtime = prod_db.stat().st_mtime

    now = utcnow()
    minted = mint("edge.example.test", not_before=now - dt.timedelta(days=1), not_after=now + dt.timedelta(days=3))
    with LocalTlsServer(minted.pem, minted.key_pem) as server:
        code = main(["check", "--db", str(prod_db), "--host", f"127.0.0.1:{server.port} edge.example.test", "--timeout", "5"])
    assert code == EXIT_CRIT  # edge cert is within 7 days

    # Production DB unchanged
    assert prod_db.stat().st_size == prod_size
    assert prod_db.stat().st_mtime == prod_mtime


def test_check_db_with_path_does_not_write_prod_db(tmp_path: Path, capsys):
    """--db with --path merges in memory; production DB untouched."""
    prod_db = tmp_path / "prod.db"
    _cert_file(tmp_path, "prod.example.test", 200)
    assert main(["collect", "files", "--db", str(prod_db), "--path", str(tmp_path / "prod.example.test.pem")]) == 0
    prod_size = prod_db.stat().st_size

    _cert_file(tmp_path, "soon.example.test", 20)
    assert main(["check", "--db", str(prod_db), "--path", str(tmp_path / "soon.example.test.pem"), "--fail-on", "warn"]) == EXIT_WARN

    assert prod_db.stat().st_size == prod_size


def test_check_db_merge_preserves_both_gaps_and_warnings(tmp_path: Path):
    """Gaps and warnings from both prod and temp DB appear in report."""
    prod_db = tmp_path / "prod.db"
    _cert_file(tmp_path, "prod.example.test", 200)
    assert main(["collect", "files", "--db", str(prod_db), "--path", str(tmp_path / "prod.example.test.pem")]) == 0

    # Unreachable host to create a gap in temp collection
    bad_host = "127.0.0.1:9999"
    outcome = run_check(db=str(prod_db), hosts=[bad_host], paths=[], fail_on="never", timeout=0.1)
    report = outcome.report

    # Prod cert present
    assert any(c.subject_cn == "prod.example.test" for c in report.certificates)
    # Gap from unreachable host present
    assert any(g.source == "tls" and bad_host in g.detail for g in report.gaps)


def test_check_db_merge_preserves_prod_and_adhoc_warnings(tmp_path: Path):
    """Warnings from both prod DB and ad-hoc collection appear in merged report."""
    prod_db = tmp_path / "prod.db"

    # Create a production DB with a warning AND a valid cert in a single collect
    # (so the warning isn't replaced by a second collect)
    bad_pem_prod = tmp_path / "bad_prod.pem"
    bad_pem_prod.write_text("not a certificate", encoding="utf-8")
    _cert_file(tmp_path, "prod.example.test", 200)
    # Collect both the bad file and the valid cert in one go
    assert main([
        "collect", "files", "--db", str(prod_db),
        "--path", str(bad_pem_prod),
        "--path", str(tmp_path / "prod.example.test.pem"),
    ]) == 0

    # Now run check with --db and a different bad PEM via --path (ad-hoc warning)
    bad_pem_adhoc = tmp_path / "bad_adhoc.pem"
    bad_pem_adhoc.write_text("also not a certificate", encoding="utf-8")

    outcome = run_check(db=str(prod_db), hosts=[], paths=[str(bad_pem_adhoc)], fail_on="never")
    report = outcome.report

    # Both warnings should appear in the merged report
    warning_messages = report.warnings
    assert any("bad_prod.pem" in w and "no certificates found" in w for w in warning_messages), f"Prod warning missing: {warning_messages}"
    assert any("bad_adhoc.pem" in w and "no certificates found" in w for w in warning_messages), f"Ad-hoc warning missing: {warning_messages}"


def test_check_db_merge_preserves_prod_warning_and_adhoc_gap(tmp_path: Path):
    """Production DB warning and ad-hoc gap both appear in merged report."""
    prod_db = tmp_path / "prod.db"

    # Create a production DB with a warning AND a valid cert in a single collect
    bad_pem_prod = tmp_path / "bad_prod.pem"
    bad_pem_prod.write_text("not a certificate", encoding="utf-8")
    _cert_file(tmp_path, "prod.example.test", 200)
    assert main([
        "collect", "files", "--db", str(prod_db),
        "--path", str(bad_pem_prod),
        "--path", str(tmp_path / "prod.example.test.pem"),
    ]) == 0

    # Now run check with --db and an unreachable host (ad-hoc gap)
    bad_host = "127.0.0.1:9999"
    outcome = run_check(db=str(prod_db), hosts=[bad_host], paths=[], fail_on="never", timeout=0.1)
    report = outcome.report

    # Prod warning should appear
    warning_messages = report.warnings
    assert any("bad_prod.pem" in w and "no certificates found" in w for w in warning_messages), f"Prod warning missing: {warning_messages}"

    # Ad-hoc gap should appear
    gap_details = [g.detail for g in report.gaps]
    assert any(bad_host in d for d in gap_details), f"Ad-hoc gap missing: {gap_details}"


def test_check_without_db_still_uses_temp_db(tmp_path: Path, capsys):
    """No --db: current behaviour unchanged (temp DB only)."""
    _cert_file(tmp_path, "far.example.test", 200)
    assert main(["check", "--path", str(tmp_path)]) == EXIT_OK
    out = capsys.readouterr().out
    assert out.startswith("OK: 1 certificates")


def test_check_db_and_path_same_pem_deduplicated(tmp_path: Path):
    """Same PEM in DB and passed via --path -> exactly 1 row, total 1."""
    prod_db = tmp_path / "prod.db"
    now = utcnow()
    minted = mint("same.example.test", not_before=now - dt.timedelta(days=5), not_after=now + dt.timedelta(days=100))
    pem_path = tmp_path / "same.example.test.pem"
    pem_path.write_bytes(minted.pem)

    assert main(["collect", "files", "--db", str(prod_db), "--path", str(pem_path)]) == 0

    # Run check with --db and --path pointing to the same PEM
    outcome = run_check(db=str(prod_db), hosts=[], paths=[str(pem_path)], fail_on="never")
    report = outcome.report

    # Should have exactly 1 certificate
    assert len(report.certificates) == 1
    assert report.summary()["total"] == 1
    cert = report.certificates[0]
    assert cert.subject_cn == "same.example.test"
    # Should have a file observation with the PEM path as detail
    file_sources = [obs for obs in cert.sources if obs.source == "file"]
    assert len(file_sources) == 1
    assert file_sources[0].detail == str(pem_path)


def test_check_db_file_and_host_same_cert_merged(tmp_path: Path):
    """File row in DB plus live --host serving same cert -> 1 row with both file and tls observations."""
    prod_db = tmp_path / "prod.db"
    now = utcnow()
    minted = mint("merged.example.test", not_before=now - dt.timedelta(days=5), not_after=now + dt.timedelta(days=100))
    pem_path = tmp_path / "merged.example.test.pem"
    pem_path.write_bytes(minted.pem)

    # Put cert in DB via file collector
    assert main(["collect", "files", "--db", str(prod_db), "--path", str(pem_path)]) == 0

    # Serve same cert via TLS
    with LocalTlsServer(minted.pem, minted.key_pem) as server:
        outcome = run_check(
            db=str(prod_db),
            hosts=[f"127.0.0.1:{server.port} merged.example.test"],
            paths=[],
            fail_on="never",
            timeout=5,
        )
    report = outcome.report

    # Should have exactly 1 certificate
    assert len(report.certificates) == 1
    cert = report.certificates[0]
    assert cert.subject_cn == "merged.example.test"
    # Observations should contain both file and tls sources
    source_types = {obs.source for obs in cert.sources}
    assert "file" in source_types
    assert "tls" in source_types


def test_check_db_tls_rows_unchanged_after_adhoc_host(tmp_path: Path):
    """Existing tls rows in DB stay unchanged after check --db --host <other host>."""
    import sqlite3

    prod_db = tmp_path / "prod.db"
    now = utcnow()

    # Create a cert in DB via TLS collector (write hosts file first)
    minted = mint("prod-tls.example.test", not_before=now - dt.timedelta(days=5), not_after=now + dt.timedelta(days=100))
    with LocalTlsServer(minted.pem, minted.key_pem) as server:
        hosts_file = tmp_path / "hosts.txt"
        hosts_file.write_text(f"127.0.0.1:{server.port} prod-tls.example.test\n")
        assert main(["collect", "tls", "--db", str(prod_db), "--hosts", str(hosts_file), "--timeout", "5"]) == 0

    # Capture the DB state before check
    prod_db_bytes_before = prod_db.read_bytes()
    with sqlite3.connect(prod_db) as conn:
        conn.row_factory = sqlite3.Row
        obs_before = conn.execute("SELECT * FROM observations WHERE source = 'tls'").fetchall()
        certs_before = conn.execute("SELECT * FROM certificates").fetchall()

    # Run check with --db and a DIFFERENT host (unreachable to create a gap)
    bad_host = "127.0.0.1:9999"
    run_check(db=str(prod_db), hosts=[bad_host], paths=[], fail_on="never", timeout=0.1)

    # DB should be unchanged
    prod_db_bytes_after = prod_db.read_bytes()
    assert prod_db_bytes_after == prod_db_bytes_before

    with sqlite3.connect(prod_db) as conn:
        conn.row_factory = sqlite3.Row
        obs_after = conn.execute("SELECT * FROM observations WHERE source = 'tls'").fetchall()
        certs_after = conn.execute("SELECT * FROM certificates").fetchall()

    # Row counts should match
    assert len(obs_after) == len(obs_before)
    assert len(certs_after) == len(certs_before)
    # Content should match
    for before, after in zip(obs_before, obs_after):
        assert dict(before) == dict(after)
    for before, after in zip(certs_before, certs_after):
        assert dict(before) == dict(after)


def test_check_db_prod_gap_and_adhoc_warning_both_appear(tmp_path: Path):
    """A production gap/warning still appears next to an ad-hoc warning."""
    prod_db = tmp_path / "prod.db"

    # Create a prod DB with a gap (unreachable host during collect)
    bad_host_prod = "127.0.0.1:9998"
    hosts_file = tmp_path / "hosts_prod.txt"
    hosts_file.write_text(f"{bad_host_prod}\n")
    assert main(["collect", "tls", "--db", str(prod_db), "--hosts", str(hosts_file), "--timeout", "0.1"]) == 0

    # Now run check with --db and a DIFFERENT bad host (ad-hoc gap)
    bad_host_adhoc = "127.0.0.1:9999"
    outcome = run_check(db=str(prod_db), hosts=[bad_host_adhoc], paths=[], fail_on="never", timeout=0.1)
    report = outcome.report

    # Should have gaps from both prod and ad-hoc
    gap_details = [g.detail for g in report.gaps]
    assert any(bad_host_prod in d for d in gap_details), f"Prod gap missing: {gap_details}"
    assert any(bad_host_adhoc in d for d in gap_details), f"Ad-hoc gap missing: {gap_details}"


def test_check_db_path_leaf_with_issuer_in_db_gets_issuer_expires_first(tmp_path: Path):
    """A --path leaf whose issuer exists only in --db still gets the issuer_expires_first finding."""
    prod_db = tmp_path / "prod.db"
    now = utcnow()

    # Create an issuer CA in the prod DB (expires soon)
    issuer = mint(
        "Test Issuing CA",
        is_ca=True,
        key="ec",
        path_length=0,
        sans=[],
        not_before=now - dt.timedelta(days=10),
        not_after=now + dt.timedelta(days=5),  # Expires in 5 days (before leaf)
    )
    issuer_pem_path = tmp_path / "issuer.pem"
    issuer_pem_path.write_bytes(issuer.pem)
    assert main(["collect", "files", "--db", str(prod_db), "--path", str(issuer_pem_path)]) == 0

    # Create a leaf cert that depends on the issuer, valid longer
    leaf = mint(
        "leaf.example.test",
        issuer=issuer,
        not_before=now - dt.timedelta(days=1),
        not_after=now + dt.timedelta(days=30),  # Leaf expires in 30 days
    )
    leaf_pem_path = tmp_path / "leaf.pem"
    leaf_pem_path.write_bytes(leaf.pem)

    # Run check with --db (has issuer) and --path (has leaf only)
    outcome = run_check(db=str(prod_db), hosts=[], paths=[str(leaf_pem_path)], fail_on="never")
    report = outcome.report

    # Find the leaf cert
    leaf_certs = [c for c in report.certificates if c.subject_cn == "leaf.example.test"]
    assert len(leaf_certs) == 1
    leaf_cert = leaf_certs[0]

    # Should have issuer_expires_first problem
    problem_codes = {p.code for p in leaf_cert.problems}
    assert "issuer_expires_first" in problem_codes, f"Missing issuer_expires_first: {problem_codes}"


def test_require_complete_rejects_empty_inventory_but_emits_json(tmp_path, capsys):
    assert main(["check", "--path", str(tmp_path)]) == EXIT_OK
    capsys.readouterr()
    code = main(["check", "--path", str(tmp_path), "--require-complete", "--format", "json"])
    captured = capsys.readouterr()
    assert code == EXIT_ERROR
    assert "no certificates collected" in captured.err
    document = json.loads(captured.out)
    assert document["input_complete"] is False
    assert document["status"] == "incomplete"
    assert document["exit_code"] == EXIT_ERROR


def test_require_complete_detects_a_skipped_file_even_with_good_input(tmp_path, capsys):
    _cert_file(tmp_path, "ok.example.test", 50)
    (tmp_path / "unreadable.pem").write_text("not a certificate", encoding="utf-8")
    code = main([
        "check", "--path", str(tmp_path), "--require-complete", "--fail-on", "never",
        "--format", "json",
    ])
    captured = capsys.readouterr()
    assert code == EXIT_ERROR
    assert "collection warning" in captured.err
    document = json.loads(captured.out)
    assert document["summary"]["total"] == 1
    assert document["input_complete"] is False
    assert document["warning_count"] == 1
    assert "warnings" not in document
    assert "unreadable.pem" not in captured.out


def test_require_complete_preserves_expiry_threshold_for_complete_input(tmp_path, capsys):
    path = _cert_file(tmp_path, "soon.example.test", 4)
    assert main(["check", "--path", str(path), "--require-complete", "--format", "json"]) == EXIT_CRIT
    captured = capsys.readouterr()
    assert captured.err == ""
    assert json.loads(captured.out)["input_complete"] is True


def test_require_complete_rejects_gap_even_when_a_certificate_was_collected(tmp_path, monkeypatch):
    from certclock.models import CollectionResult, Gap

    monkeypatch.setattr(
        "certclock.check.TlsCollector.collect",
        lambda self: CollectionResult(
            gaps=[Gap("tls", "missing.example.test:443", "synthetic timeout")],
            replaced_sources=("tls",),
        ),
    )
    path = _cert_file(tmp_path, "ok.example.test", 50)
    result = run_check(
        db=None, paths=[str(path)], hosts=["missing.example.test:443"], require_complete=True
    )
    assert result.report.summary()["total"] == 1
    assert result.exit_code == EXIT_ERROR

@pytest.mark.parametrize("fmt", ["text", "markdown", "json"])
def test_strict_check_renders_incomplete_status_without_hiding_expiry(tmp_path, capsys, fmt):
    _cert_file(tmp_path, "expired.example.test", -3)
    (tmp_path / "skipped.pem").write_text("no certificate material\n", encoding="utf-8")
    code = main(["check", "--path", str(tmp_path), "--require-complete", "--format", fmt])
    captured = capsys.readouterr()
    assert code == EXIT_ERROR
    assert "incomplete inventory" in captured.err
    assert "expired.example.test" in captured.out
    if fmt == "json":
        document = json.loads(captured.out)
        assert document["status"] == "incomplete"
        assert document["certificate_status"] == "crit"
        assert document["input_complete"] is False
        assert document["summary"]["total"] == 1
        assert document["flagged"][0]["status"] == "crit"
    elif fmt == "markdown":
        assert "**certclock check: INCOMPLETE** (exit 3)" in captured.out
    else:
        assert captured.out.startswith("INCOMPLETE: 1 certificates")


def test_nonstrict_check_preserves_healthy_json_status_and_shape(tmp_path, capsys):
    _cert_file(tmp_path, "healthy.example.test", 200)
    assert main(["check", "--path", str(tmp_path), "--format", "json"]) == EXIT_OK
    document = json.loads(capsys.readouterr().out)
    assert document["status"] == "ok"
    assert document["input_complete"] is True
    assert "certificate_status" not in document
