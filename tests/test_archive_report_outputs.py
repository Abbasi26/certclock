"""Focused output regressions from the December portfolio review."""
import csv
import datetime as dt
import io

from certclock.models import Problem, Report, ReportCert
from certclock.outputs.checkmk import render_checkmk
from certclock.outputs.prometheus import render_prometheus
from certclock.outputs.tabular import render_csv


def _make_cert(
    *,
    fp: str = "a" * 64,
    cn: str = "app.example.test",
    days: int = 10,
    owner: str | None = None,
    sans: list[str] | None = None,
    problems: list[Problem] | None = None,
) -> ReportCert:
    now = dt.datetime(2026, 12, 19, tzinfo=dt.timezone.utc)
    return ReportCert(
        fingerprint=fp,
        serial="1",
        subject=f"CN={cn}",
        subject_cn=cn,
        issuer="CN=Test CA",
        not_before=now - dt.timedelta(days=1),
        not_after=now + dt.timedelta(days=days),
        days_remaining=days,
        bucket="within_30",
        sans=sans if sans is not None else [cn],
        key_type="rsa",
        key_size=2048,
        signature_algorithm="sha256",
        self_signed=False,
        is_ca=False,
        owner=owner,
        service=None,
        owner_note=None,
        dependency_note=None,
        problems=problems or [],
        sources=[],
    )


def _make_report(certs: list[ReportCert]) -> Report:
    now = dt.datetime(2026, 12, 19, tzinfo=dt.timezone.utc)
    return Report(
        generated_at=now,
        certificates=certs,
        gaps=[],
        warnings=[],
        horizon_days=90,
        warn_days=30,
        crit_days=7,
        notify_within_days=30,
    )


def test_csv_neutralizes_formulas_and_keeps_numbers():
    cert = _make_cert(cn="  =SUM(A1:A2)", owner="\n@cmd", days=-3)
    row = next(csv.DictReader(io.StringIO(render_csv(_make_report([cert])))))
    assert row["common_name"].startswith("'")
    assert row["owner"].startswith("'")
    assert row["days_remaining"] == "-3"
    assert row["key_size"] == "2048"


def test_prometheus_dedupes_problems_and_strips_cr():
    cert = _make_cert(
        cn="host\r\nname",
        problems=[
            Problem("weak_key", "RSA 1024"),
            Problem("weak_key", "RSA 1024 duplicate"),
        ],
    )
    text = render_prometheus(_make_report([cert]))
    assert "\r" not in text
    assert text.count('certclock_certificate_problem{') == 1


def test_checkmk_truncates_cn_before_fingerprint_suffix():
    long_cn = "a" * 95
    c1 = _make_cert(fp="11111111" + "0" * 56, cn=long_cn)
    c2 = _make_cert(fp="22222222" + "0" * 56, cn=long_cn)
    text = render_checkmk(_make_report([c1, c2]))
    assert "11111111" in text
    assert "22222222" in text
    for line in text.splitlines()[1:]:
        service = line.split('"')[1]
        assert len(service) <= len("Cert ") + 80

