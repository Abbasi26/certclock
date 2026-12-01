from __future__ import annotations

import datetime as dt
import json
from pathlib import Path

import pytest

from certclock.models import Report, ReportCert
from certclock.notify_state import NotificationChange, plan_notification, save_notification_state


def _cert(fingerprint: str, days: int, now: dt.datetime) -> ReportCert:
    return ReportCert(
        fingerprint=fingerprint,
        serial="1",
        subject=f"CN={fingerprint}",
        subject_cn=fingerprint,
        issuer="CN=issuer.example.test",
        not_before=now - dt.timedelta(days=1),
        not_after=now + dt.timedelta(days=days),
        days_remaining=days,
        bucket="later",
        sans=[],
        key_type="EC",
        key_size=256,
        signature_algorithm="sha256",
        self_signed=False,
        is_ca=False,
        owner=None,
        service=None,
        owner_note=None,
        dependency_note=None,
        problems=[],
        sources=[],
    )


def _report(now: dt.datetime, *certs: ReportCert) -> Report:
    return Report(
        generated_at=now,
        certificates=list(certs),
        gaps=[],
        warnings=[],
        horizon_days=90,
        warn_days=30,
        crit_days=7,
        notify_within_days=30,
    )


def test_first_run_reports_warning_and_seeds_all_observed_levels(tmp_path: Path, now: dt.datetime):
    database = tmp_path / "certclock.db"
    report = _report(now, _cert("warn", 20, now), _cert("ok", 40, now))

    plan = plan_notification(report, database, "https://hooks.example.test/certclock", "generic")

    assert plan.changes == [NotificationChange("warn", None, "WARN")]
    save_notification_state(plan)
    document = json.loads(plan.state_path.read_text(encoding="utf-8"))
    assert document["levels"] == {"ok": "OK", "warn": "WARN"}


def test_identical_follow_up_is_unchanged(tmp_path: Path, now: dt.datetime):
    database = tmp_path / "certclock.db"
    report = _report(now, _cert("crit", 7, now))
    first = plan_notification(report, database, "https://hooks.example.test/certclock", "generic")
    save_notification_state(first)

    second = plan_notification(report, database, "https://hooks.example.test/certclock", "generic")

    assert second.changes == []
    assert second.needs_save is False


@pytest.mark.parametrize(
    ("previous_days", "current_days", "previous", "current"),
    [
        (40, 30, "OK", "WARN"),
        (40, 7, "OK", "CRIT"),
        (30, 7, "WARN", "CRIT"),
        (7, 30, "CRIT", "WARN"),
        (30, 31, "WARN", "OK"),
        (7, 31, "CRIT", "OK"),
    ],
)
def test_known_level_transitions_are_reported(
    tmp_path: Path,
    now: dt.datetime,
    previous_days: int,
    current_days: int,
    previous: str,
    current: str,
):
    database = tmp_path / "certclock.db"
    initial = plan_notification(
        _report(now, _cert("certificate", previous_days, now)),
        database,
        "https://hooks.example.test/certclock",
        "generic",
    )
    save_notification_state(initial)

    plan = plan_notification(
        _report(now, _cert("certificate", current_days, now)),
        database,
        "https://hooks.example.test/certclock",
        "generic",
    )

    assert plan.changes == [NotificationChange("certificate", previous, current)]


@pytest.mark.parametrize(
    ("days", "level"),
    [(-1, "CRIT"), (0, "CRIT"), (7, "CRIT"), (8, "WARN"), (30, "WARN"), (31, "OK")],
)
def test_level_boundaries_follow_days_remaining(
    tmp_path: Path, now: dt.datetime, days: int, level: str
):
    plan = plan_notification(
        _report(now, _cert("certificate", days, now)),
        tmp_path / "certclock.db",
        "https://hooks.example.test/certclock",
        "generic",
    )

    assert plan.levels == {"certificate": level}


def test_changed_context_is_a_new_baseline(tmp_path: Path, now: dt.datetime):
    database = tmp_path / "certclock.db"
    initial = plan_notification(
        _report(now, _cert("certificate", 20, now)),
        database,
        "https://hooks.example.test/one",
        "generic",
    )
    save_notification_state(initial)

    plan = plan_notification(
        _report(now, _cert("certificate", 20, now)),
        database,
        "https://hooks.example.test/two",
        "generic",
    )

    assert plan.changes == [NotificationChange("certificate", None, "WARN")]


def test_missing_certificate_is_removed_without_an_ok_change(tmp_path: Path, now: dt.datetime):
    database = tmp_path / "certclock.db"
    initial = plan_notification(
        _report(now, _cert("gone", 7, now)),
        database,
        "https://hooks.example.test/certclock",
        "generic",
    )
    save_notification_state(initial)

    plan = plan_notification(
        _report(now), database, "https://hooks.example.test/certclock", "generic"
    )

    assert plan.changes == []
    assert plan.needs_save is True
    save_notification_state(plan)
    assert json.loads(plan.state_path.read_text(encoding="utf-8"))["levels"] == {}


def test_invalid_state_and_thresholds_fail_without_overwrite(tmp_path: Path, now: dt.datetime):
    database = tmp_path / "certclock.db"
    state = tmp_path / "certclock.db.notify-state.json"
    state.write_text("not json", encoding="utf-8")
    report = _report(now, _cert("certificate", 7, now))

    with pytest.raises(ValueError, match="notification state"):
        plan_notification(report, database, "https://hooks.example.test/certclock", "generic")
    assert state.read_text(encoding="utf-8") == "not json"

    state.unlink()
    report.crit_days = 31
    with pytest.raises(ValueError, match="crit_days"):
        plan_notification(report, database, "https://hooks.example.test/certclock", "generic")


def test_malformed_state_context_is_rejected(tmp_path: Path, now: dt.datetime):
    database = tmp_path / "certclock.db"
    state = tmp_path / "certclock.db.notify-state.json"
    state.write_text(
        json.dumps({"version": 1, "context": {}, "levels": {}}), encoding="utf-8"
    )

    with pytest.raises(ValueError, match="invalid context"):
        plan_notification(
            _report(now), database, "https://hooks.example.test/certclock", "generic"
        )


def test_collection_gap_rejects_change_detection(tmp_path: Path, now: dt.datetime):
    from certclock.models import Gap

    report = _report(now, _cert("certificate", 7, now))
    report.gaps = [Gap("file", "missing.pem", "unreadable")]

    with pytest.raises(RuntimeError, match="incomplete"):
        plan_notification(
            report,
            tmp_path / "certclock.db",
            "https://hooks.example.test/certclock",
            "generic",
        )
