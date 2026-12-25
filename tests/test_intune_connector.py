import datetime as dt
import json
from pathlib import Path

import pytest

from certclock.cli import main
from certclock.intune_connector import EVENTS, evaluate, load_export

EXAMPLE = Path(__file__).resolve().parents[1] / "examples" / "intune-connector.json"
NOW = dt.datetime(2026, 11, 3, 6, 0, tzinfo=dt.timezone.utc)


def _doc(*events, errors=None):
    return {
        "collector": "certclock-intune-connector",
        "version": 1,
        "host": "unit.example.test",
        "hours": 168,
        "collected_at": "2026-11-03T06:00:00Z",
        "events": [{"id": i, "time_created": t} for i, t in events],
        "errors": errors or [],
    }


def test_example_is_a_failure():
    health = evaluate(load_export(EXAMPLE), NOW)
    assert health.status == "failure"
    assert health.exit_code == 2
    assert health.last_health_event.event_id == 5002
    assert health.failures == {1052: 1, 5002: 1}
    assert health.retries == {4009: 1, 5001: 1}


def test_healthy_connector_is_ok():
    health = evaluate(_doc((5001, "2026-11-03T04:00:00Z"), (5000, "2026-11-03T05:00:00Z"), (4006, "2026-11-03T05:10:00Z")), NOW)
    assert health.status == "ok"
    assert health.exit_code == 0
    assert health.reasons == []


def test_newest_health_retry_is_a_warning():
    health = evaluate(_doc((5000, "2026-11-03T04:00:00Z"), (5001, "2026-11-03T05:00:00Z")), NOW)
    assert health.status == "warning"


@pytest.mark.parametrize(("other_id", "expected_status", "expected_exit"), [(5001, "warning", 1), (5002, "failure", 2)])
@pytest.mark.parametrize("reverse", [False, True])
def test_tied_health_uploads_are_order_independent(tmp_path, capsys, other_id, expected_status, expected_exit, reverse):
    events = [(5000, "2026-11-03T05:00:00Z"), (other_id, "2026-11-03T05:00:00Z")]
    if reverse:
        events.reverse()
    path = tmp_path / "tied.json"
    path.write_text(json.dumps(_doc(*events)), encoding="utf-8")
    code = main(["intune-connector", "--path", str(path), "--as-of", "2026-11-03T06:00:00Z", "--format", "json"])
    out = json.loads(capsys.readouterr().out)
    assert code == expected_exit
    assert out["status"] == expected_status
    assert out["last_health_event"]["id"] == other_id
    assert any("highest severity used" in warning for warning in out["warnings"])


def test_tied_historical_health_uploads_do_not_override_newer_success():
    health = evaluate(_doc((5002, "2026-11-03T04:00:00Z"), (5000, "2026-11-03T04:00:00Z"), (5000, "2026-11-03T05:00:00Z")), NOW)
    assert health.status == "ok"
    assert not health.warnings


def test_no_health_event_is_a_warning():
    health = evaluate(_doc((4006, "2026-11-03T05:10:00Z")), NOW)
    assert health.status == "warning"
    assert "no health upload event" in health.reasons[0]


def test_failures_outside_the_window_are_ignored():
    health = evaluate(_doc((1052, "2026-11-01T01:00:00Z"), (5000, "2026-11-03T05:00:00Z")), NOW, window_hours=24)
    assert health.status == "ok"
    health = evaluate(_doc((1052, "2026-11-01T01:00:00Z"), (5000, "2026-11-03T05:00:00Z")), NOW, window_hours=72)
    assert health.status == "failure"


def test_unknown_ids_are_ignored_but_bad_rows_warn():
    doc = _doc((5000, "2026-11-03T05:00:00Z"), (9999, "2026-11-03T05:01:00Z"))
    assert evaluate(doc, NOW).status == "ok"
    doc["events"].append({"id": "x"})
    health = evaluate(doc, NOW)
    assert health.status == "warning"
    assert health.unknown_ids == [9999]
    assert health.warnings


def test_export_errors_are_a_warning():
    health = evaluate(_doc((5000, "2026-11-03T05:00:00Z"), errors=["access denied"]), NOW)
    assert health.status == "warning"


def test_wrong_document_is_refused(tmp_path):
    path = tmp_path / "other.json"
    path.write_text(json.dumps({"collector": "certclock-windows-store"}), encoding="utf-8")
    with pytest.raises(ValueError):
        load_export(path)


def test_event_table_matches_learn_ranges():
    for event_id, (name, kind) in EVENTS.items():
        assert 1000 <= event_id <= 5999
        assert kind in {"success", "info", "retry", "failure"}
        if "Failure" in name or name.endswith("SaveToDiskFailed"):
            assert kind == "failure", name
        if "FailedAttempt" in name or "AttemptFailed" in name:
            assert kind == "retry", name


def test_cli_json(capsys):
    code = main(["intune-connector", "--path", str(EXAMPLE), "--as-of", "2026-11-03T06:00:00Z", "--format", "json"])
    assert code == 2
    out = json.loads(capsys.readouterr().out)
    assert out["status"] == "failure"
    assert out["last_health_event"]["name"] == "HealthMessageUploadFailure"
    assert out["source"].startswith("https://learn.microsoft.com/")
    assert out["status_scope"] == "local_connector_events"
    assert out["collected_at"] == "2026-11-03T06:00:00Z"


def test_cli_text(capsys):
    code = main(["intune-connector", "--path", str(EXAMPLE), "--as-of", "2026-11-03T06:00:00Z"])
    assert code == 2
    assert "FAILURE" in capsys.readouterr().out

@pytest.mark.parametrize(
    ("updates", "warning"),
    [
        ({"events": 42}, "events are missing or not an array"),
        ({"events": False}, "events are missing or not an array"),
        ({"events": None}, "events are missing or not an array"),
        ({"hours": 12}, "does not declare coverage"),
        ({"collected_at": None}, "collection timestamp is missing or invalid"),
        ({"collected_at": "2026-11-03T06:00:00"}, "collection timestamp is missing or invalid"),
        ({"collected_at": "2026-11-01T06:00:00Z"}, "does not observe the last 5 minutes"),
        ({"collected_at": "2026-11-03T05:30:00Z"}, "does not observe the last 5 minutes"),
        ({"errors": False}, "read-error list is missing or invalid"),
        ({"errors": {}}, "read-error list is missing or invalid"),
        ({"errors": ""}, "read-error list is missing or invalid"),
        ({"collected_at": "2026-11-03T04:59:59Z"}, "events dated after collection"),
        ({"collected_at": "2026-11-03T06:01:00Z"}, "collected after the evaluation time"),
        ({"version": True}, "version is missing or unsupported"),
    ],
)
def test_incomplete_or_inconsistent_export_never_reports_ok(updates, warning):
    doc = _doc((5000, "2026-11-03T05:00:00Z"))
    doc.update(updates)
    health = evaluate(doc, NOW)
    assert health.status == "warning"
    assert any(warning in item for item in health.warnings)


def test_stale_success_warns_but_recent_success_is_ok():
    stale = evaluate(_doc((5000, "2026-11-02T05:59:59Z")), NOW)
    assert stale.exit_code == 1
    assert "no successful health upload in the last 24 h" in stale.reasons
    assert evaluate(_doc((5000, "2026-11-02T06:00:00Z")), NOW).exit_code == 0


def test_collection_grace_boundary():
    doc = _doc((5000, "2026-11-03T05:30:00Z"))
    doc["collected_at"] = "2026-11-03T05:55:00Z"
    assert evaluate(doc, NOW).exit_code == 0
    doc["collected_at"] = "2026-11-03T05:54:59Z"
    assert evaluate(doc, NOW).exit_code == 1


@pytest.mark.parametrize("output_format", ["text", "json"])
def test_cli_partial_export_preserves_failure_and_redacts_raw_errors(tmp_path, capsys, output_format):
    path = tmp_path / "intune.json"
    document = _doc((5002, "2026-11-03T05:00:00Z"), errors=["private-identity@example.test"])
    document["events"].append({"id": True, "time_created": "2026-11-03T05:30:00Z"})
    path.write_text(json.dumps(document), encoding="utf-8")
    code = main(["intune-connector", "--path", str(path), "--as-of", "2026-11-03T06:00:00Z", "--format", output_format])
    assert code == 2
    output = capsys.readouterr().out
    assert "private-identity" not in output
    assert "details omitted" in output
    assert "no valid id" in output


def test_cli_stale_export_returns_warning(tmp_path, capsys):
    path = tmp_path / "intune.json"
    path.write_text(json.dumps(_doc((5000, "2026-11-01T05:00:00Z"))), encoding="utf-8")
    code = main(["intune-connector", "--path", str(path), "--as-of", "2026-11-03T06:00:00Z", "--format", "json"])
    assert code == 1
    assert json.loads(capsys.readouterr().out)["status"] == "warning"
