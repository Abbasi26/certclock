"""Input errors must fail loudly instead of reporting an empty, green inventory."""

from __future__ import annotations

from pathlib import Path

import pytest

from certclock.cli import main


def test_check_missing_path_is_input_error(tmp_path: Path, capsys: pytest.CaptureFixture[str]):
    code = main(["check", "--path", str(tmp_path / "typo.pem")])
    assert code == 3
    assert "--path does not exist" in capsys.readouterr().err


def test_check_missing_db_is_input_error(tmp_path: Path, capsys: pytest.CaptureFixture[str]):
    db = tmp_path / "missing.db"
    code = main(["check", "--db", str(db)])
    assert code == 3
    assert "--db does not exist" in capsys.readouterr().err
    assert not db.exists()


@pytest.mark.parametrize("command", [["report", "--out", "out"], ["notify", "--preview"]])
def test_report_commands_need_existing_db(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], command: list[str]
):
    db = tmp_path / "missing.db"
    argv = [command[0], "--db", str(db), *command[1:]]
    assert main(argv) == 1
    assert "database not found" in capsys.readouterr().err
    assert not db.exists()


def test_checkmk_missing_db_reports_unknown(tmp_path: Path, capsys: pytest.CaptureFixture[str]):
    db = tmp_path / "missing.db"
    assert main(["checkmk", "--db", str(db)]) == 0
    out = capsys.readouterr().out
    assert out.startswith('3 "CertClock summary" - UNKNOWN')
    assert not db.exists()


def test_scan_invalid_yaml_is_clean_error(tmp_path: Path, capsys: pytest.CaptureFixture[str]):
    config = tmp_path / "certclock.yml"
    config.write_text("database: [\n", encoding="utf-8")
    assert main(["scan", "--config", str(config)]) == 1
    err = capsys.readouterr().err
    assert "not valid YAML" in err
    assert "line" in err


@pytest.mark.parametrize(("field", "value", "message"), [
    ("file_paths", "sample.pem", "file_paths must be a list"),
    ("windows_json", "{sample.json: true}", "windows_json must be a list"),
    ("linux_json", "false", "linux_json must be a list"),
    ("adcs_csv", "0", "adcs_csv must be a list"),
    ("file_paths", "[null]", "file_paths entry 1 must be a non-empty path string"),
])
def test_scan_rejects_malformed_source_lists(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], field: str, value: str, message: str
):
    config = tmp_path / "certclock.yml"
    config.write_text(
        f"database: inventory.db\noutput_dir: reports\n{field}: {value}\n", encoding="utf-8"
    )
    assert main(["scan", "--config", str(config)]) == 1
    assert message in capsys.readouterr().err
    assert not (tmp_path / "inventory.db").exists()
    assert not (tmp_path / "reports").exists()


@pytest.mark.parametrize("timeout", ["nan", "inf", "-inf", "0", "-1", "invalid"])
@pytest.mark.parametrize("action", ["check", "collect"])
def test_tls_timeout_must_be_finite_and_positive(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], action: str, timeout: str
):
    db = tmp_path / "inventory.db"
    if action == "check":
        argv = ["check", "--path", str(tmp_path), "--fail-on", "never"]
    else:
        argv = ["collect", "tls", "--hosts", str(tmp_path / "hosts.txt"), "--db", str(db), "--fresh"]
    with pytest.raises(SystemExit) as exc:
        main([*argv, f"--timeout={timeout}"])
    assert exc.value.code == 2
    output = capsys.readouterr()
    assert output.out == ""
    assert "must be a finite number of seconds greater than zero" in output.err
    assert not db.exists()


@pytest.mark.parametrize(("payload", "message"), [
    ("[]", "config must be a mapping"),
    ("false", "config must be a mapping"),
    ("0", "config must be a mapping"),
    ('""', "config must be a mapping"),
    ("1: test", "config keys must be strings"),
    ("webhook: []", "webhook must be a mapping"),
    ("webhook: false", "webhook must be a mapping"),
    ("webhook: 0", "webhook must be a mapping"),
    ('webhook: ""', "webhook must be a mapping"),
    ('webhook: {enabled: "false"}', "webhook.enabled must be a boolean"),
    ("webhook: {enabled: 0}", "webhook.enabled must be a boolean"),
    ("webhook: {enabled: null}", "webhook.enabled must be a boolean"),
])
def test_scan_rejects_malformed_config_before_creating_outputs(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], payload: str, message: str
):
    config = tmp_path / "config.yml"
    config.write_text(payload, encoding="utf-8")
    assert main(["scan", "--config", str(config)]) == 1
    output = capsys.readouterr()
    assert output.out == ""
    assert message in output.err
    assert "Traceback" not in output.err
    assert list(tmp_path.iterdir()) == [config]


@pytest.mark.parametrize("payload", ["", "{}", "webhook: null", "webhook: {enabled: false}"])
def test_scan_accepts_empty_config_and_webhook_defaults(tmp_path: Path, payload: str):
    config = tmp_path / "config.yml"
    config.write_text(payload, encoding="utf-8")
    assert main(["scan", "--config", str(config)]) == 0
    assert (tmp_path / "certclock.db").is_file()
    assert (tmp_path / "certclock-out" / "inventory.json").is_file()


@pytest.mark.parametrize(("payload", "message"), [
    (None, "Linux collector JSON not found"),
    (b"\xff", "could not read Linux collector JSON"),
    (b"{", "invalid JSON"),
    (b'{"host":"demo","error":"export failed"}', "missing certificates field"),
    (b'{"certificates":null}', "expected a certificate list"),
    (b'{"certificates":[],"warnings":true}', "expected a warning list of strings"),
    (b'{"certificates":[false]}', "row 1 is not an object"),
    (b'{"certificates":[{"subject":"CN=demo"}]}', "row 1 is missing subject or expiry"),
])
@pytest.mark.parametrize("fresh", [False, True])
def test_bad_linux_export_does_not_replace_inventory(tmp_path, capsys, payload, message, fresh):
    from certclock.inventory import Inventory

    db = tmp_path / "inventory.db"
    good = tmp_path / "good.json"
    good.write_text(
        '{"certificates":[{"subject":"CN=demo.example.test","issuer":"CN=issuer",'
        '"serial":"42","not_before":"2026-12-01T00:00:00Z",'
        '"not_after":"2027-01-03T00:00:00Z"}]}', encoding="utf-8",
    )
    assert main(["import", "linux", "--db", str(db), str(good)]) == 0
    capsys.readouterr()
    bad = tmp_path / "bad.json"
    if payload is not None:
        bad.write_bytes(payload)
    argv = ["import", "linux", "--db", str(db), str(bad)]
    if fresh:
        argv.append("--fresh")
    assert main(argv) == 1
    output = capsys.readouterr()
    assert message in output.err
    assert output.out == ""
    assert "Traceback" not in output.err
    with Inventory(db) as inventory:
        assert [cert.subject for cert in inventory.certificates()] == ["CN=demo.example.test"]
    # An intentional empty collection remains valid.
    bad.write_text('{"certificates":[],"warnings":[]}', encoding="utf-8")
    assert main(argv) == 0
    with Inventory(db) as inventory:
        assert inventory.certificates() == []


@pytest.mark.parametrize(("payload", "message"), [
    (None, "Windows store export not found"),
    (b"\xff", "could not read Windows store export"),
    (b"{", "invalid JSON"),
    (b'{"host":"demo","error":"export failed"}', "missing certificates field"),
    (b'{"certificates":null}', "expected a certificate list"),
    (b'{"certificates":[false]}', "row 1 is not an object"),
    (b'{"certificates":[{"subject":"CN=demo"}]}', "row 1 is missing subject or expiry"),
])
@pytest.mark.parametrize("fresh", [False, True])
def test_bad_windows_export_does_not_replace_inventory(tmp_path, capsys, payload, message, fresh):
    from certclock.inventory import Inventory

    db = tmp_path / "inventory.db"
    good = tmp_path / "good.json"
    good.write_text(
        '{"certificates":{"subject":"CN=demo.example.test","issuer":"CN=issuer",'
        '"serial":"42","not_before":"2026-12-01T00:00:00Z",'
        '"not_after":"2027-01-03T00:00:00Z"}}', encoding="utf-8",
    )
    assert main(["import", "windows", "--db", str(db), str(good)]) == 0
    capsys.readouterr()
    bad = tmp_path / "bad.json"
    if payload is not None:
        bad.write_bytes(payload)
    argv = ["import", "windows", "--db", str(db), str(bad)]
    if fresh:
        argv.append("--fresh")
    assert main(argv) == 1
    output = capsys.readouterr()
    assert message in output.err
    assert output.out == ""
    assert "Traceback" not in output.err
    with Inventory(db) as inventory:
        assert [cert.subject for cert in inventory.certificates()] == ["CN=demo.example.test"]
    bad.write_text('{"certificates":[]}', encoding="utf-8")
    assert main(argv) == 0
    with Inventory(db) as inventory:
        assert inventory.certificates() == []


@pytest.mark.parametrize(("payload", "message"), [
    (None, "ADCS CSV not found"),
    (b"\xff", "could not read ADCS CSV"),
    (b"CertUtil: -view command FAILED\n", "certutil reported failure"),
    (b"unexpected export\n", "no certutil header row found"),
    (b"Serial Number,NotAfter\n", "header is missing name or expiry columns"),
    (b"Common Name,NotAfter,Certificate Expiration Date\n", "duplicate certificate column"),
    (b"Common Name,NotAfter\n\"demo,2027-01-03T00:00:00Z\n", "invalid ADCS CSV"),
    (b"Common Name,NotAfter\ndemo,2027-01-03T00:00:00Z,extra\n", "wrong column count"),
    (b"Common Name,NotAfter\ndemo,\n", "missing a name or expiry"),
    (b"Common Name,NotAfter\nother,2027-01-03T00:00:00Z\nbroken,\n",
     "missing a name or expiry"),
])
@pytest.mark.parametrize("fresh", [False, True])
def test_bad_adcs_export_does_not_replace_inventory(tmp_path, capsys, payload, message, fresh):
    from certclock.inventory import Inventory

    db = tmp_path / "inventory.db"
    good = tmp_path / "good.csv"
    good.write_text("Common Name,Serial Number,NotAfter\n"
                    "demo.example.test,42,2027-01-03T00:00:00Z\n", encoding="utf-8")
    assert main(["import", "adcs", "--db", str(db), str(good)]) == 0
    capsys.readouterr()
    bad = tmp_path / "bad.csv"
    if payload is not None:
        bad.write_bytes(payload)
    argv = ["import", "adcs", "--db", str(db), str(bad)]
    if fresh:
        argv.append("--fresh")
    assert main(argv) == 1
    output = capsys.readouterr()
    assert message in output.err
    assert output.out == ""
    assert "Traceback" not in output.err
    with Inventory(db) as inventory:
        assert [cert.subject for cert in inventory.certificates()] == ["CN=demo.example.test"]
    bad.write_text("Common Name,NotAfter,Request Disposition\n", encoding="utf-8")
    assert main(argv) == 0
    with Inventory(db) as inventory:
        assert inventory.certificates() == []
