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
