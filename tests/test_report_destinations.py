"""The report must never overwrite its SQLite input."""

from __future__ import annotations

import json
import os
from pathlib import Path

import pytest

from certclock.cli import main
from certclock.inventory import Inventory


@pytest.mark.parametrize("alias", ["same", "relative", "symlink", "hardlink"])
def test_report_refuses_an_output_that_aliases_its_database(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], alias: str
):
    monkeypatch.chdir(tmp_path)
    output = tmp_path / "report"
    output.mkdir()
    target = output / "inventory.json"
    db = target if alias in {"same", "relative"} else tmp_path / "certclock.db"
    with Inventory(db):
        pass
    if alias in {"symlink", "hardlink"}:
        try:
            if alias == "symlink":
                target.symlink_to(db)
            else:
                os.link(db, target)
        except (NotImplementedError, OSError) as exc:
            pytest.skip(f"{alias} not available: {exc}")
    before = db.read_bytes()
    argv_db = str(db.relative_to(tmp_path)) if alias == "relative" else str(db)

    assert main(["report", "--db", argv_db, "--out", str(output)]) == 1

    captured = capsys.readouterr()
    assert "report output would overwrite the inventory database" in captured.err
    assert captured.out == ""
    assert db.read_bytes() == before
    assert target.read_bytes() == before
    assert list(output.iterdir()) == [target]


def test_report_writes_to_separate_directory(tmp_path: Path):
    db = tmp_path / "certclock.db"
    with Inventory(db):
        pass
    output = tmp_path / "report"

    assert main(["report", "--db", str(db), "--out", str(output)]) == 0

    assert db.read_bytes().startswith(b"SQLite format 3")
    assert json.loads((output / "inventory.json").read_text(encoding="utf-8"))["certificates"] == []
    assert (output / "index.html").is_file()
