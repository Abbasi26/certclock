"""A failed refresh must not erase the last valid source snapshot."""

from pathlib import Path

import pytest

from certclock.cli import main
from certclock.collectors.files import FileCollector
from certclock.inventory import Inventory
from certclock.models import CollectionResult, Gap, Observation


def _snapshot(name: str, *, incomplete: bool = False) -> CollectionResult:
    obs = Observation(
        source="file",
        detail=name,
        meta={
            "subject": f"CN={name}.example",
            "not_before": "2026-01-01T00:00:00Z",
            "not_after": "2027-01-01T00:00:00Z",
        },
    )
    observations = [obs]
    if incomplete:
        observations.append(
            Observation(source="file", detail="incomplete", meta={"subject": "CN=invalid.example"})
        )
    return CollectionResult(
        observations=observations,
        warnings=[f"{name} warning"],
        gaps=[Gap("file", name, f"{name} gap")],
        replaced_sources=("file",),
    )


def test_failed_collect_preserves_previous_snapshot(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
):
    db = tmp_path / "inventory.sqlite"
    argv = ["collect", "files", "--path", "fixture.pem", "--db", str(db)]
    samples = iter([_snapshot("previous"), _snapshot("failed", incomplete=True), _snapshot("replacement")])
    monkeypatch.setattr(FileCollector, "collect", lambda self: next(samples))

    def assert_snapshot(name: str) -> None:
        with Inventory(db) as inventory:
            assert [cert.subject for cert in inventory.certificates()] == [f"CN={name}.example"]
            assert inventory.gaps() == [Gap("file", name, f"{name} gap")]
            assert inventory.warnings() == [f"{name} warning"]

    assert main(argv) == 0
    assert_snapshot("previous")
    capsys.readouterr()

    assert main(argv) == 1
    assert "certificate metadata is missing not_before" in capsys.readouterr().err
    assert_snapshot("previous")

    assert main(argv) == 0
    assert_snapshot("replacement")
