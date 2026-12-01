from __future__ import annotations

import datetime as dt
from pathlib import Path

import pytest

from certclock.config import Config
from certclock.inventory import Inventory
from certclock.mint import Minted
from certclock.models import CollectionResult, Gap, Observation
from certclock.pipeline import scan


def test_scan_invalid_hosts_preserves_inventory(
    tmp_path: Path, now: dt.datetime, leaf: Minted
):
    database = tmp_path / "certclock.db"
    with Inventory(database) as inventory:
        inventory.ingest(
            CollectionResult(
                observations=[
                    Observation(source="file", detail="existing.pem", der=leaf.der)
                ],
                warnings=["existing warning"],
                gaps=[Gap("file", "unreadable.pem", "existing gap")],
                replaced_sources=("file",),
            ),
            now,
        )
    previous = database.read_bytes()
    hosts = tmp_path / "hosts.txt"
    hosts.write_text("example.test:0\n", encoding="utf-8")
    output = tmp_path / "out"
    config = Config(
        database=str(database),
        output_dir=str(output),
        hosts_file=str(hosts),
    )

    with pytest.raises(ValueError, match=r"hosts line 1: port 0 is out of range"):
        scan(config, now=now)

    assert database.read_bytes() == previous
    assert not output.exists()


def test_scan_only_on_change_writes_preview_and_suppresses_second_post(
    tmp_path: Path, now: dt.datetime, leaf: Minted, monkeypatch: pytest.MonkeyPatch
):
    certificate = tmp_path / "leaf.pem"
    certificate.write_bytes(leaf.pem)
    config = Config(
        database=str(tmp_path / "certclock.db"),
        output_dir=str(tmp_path / "out"),
        file_paths=[str(certificate)],
        webhook_enabled=True,
        webhook_url="https://hooks.example.test/certclock",
        webhook_only_on_change=True,
    )
    posts = []
    monkeypatch.setattr("certclock.pipeline.send_webhook", lambda url, payload: posts.append(payload) or 204)

    first = scan(config, send=True, now=now)
    preview = __import__("json").loads(first.files["webhook_preview"].read_text(encoding="utf-8"))
    second = scan(config, send=True, now=now)

    assert len(preview["generic"]["changes"]) == 0  # the fixture is initially OK
    assert len(posts) == 0
    assert first.webhook_reason == "unchanged"
    assert second.webhook_reason == "unchanged"
    assert (tmp_path / "certclock.db.notify-state.json").is_file()


def test_scan_non_2xx_does_not_save_state(
    tmp_path: Path, now: dt.datetime, leaf: Minted, monkeypatch: pytest.MonkeyPatch
):
    certificate = tmp_path / "leaf.pem"
    certificate.write_bytes(leaf.pem)
    config = Config(
        database=str(tmp_path / "certclock.db"),
        output_dir=str(tmp_path / "out"),
        file_paths=[str(certificate)],
        warn_days=45,
        notify_within_days=45,
        webhook_enabled=True,
        webhook_url="https://hooks.example.test/certclock",
        webhook_only_on_change=True,
    )
    monkeypatch.setattr("certclock.pipeline.send_webhook", lambda url, payload: 503)

    with pytest.raises(RuntimeError, match="HTTP 503"):
        scan(config, send=True, now=now)

    assert not (tmp_path / "certclock.db.notify-state.json").exists()
