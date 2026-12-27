import datetime as dt
import json

import pytest

from certclock.cli import main
from certclock.inventory import Inventory
from certclock.mint import mint
from certclock.models import CollectionResult, Observation


@pytest.mark.parametrize(
    ("payload", "message"),
    [
        ("rules: [", "invalid owner YAML at line"),
        ("rules:\n  - owner: Team\n    match: {common_name_contains: ''}\n", "'common_name_contains' must be non-empty text"),
        ("rules:\n  - owner: Team\n    match: {san_suffix: ' '}\n", "'san_suffix' must be non-empty text"),
        ("rules:\n  - owner: Team\n    match: {8: x, unknown: y}\n", "match keys must be strings"),
    ],
)
def test_report_stops_before_writing_for_unsafe_owner_rules(tmp_path, capsys, payload, message):
    db = tmp_path / "inventory.sqlite"
    with Inventory(db):
        pass
    owners = tmp_path / "owners.yml"
    owners.write_text(payload, encoding="utf-8")
    out = tmp_path / "report"
    assert main(["report", "--db", str(db), "--owners", str(owners), "--out", str(out)]) != 0
    captured = capsys.readouterr()
    assert message in captured.err
    assert "Traceback" not in captured.err
    assert not out.exists()


@pytest.mark.parametrize(
    ("selector", "expected"),
    [
        ("source: file, source_detail_contains: vpn.example.test", "fallback-team"),
        ("source: tls, source_detail_contains: VPN.EXAMPLE.TEST", "target-team"),
        ("source: file", "target-team"),
        ("source_detail_contains: vpn.example.test", "target-team"),
    ],
)
def test_report_owner_observation_selectors_match_one_sighting(tmp_path, selector, expected):
    now = dt.datetime.now(dt.timezone.utc)
    cert = mint("gateway.example.test", not_before=now - dt.timedelta(days=1),
                not_after=now + dt.timedelta(days=10))
    db = tmp_path / "inventory.sqlite"
    with Inventory(db) as inventory:
        inventory.ingest(CollectionResult(observations=[
            Observation("file", "/opt/app/certificate.pem", der=cert.der),
            Observation("tls", "vpn.example.test:443", der=cert.der),
        ]), now)
    owners = tmp_path / "owners.yml"
    owners.write_text(
        "rules:\n  - owner: target-team\n    match: {" + selector + "}\n"
        "  - owner: fallback-team\n    match: {any: true}\n", encoding="utf-8",
    )
    out = tmp_path / "report"
    assert main(["report", "--db", str(db), "--owners", str(owners), "--out", str(out)]) == 0
    rows = json.loads((out / "inventory.json").read_text(encoding="utf-8"))["certificates"]
    assert len(rows) == 1
    assert rows[0]["owner"] == expected
