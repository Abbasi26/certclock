import pytest

from certclock.cli import main
from certclock.inventory import Inventory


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
