import pytest

from certclock.dates import utcnow
from certclock.inventory import Inventory
from certclock.models import CollectionResult


def test_failed_replacement_preserves_prior_snapshot(tmp_path):
    db = tmp_path / "inventory.sqlite"

    def interrupted():
        yield CollectionResult(warnings=["partial"])
        raise OSError("collector interrupted")

    with Inventory(db) as inventory:
        inventory.ingest(CollectionResult(warnings=["prior"]))
        with pytest.raises(OSError):
            inventory.replace_snapshot(interrupted(), utcnow(), ["new config"])
    with Inventory(db) as inventory:
        assert inventory.warnings() == ["prior"]
        inventory.replace_snapshot([CollectionResult(warnings=["new"])], utcnow())
        assert inventory.warnings() == ["new"]
