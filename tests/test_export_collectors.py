from certclock.cli import main


def test_export_preserves_customized_collector_before_writing_other_files(tmp_path, capsys):
    target = tmp_path / "certclock-linux.yml"
    target.write_bytes(b"custom playbook")
    assert main(["export-collectors", "--dest", str(tmp_path)]) == 1
    assert target.read_bytes() == b"custom playbook"
    assert list(tmp_path.iterdir()) == [target]
    assert "choose a different --dest" in capsys.readouterr().err


def test_export_is_repeatable_without_rewriting_identical_files(tmp_path):
    argv = ["export-collectors", "--dest", str(tmp_path)]
    assert main(argv) == 0
    before = {path.name: (path.read_bytes(), path.stat().st_mtime_ns) for path in tmp_path.iterdir()}
    assert len(before) == 4
    assert main(argv) == 0
    assert {path.name: (path.read_bytes(), path.stat().st_mtime_ns) for path in tmp_path.iterdir()} == before
