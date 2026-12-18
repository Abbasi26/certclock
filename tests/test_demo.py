from __future__ import annotations

import subprocess
import sys
from pathlib import Path

import pytest


def test_demo_runs_twice_in_same_dir(tmp_path: Path) -> None:
    """Regression test: running demo twice into the same directory should work."""
    out_dir = tmp_path / "certclock-demo"

    # First run
    result1 = subprocess.run(
        [sys.executable, "-m", "certclock", "demo", "--out", str(out_dir), "--offline"],
        capture_output=True,
        text=True,
    )
    assert result1.returncode == 0, f"First run failed: {result1.stderr}"
    assert out_dir.exists()
    assert (out_dir / "index.html").exists()

    # Second run into the same directory (simulates dirty re-run)
    result2 = subprocess.run(
        [sys.executable, "-m", "certclock", "demo", "--out", str(out_dir), "--offline"],
        capture_output=True,
        text=True,
    )
    assert result2.returncode == 0, f"Second run failed: {result2.stderr}"
    assert (out_dir / "index.html").exists()

    # Verify the output is valid
    html_content = (out_dir / "index.html").read_text()
    assert "CertClock" in html_content
    assert "example.test" in html_content


@pytest.mark.parametrize(("already_demo", "folder_name"), [(False, "documents"), (True, "documents"), (True, ".work")])
def test_demo_preserves_nonempty_foreign_directory(
    tmp_path: Path, already_demo: bool, folder_name: str,
) -> None:
    out_dir = tmp_path / "existing"
    argv = [sys.executable, "-m", "certclock", "demo", "--out", str(out_dir), "--offline"]
    if already_demo:
        initial = subprocess.run(argv, capture_output=True, text=True)
        assert initial.returncode == 0, initial.stderr
    else:
        out_dir.mkdir()
    folder = out_dir / folder_name
    folder.mkdir()
    original = folder / "keep.txt"
    original.write_text("synthetic user content", encoding="utf-8")

    original_names = {item.name for item in out_dir.iterdir()}
    result = subprocess.run(argv, capture_output=True, text=True)

    assert result.returncode == 1
    assert "choose a fresh --out" in result.stderr
    assert original.read_text(encoding="utf-8") == "synthetic user content"
    assert {item.name for item in out_dir.iterdir()} == original_names
