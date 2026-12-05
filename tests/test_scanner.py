"""Tests for the main scanner."""

import os
import tempfile

from supply_chain.scanner import scan_file, scan_directory, scan_single_package
from supply_chain.scoring import Severity


def test_scan_requirements_file():
    content = "requests==2.28.0\nflask>=2.3.0\nnumpy\n"
    with tempfile.NamedTemporaryFile(
        mode="w", suffix=".txt", prefix="requirements", delete=False
    ) as f:
        f.write(content)
        f.flush()
        result = scan_file(f.name)
    os.unlink(f.name)
    assert result.total_packages == 3
    assert result.source_file is not None


def test_scan_single_package_known():
    dep = scan_single_package("flask", "2.3.0")
    assert dep.name == "flask"
    assert len(dep.findings) >= 1


def test_scan_single_package_unknown():
    dep = scan_single_package("some-unique-safe-pkg-12345")
    assert dep.name == "some-unique-safe-pkg-12345"
    assert len(dep.findings) > 0


def test_scan_single_package_npm():
    dep = scan_single_package("express", "4.18.0", ecosystem="npm")
    assert dep.ecosystem == "npm"


def test_scan_directory():
    with tempfile.TemporaryDirectory() as tmpdir:
        req_path = os.path.join(tmpdir, "requirements.txt")
        with open(req_path, "w") as f:
            f.write("requests==2.28.0\nflask>=2.3.0\n")
        result = scan_directory(tmpdir)
        assert result.total_packages >= 2


def test_scan_nonexistent_file():
    try:
        scan_file("/nonexistent/path/requirements.txt")
        assert False, "Should have raised"
    except FileNotFoundError:
        pass
