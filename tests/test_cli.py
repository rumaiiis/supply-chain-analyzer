"""Tests for CLI commands."""

import os
import tempfile

from click.testing import CliRunner

from supply_chain.cli import main


def test_version():
    runner = CliRunner()
    result = runner.invoke(main, ["--version"])
    assert result.exit_code == 0
    assert "1.0.0" in result.output


def test_demo_command():
    runner = CliRunner()
    with tempfile.TemporaryDirectory() as tmpdir:
        output = os.path.join(tmpdir, "demo_report.html")
        result = runner.invoke(main, ["demo", "-o", output])
        assert result.exit_code == 0
        assert os.path.exists(output)
        assert "HTML report saved" in result.output


def test_check_command():
    runner = CliRunner()
    result = runner.invoke(main, ["check", "flask"])
    assert result.exit_code == 0


def test_check_unknown_package():
    runner = CliRunner()
    result = runner.invoke(main, ["check", "totally-unique-pkg-xyz123"])
    assert result.exit_code == 0
    assert "Risk score" in result.output or "No issues" in result.output


def test_scan_no_args():
    runner = CliRunner()
    result = runner.invoke(main, ["scan"])
    assert result.exit_code != 0


def test_scan_file():
    runner = CliRunner()
    with tempfile.NamedTemporaryFile(
        mode="w", suffix=".txt", prefix="requirements", delete=False
    ) as f:
        f.write("requests==2.28.0\nflask>=2.3.0\n")
        f.flush()
        with tempfile.TemporaryDirectory() as tmpdir:
            output = os.path.join(tmpdir, "report.html")
            result = runner.invoke(main, ["scan", "--file", f.name, "-o", output])
    os.unlink(f.name)
    assert result.exit_code == 0
