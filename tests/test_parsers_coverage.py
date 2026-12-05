"""Additional parser tests for coverage -- npm and scanner edge cases."""

import json
import os
import tempfile

from supply_chain.parsers.package_json import (
    parse_package_json,
    parse_package_lock,
    detect_and_parse_npm,
    find_npm_files,
    parse_all_npm_deps,
)
from supply_chain.parsers.requirements import parse_requirements_txt
import pytest


def test_parse_package_lock_legacy_format():
    data = {
        "dependencies": {
            "express": {"version": "4.18.2"},
            "lodash": {"version": "4.17.21"},
            "debug": "3.2.7",
        }
    }
    with tempfile.NamedTemporaryFile(mode="w", suffix=".json", delete=False) as f:
        json.dump(data, f)
        f.flush()
        deps = parse_package_lock(f.name)
    os.unlink(f.name)
    names = [d[0] for d in deps]
    assert "express" in names
    assert "lodash" in names
    versions = {d[0]: d[1] for d in deps}
    assert versions["express"] == "4.18.2"
    assert versions["debug"] is None


def test_parse_package_lock_empty():
    data = {}
    with tempfile.NamedTemporaryFile(mode="w", suffix=".json", delete=False) as f:
        json.dump(data, f)
        f.flush()
        deps = parse_package_lock(f.name)
    os.unlink(f.name)
    assert deps == []


def test_parse_package_json_peer_deps():
    data = {
        "dependencies": {"react": "^18.0.0"},
        "peerDependencies": {"react-dom": "^18.0.0"},
    }
    with tempfile.NamedTemporaryFile(mode="w", suffix=".json", delete=False) as f:
        json.dump(data, f)
        f.flush()
        deps = parse_package_json(f.name)
    os.unlink(f.name)
    names = [d[0] for d in deps]
    assert "react" in names
    assert "react-dom" in names


def test_parse_package_json_empty():
    data = {"name": "empty-project", "version": "1.0.0"}
    with tempfile.NamedTemporaryFile(mode="w", suffix=".json", delete=False) as f:
        json.dump(data, f)
        f.flush()
        deps = parse_package_json(f.name)
    os.unlink(f.name)
    assert deps == []


def test_detect_and_parse_npm_package_json():
    data = {"dependencies": {"express": "^4.18.0"}}
    with tempfile.NamedTemporaryFile(
        mode="w", suffix=".json", delete=False, prefix="package"
    ) as f:
        json.dump(data, f)
        f.flush()
        tmppath = f.name

    dirname = os.path.dirname(tmppath)
    pkg_path = os.path.join(dirname, "package.json")
    os.rename(tmppath, pkg_path)

    try:
        file_type, deps = detect_and_parse_npm(pkg_path)
        assert file_type == "package.json"
        assert len(deps) == 1
        assert deps[0][0] == "express"
    finally:
        os.unlink(pkg_path)


def test_detect_and_parse_npm_lock():
    data = {"packages": {"node_modules/chalk": {"version": "5.0.0"}}}
    tmpdir = tempfile.mkdtemp()
    lock_path = os.path.join(tmpdir, "package-lock.json")
    with open(lock_path, "w") as f:
        json.dump(data, f)

    try:
        file_type, deps = detect_and_parse_npm(lock_path)
        assert file_type == "package-lock.json"
        assert len(deps) == 1
    finally:
        os.unlink(lock_path)
        os.rmdir(tmpdir)


def test_detect_and_parse_npm_unsupported():
    with tempfile.NamedTemporaryFile(suffix=".txt", delete=False) as f:
        f.write(b"hello")
        f.flush()
        with pytest.raises(ValueError, match="Unsupported npm file"):
            detect_and_parse_npm(f.name)
    os.unlink(f.name)


def test_find_npm_files():
    tmpdir = tempfile.mkdtemp()
    pkg = os.path.join(tmpdir, "package.json")
    lock = os.path.join(tmpdir, "package-lock.json")
    with open(pkg, "w") as f:
        json.dump({"dependencies": {}}, f)
    with open(lock, "w") as f:
        json.dump({"packages": {}}, f)

    try:
        found = find_npm_files(tmpdir)
        assert len(found) == 2
        basenames = [os.path.basename(p) for p in found]
        assert "package.json" in basenames
        assert "package-lock.json" in basenames
    finally:
        os.unlink(pkg)
        os.unlink(lock)
        os.rmdir(tmpdir)


def test_find_npm_files_empty_dir():
    tmpdir = tempfile.mkdtemp()
    try:
        found = find_npm_files(tmpdir)
        assert found == []
    finally:
        os.rmdir(tmpdir)


def test_parse_all_npm_deps():
    tmpdir = tempfile.mkdtemp()
    pkg = os.path.join(tmpdir, "package.json")
    with open(pkg, "w") as f:
        json.dump({"dependencies": {"express": "^4.0.0"}}, f)

    try:
        results = parse_all_npm_deps(tmpdir)
        assert len(results) == 1
        deps = list(results.values())[0]
        assert deps[0][0] == "express"
    finally:
        os.unlink(pkg)
        os.rmdir(tmpdir)


def test_parse_all_npm_deps_bad_json():
    tmpdir = tempfile.mkdtemp()
    pkg = os.path.join(tmpdir, "package.json")
    with open(pkg, "w") as f:
        f.write("not valid json {{{")

    try:
        results = parse_all_npm_deps(tmpdir)
        assert results == {}
    finally:
        os.unlink(pkg)
        os.rmdir(tmpdir)


def test_parse_package_json_version_stripping():
    data = {
        "dependencies": {
            "pkg1": "^1.2.3",
            "pkg2": "~2.0.0",
            "pkg3": ">=3.0.0",
            "pkg4": "4.0.0",
            "pkg5": "",
        }
    }
    with tempfile.NamedTemporaryFile(mode="w", suffix=".json", delete=False) as f:
        json.dump(data, f)
        f.flush()
        deps = parse_package_json(f.name)
    os.unlink(f.name)
    versions = {d[0]: d[1] for d in deps}
    assert versions["pkg1"] == "1.2.3"
    assert versions["pkg2"] == "2.0.0"
    assert versions["pkg3"] == "3.0.0"
    assert versions["pkg4"] == "4.0.0"
    assert versions["pkg5"] is None
