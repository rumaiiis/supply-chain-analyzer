"""Tests for dependency file parsers."""

import json
import os
import tempfile

from supply_chain.parsers.requirements import (
    parse_requirements_txt,
    parse_pipfile,
    parse_pyproject_toml,
)
from supply_chain.parsers.package_json import (
    parse_package_json,
    parse_package_lock,
)
from supply_chain.parsers.dockerfile import parse_dockerfile


def test_parse_requirements_txt():
    content = """
requests==2.28.0
flask>=2.3.0
numpy
# comment
pandas>=1.5,<2.0
-r other.txt
--index-url https://example.test/pypi
click
"""
    with tempfile.NamedTemporaryFile(mode="w", suffix=".txt", delete=False) as f:
        f.write(content)
        f.flush()
        deps = parse_requirements_txt(f.name)
    os.unlink(f.name)
    names = [d[0] for d in deps]
    assert "requests" in names
    assert "flask" in names
    assert "numpy" in names
    assert "click" in names


def test_parse_requirements_versions():
    content = "requests==2.28.0\nflask>=2.3.0\n"
    with tempfile.NamedTemporaryFile(mode="w", suffix=".txt", delete=False) as f:
        f.write(content)
        f.flush()
        deps = parse_requirements_txt(f.name)
    os.unlink(f.name)
    req_dep = [d for d in deps if d[0] == "requests"][0]
    assert req_dep[1] == "2.28.0"


def test_parse_pipfile():
    content = """
[packages]
requests = "==2.28.0"
flask = "*"
django = ">=4.0"

[dev-packages]
pytest = ">=7.0"
"""
    with tempfile.NamedTemporaryFile(mode="w", suffix="", delete=False) as f:
        f.write(content)
        f.flush()
        deps = parse_pipfile(f.name)
    os.unlink(f.name)
    names = [d[0] for d in deps]
    assert "requests" in names
    assert "flask" in names
    assert "pytest" in names


def test_parse_pyproject_toml():
    content = """
[project]
name = "my-project"
dependencies = [
    "requests>=2.28",
    "click>=8.0",
    "flask",
]
"""
    with tempfile.NamedTemporaryFile(mode="w", suffix=".toml", delete=False) as f:
        f.write(content)
        f.flush()
        deps = parse_pyproject_toml(f.name)
    os.unlink(f.name)
    names = [d[0] for d in deps]
    assert "requests" in names
    assert "click" in names


def test_parse_package_json():
    data = {
        "dependencies": {
            "express": "^4.18.0",
            "axios": "~1.5.0",
        },
        "devDependencies": {
            "jest": "^29.0.0",
        },
    }
    with tempfile.NamedTemporaryFile(mode="w", suffix=".json", delete=False) as f:
        json.dump(data, f)
        f.flush()
        deps = parse_package_json(f.name)
    os.unlink(f.name)
    names = [d[0] for d in deps]
    assert "express" in names
    assert "axios" in names
    assert "jest" in names


def test_parse_package_lock():
    data = {
        "packages": {
            "node_modules/express": {"version": "4.18.2"},
            "node_modules/lodash": {"version": "4.17.21"},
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


def test_parse_dockerfile():
    content = """
FROM python:3.11-slim
RUN pip install requests==2.28.0 flask
RUN npm install express axios@1.5.0
RUN apt-get install -y curl wget
"""
    with tempfile.NamedTemporaryFile(mode="w", suffix="", delete=False) as f:
        f.write(content)
        f.flush()
        deps = parse_dockerfile(f.name)
    os.unlink(f.name)
    names = [d[0] for d in deps]
    assert "requests" in names
    assert "flask" in names
    assert "express" in names
    assert "curl" in names
