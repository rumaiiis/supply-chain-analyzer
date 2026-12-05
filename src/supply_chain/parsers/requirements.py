"""Parse Python dependency files (requirements.txt, Pipfile, pyproject.toml)."""

from __future__ import annotations

import re
from pathlib import Path
from typing import Dict, List, Optional, Tuple


def parse_requirements_txt(path: str) -> List[Tuple[str, Optional[str]]]:
    deps: List[Tuple[str, Optional[str]]] = []
    content = Path(path).read_text(encoding="utf-8")

    for line in content.splitlines():
        line = line.strip()
        if not line or line.startswith("#") or line.startswith("-"):
            continue
        if line.startswith("--"):
            continue

        match = re.match(
            r"^([A-Za-z0-9][\w.\-]*[A-Za-z0-9]?)\s*(?:([<>=!~]+)\s*([^\s,;#]+))?",
            line,
        )
        if match:
            name = match.group(1)
            version = match.group(3) if match.group(3) else None
            deps.append((name, version))

    return deps


def parse_pipfile(path: str) -> List[Tuple[str, Optional[str]]]:
    deps: List[Tuple[str, Optional[str]]] = []
    content = Path(path).read_text(encoding="utf-8")
    in_packages = False

    for line in content.splitlines():
        stripped = line.strip()
        if stripped in ("[packages]", "[dev-packages]"):
            in_packages = True
            continue
        if stripped.startswith("[") and in_packages:
            in_packages = False
            continue

        if in_packages and "=" in stripped:
            match = re.match(r'^(["\']?)([A-Za-z0-9][\w.\-]*)\1\s*=\s*(.+)', stripped)
            if match:
                name = match.group(2)
                value = match.group(3).strip().strip('"').strip("'")
                version = value if value != "*" else None
                deps.append((name, version))

    return deps


def parse_pyproject_toml(path: str) -> List[Tuple[str, Optional[str]]]:
    deps: List[Tuple[str, Optional[str]]] = []
    content = Path(path).read_text(encoding="utf-8")
    in_deps = False

    for line in content.splitlines():
        stripped = line.strip()

        if stripped in ("dependencies = [", 'dependencies= [', "dependencies =["):
            in_deps = True
            continue
        if stripped == "dependencies = []":
            continue

        if "dependencies" in stripped and "=" in stripped and "[" in stripped:
            in_deps = True
            continue

        if in_deps:
            if stripped == "]":
                in_deps = False
                continue
            cleaned = stripped.strip('", ')
            if cleaned:
                match = re.match(
                    r"^([A-Za-z0-9][\w.\-]*[A-Za-z0-9]?)\s*(?:([<>=!~]+)\s*(.+))?$",
                    cleaned,
                )
                if match:
                    name = match.group(1)
                    version = match.group(3).rstrip('",') if match.group(3) else None
                    deps.append((name, version))

    return deps


def detect_and_parse(path: str) -> Tuple[str, List[Tuple[str, Optional[str]]]]:
    p = Path(path)
    name = p.name.lower()

    if name == "requirements.txt" or name.startswith("requirements"):
        return ("requirements.txt", parse_requirements_txt(path))
    if name == "pipfile":
        return ("Pipfile", parse_pipfile(path))
    if name == "pyproject.toml":
        return ("pyproject.toml", parse_pyproject_toml(path))

    raise ValueError(f"Unsupported dependency file: {name}")


def find_dependency_files(directory: str) -> List[str]:
    root = Path(directory)
    patterns = [
        "requirements.txt",
        "requirements*.txt",
        "Pipfile",
        "pyproject.toml",
    ]
    found: List[str] = []
    for pattern in patterns:
        for match in root.glob(pattern):
            if match.is_file():
                found.append(str(match))
    return sorted(set(found))


def parse_all_python_deps(directory: str) -> Dict[str, List[Tuple[str, Optional[str]]]]:
    results: Dict[str, List[Tuple[str, Optional[str]]]] = {}
    for filepath in find_dependency_files(directory):
        try:
            file_type, deps = detect_and_parse(filepath)
            results[filepath] = deps
        except (ValueError, OSError):
            continue
    return results
