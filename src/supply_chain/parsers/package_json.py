"""Parse npm dependency files (package.json, package-lock.json)."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Dict, List, Optional, Tuple


def parse_package_json(path: str) -> List[Tuple[str, Optional[str]]]:
    deps: List[Tuple[str, Optional[str]]] = []
    content = Path(path).read_text(encoding="utf-8")
    data = json.loads(content)

    for section in ("dependencies", "devDependencies", "peerDependencies"):
        section_deps = data.get(section, {})
        if isinstance(section_deps, dict):
            for name, version in section_deps.items():
                clean_version = version.lstrip("^~>=<")
                deps.append((name, clean_version if clean_version else None))

    return deps


def parse_package_lock(path: str) -> List[Tuple[str, Optional[str]]]:
    deps: List[Tuple[str, Optional[str]]] = []
    content = Path(path).read_text(encoding="utf-8")
    data = json.loads(content)

    packages = data.get("packages", {})
    if packages:
        for pkg_path, info in packages.items():
            if pkg_path.startswith("node_modules/"):
                name = pkg_path.replace("node_modules/", "", 1)
                version = info.get("version")
                deps.append((name, version))
    else:
        lock_deps = data.get("dependencies", {})
        if isinstance(lock_deps, dict):
            for name, info in lock_deps.items():
                version = info.get("version") if isinstance(info, dict) else None
                deps.append((name, version))

    return deps


def detect_and_parse_npm(path: str) -> Tuple[str, List[Tuple[str, Optional[str]]]]:
    p = Path(path)
    name = p.name.lower()

    if name == "package-lock.json":
        return ("package-lock.json", parse_package_lock(path))
    if name == "package.json":
        return ("package.json", parse_package_json(path))

    raise ValueError(f"Unsupported npm file: {name}")


def find_npm_files(directory: str) -> List[str]:
    root = Path(directory)
    found: List[str] = []
    for name in ("package.json", "package-lock.json"):
        target = root / name
        if target.is_file():
            found.append(str(target))
    return found


def parse_all_npm_deps(directory: str) -> Dict[str, List[Tuple[str, Optional[str]]]]:
    results: Dict[str, List[Tuple[str, Optional[str]]]] = {}
    for filepath in find_npm_files(directory):
        try:
            file_type, deps = detect_and_parse_npm(filepath)
            results[filepath] = deps
        except (ValueError, OSError, json.JSONDecodeError):
            continue
    return results
