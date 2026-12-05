"""Extract dependencies from Dockerfiles."""

from __future__ import annotations

import re
from pathlib import Path
from typing import List, Optional, Tuple


def parse_dockerfile(path: str) -> List[Tuple[str, Optional[str]]]:
    deps: List[Tuple[str, Optional[str]]] = []
    content = Path(path).read_text(encoding="utf-8")

    for line in content.splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue

        pip_match = re.search(
            r"pip3?\s+install\s+(.+?)(?:\s*&&|\s*\\|\s*$)", stripped
        )
        if pip_match:
            args = pip_match.group(1)
            for token in args.split():
                if token.startswith("-"):
                    continue
                if token.startswith("--"):
                    continue
                pkg_match = re.match(
                    r"^([A-Za-z0-9][\w.\-]*[A-Za-z0-9]?)(?:([<>=!~]+)(.+))?$",
                    token,
                )
                if pkg_match:
                    name = pkg_match.group(1)
                    version = pkg_match.group(3) if pkg_match.group(3) else None
                    deps.append((name, version))

        npm_match = re.search(
            r"npm\s+install\s+(.+?)(?:\s*&&|\s*\\|\s*$)", stripped
        )
        if npm_match:
            args = npm_match.group(1)
            for token in args.split():
                if token.startswith("-"):
                    continue
                at_match = re.match(r"^(@?[A-Za-z0-9][\w.\-/]*)(?:@(.+))?$", token)
                if at_match:
                    name = at_match.group(1)
                    version = at_match.group(2) if at_match.group(2) else None
                    deps.append((name, version))

        apt_match = re.search(
            r"apt(?:-get)?\s+install\s+(?:-y\s+)?(.+?)(?:\s*&&|\s*\\|\s*$)",
            stripped,
        )
        if apt_match:
            args = apt_match.group(1)
            for token in args.split():
                if token.startswith("-"):
                    continue
                eq_match = re.match(r"^([\w.\-]+)(?:=([\w.\-:+~]+))?$", token)
                if eq_match:
                    name = eq_match.group(1)
                    version = eq_match.group(2) if eq_match.group(2) else None
                    deps.append((name, version))

    return deps


def find_dockerfiles(directory: str) -> List[str]:
    root = Path(directory)
    found: List[str] = []
    for name in ("Dockerfile", "Dockerfile.dev", "Dockerfile.prod"):
        target = root / name
        if target.is_file():
            found.append(str(target))
    for match in root.glob("*.dockerfile"):
        found.append(str(match))
    return sorted(set(found))
