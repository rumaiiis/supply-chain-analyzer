"""Main scan orchestrator for supply chain analysis."""

from __future__ import annotations

from pathlib import Path
from typing import List, Optional, Tuple

from supply_chain.analyzers.abandonment import analyze_abandonment
from supply_chain.analyzers.license import analyze_license
from supply_chain.analyzers.metadata import analyze_metadata
from supply_chain.analyzers.typosquat import analyze_typosquatting
from supply_chain.analyzers.vulnerability import analyze_vulnerabilities
from supply_chain.parsers.dockerfile import find_dockerfiles, parse_dockerfile
from supply_chain.parsers.package_json import detect_and_parse_npm, find_npm_files
from supply_chain.parsers.requirements import detect_and_parse, find_dependency_files
from supply_chain.scoring import DependencyScore, ScanResult


def scan_file(path: str) -> ScanResult:
    p = Path(path)
    if not p.exists():
        raise FileNotFoundError(f"File not found: {path}")

    name = p.name.lower()
    deps: List[Tuple[str, Optional[str]]] = []
    ecosystem = "pypi"

    if name in ("package.json", "package-lock.json"):
        _, deps = detect_and_parse_npm(path)
        ecosystem = "npm"
    elif name in ("dockerfile",) or name.endswith(".dockerfile"):
        deps = parse_dockerfile(path)
        ecosystem = "mixed"
    else:
        _, deps = detect_and_parse(path)
        ecosystem = "pypi"

    return _analyze_deps(deps, ecosystem, source_file=path)


def scan_directory(directory: str) -> ScanResult:
    root = Path(directory)
    if not root.is_dir():
        raise NotADirectoryError(f"Not a directory: {directory}")

    all_deps: List[Tuple[str, Optional[str]]] = []
    ecosystem = "pypi"

    python_files = find_dependency_files(directory)
    for filepath in python_files:
        try:
            _, deps = detect_and_parse(filepath)
            all_deps.extend(deps)
        except (ValueError, OSError):
            continue

    npm_files = find_npm_files(directory)
    for filepath in npm_files:
        try:
            _, deps = detect_and_parse_npm(filepath)
            all_deps.extend(deps)
            ecosystem = "mixed"
        except (ValueError, OSError):
            continue

    docker_files = find_dockerfiles(directory)
    for filepath in docker_files:
        try:
            deps = parse_dockerfile(filepath)
            all_deps.extend(deps)
        except OSError:
            continue

    seen = set()
    unique_deps = []
    for name, version in all_deps:
        key = (name.lower(), version)
        if key not in seen:
            seen.add(key)
            unique_deps.append((name, version))

    return _analyze_deps(unique_deps, ecosystem, source_file=directory)


def scan_single_package(
    package_name: str, version: Optional[str] = None, ecosystem: str = "pypi"
) -> DependencyScore:
    dep = DependencyScore(name=package_name, version=version, ecosystem=ecosystem)
    _run_analyzers(dep)
    return dep


def _analyze_deps(
    deps: List[Tuple[str, Optional[str]]],
    ecosystem: str,
    source_file: Optional[str] = None,
) -> ScanResult:
    result = ScanResult(source_file=source_file)

    for name, version in deps:
        dep = DependencyScore(name=name, version=version, ecosystem=ecosystem)
        _run_analyzers(dep)
        result.dependencies.append(dep)

    result.dependencies.sort(key=lambda d: d.risk_score, reverse=True)
    return result


def _run_analyzers(dep: DependencyScore) -> None:
    analyze_typosquatting(dep)
    analyze_vulnerabilities(dep)
    analyze_license(dep)
    analyze_metadata(dep)
    analyze_abandonment(dep)
