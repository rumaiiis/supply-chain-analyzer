"""Tests for metadata analysis."""

from supply_chain.analyzers.metadata import analyze_metadata
from supply_chain.scoring import DependencyScore, Severity


def test_missing_description():
    dep = DependencyScore(name="no-desc")
    analyze_metadata(dep, description="")
    findings = [f for f in dep.findings if "description" in f.title.lower()]
    assert len(findings) >= 1


def test_no_repo_url():
    dep = DependencyScore(name="no-repo")
    analyze_metadata(dep, homepage=None, repository=None)
    findings = [
        f
        for f in dep.findings
        if "repository" in f.title.lower() or "homepage" in f.title.lower()
    ]
    assert len(findings) >= 1


def test_low_downloads():
    dep = DependencyScore(name="unpopular")
    analyze_metadata(dep, download_count=5)
    findings = [f for f in dep.findings if "download" in f.title.lower()]
    assert len(findings) >= 1


def test_install_hooks():
    dep = DependencyScore(name="hooks-pkg")
    analyze_metadata(dep, has_install_hooks=True)
    findings = [f for f in dep.findings if f.severity == Severity.HIGH]
    assert len(findings) >= 1


def test_single_version():
    dep = DependencyScore(name="new-pkg")
    analyze_metadata(dep, version_count=1)
    findings = [f for f in dep.findings if "version" in f.title.lower()]
    assert len(findings) >= 1


def test_healthy_metadata():
    dep = DependencyScore(name="good-pkg")
    analyze_metadata(
        dep,
        description="A well-documented package for data processing",
        homepage="https://example.test",
        repository="https://github.test/user/good-pkg",
        has_readme=True,
        download_count=50000,
        version_count=20,
    )
    assert len(dep.findings) == 0
