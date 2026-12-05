"""Tests for maintainer compromise detection."""

from supply_chain.analyzers.maintainer import (
    MaintainerInfo,
    analyze_maintainer,
    check_maintainer_signals,
)
from supply_chain.scoring import DependencyScore, FindingCategory, Severity


def test_ownership_transfer():
    dep = DependencyScore(name="hijacked-pkg")
    info = MaintainerInfo(
        username="attacker",
        ownership_changed=True,
        previous_owner="trusted_dev",
    )
    analyze_maintainer(dep, info)
    findings = [f for f in dep.findings if f.category == FindingCategory.MAINTAINER]
    assert len(findings) >= 1
    assert any(f.severity == Severity.HIGH for f in findings)


def test_new_maintainer():
    dep = DependencyScore(name="new-pkg")
    info = MaintainerInfo(
        username="newuser",
        package_count=1,
        is_new=True,
    )
    analyze_maintainer(dep, info)
    findings = [f for f in dep.findings if f.category == FindingCategory.MAINTAINER]
    assert len(findings) >= 1


def test_established_maintainer():
    dep = DependencyScore(name="good-pkg")
    info = MaintainerInfo(
        username="veteran",
        package_count=50,
        is_new=False,
    )
    analyze_maintainer(dep, info)
    assert len(dep.findings) == 0


def test_no_info():
    dep = DependencyScore(name="unknown-pkg")
    analyze_maintainer(dep, info=None)
    assert len(dep.findings) == 0


def test_single_maintainer():
    dep = DependencyScore(name="solo-pkg")
    metadata = {"maintainers": ["one_person"], "single_maintainer": True}
    check_maintainer_signals(dep, metadata)
    findings = [f for f in dep.findings if f.category == FindingCategory.MAINTAINER]
    assert len(findings) >= 1
