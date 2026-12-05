"""Tests for abandonment detection."""

from datetime import datetime, timezone, timedelta

from supply_chain.analyzers.abandonment import analyze_abandonment
from supply_chain.scoring import DependencyScore, FindingCategory, Severity


def test_archived_repo():
    dep = DependencyScore(name="old-pkg")
    analyze_abandonment(dep, archived=True)
    findings = [f for f in dep.findings if f.category == FindingCategory.ABANDONMENT]
    assert len(findings) == 1
    assert findings[0].severity == Severity.HIGH


def test_abandoned_package():
    dep = DependencyScore(name="old-pkg")
    now = datetime.now(timezone.utc)
    analyze_abandonment(dep, last_release=now - timedelta(days=800))
    findings = [f for f in dep.findings if f.category == FindingCategory.ABANDONMENT]
    assert len(findings) >= 1
    assert any(f.severity == Severity.HIGH for f in findings)


def test_stale_package():
    dep = DependencyScore(name="aging-pkg")
    now = datetime.now(timezone.utc)
    analyze_abandonment(dep, last_release=now - timedelta(days=400))
    findings = [f for f in dep.findings if f.category == FindingCategory.ABANDONMENT]
    assert len(findings) >= 1
    assert any(f.severity == Severity.MEDIUM for f in findings)


def test_fresh_package():
    dep = DependencyScore(name="fresh-pkg")
    now = datetime.now(timezone.utc)
    analyze_abandonment(dep, last_release=now - timedelta(days=30))
    findings = [f for f in dep.findings if f.category == FindingCategory.ABANDONMENT]
    assert len(findings) == 0


def test_high_issue_ratio():
    dep = DependencyScore(name="issues-pkg")
    analyze_abandonment(dep, open_issues=80, total_issues=100)
    findings = [f for f in dep.findings if "issue" in f.title.lower()]
    assert len(findings) >= 1


def test_no_commit_activity():
    dep = DependencyScore(name="dead-pkg")
    now = datetime.now(timezone.utc)
    analyze_abandonment(dep, last_commit=now - timedelta(days=800))
    findings = [f for f in dep.findings if "commit" in f.title.lower()]
    assert len(findings) >= 1
