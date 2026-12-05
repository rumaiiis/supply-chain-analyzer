"""Tests for risk scoring."""

from supply_chain.scoring import (
    DependencyScore,
    Finding,
    FindingCategory,
    ScanResult,
    Severity,
)


def test_initial_score():
    dep = DependencyScore(name="test-pkg")
    assert dep.risk_score == 0.0
    assert dep.severity == Severity.INFO


def test_add_finding_increases_score():
    dep = DependencyScore(name="test-pkg")
    dep.add_finding(Finding(
        category=FindingCategory.VULNERABILITY,
        severity=Severity.HIGH,
        package="test-pkg",
        title="Test vuln",
        description="A test vulnerability",
        recommendation="Fix it",
    ))
    assert dep.risk_score > 0
    assert dep.severity == Severity.HIGH


def test_score_cap():
    dep = DependencyScore(name="test-pkg")
    for _ in range(5):
        dep.add_finding(Finding(
            category=FindingCategory.VULNERABILITY,
            severity=Severity.CRITICAL,
            package="test-pkg",
            title="Critical vuln",
            description="Bad",
            recommendation="Fix",
        ))
    assert dep.risk_score <= 10.0


def test_severity_thresholds():
    dep = DependencyScore(name="test-pkg", risk_score=0.0)
    assert dep.severity == Severity.INFO

    dep.risk_score = 2.0
    assert dep.severity == Severity.LOW

    dep.risk_score = 5.0
    assert dep.severity == Severity.MEDIUM

    dep.risk_score = 8.0
    assert dep.severity == Severity.HIGH

    dep.risk_score = 9.5
    assert dep.severity == Severity.CRITICAL


def test_scan_result_counts():
    result = ScanResult()
    result.dependencies.append(DependencyScore(name="a", risk_score=9.5))
    result.dependencies.append(DependencyScore(name="b", risk_score=7.5))
    result.dependencies.append(DependencyScore(name="c", risk_score=5.0))
    result.dependencies.append(DependencyScore(name="d", risk_score=2.0))
    result.dependencies.append(DependencyScore(name="e", risk_score=0.0))

    assert result.total_packages == 5
    assert result.critical_count == 1
    assert result.high_count == 1
    assert result.medium_count == 1
    assert result.low_count == 1
    assert result.clean_count == 1


def test_overall_risk():
    result = ScanResult()
    result.dependencies.append(DependencyScore(name="a", risk_score=9.5))
    assert result.overall_risk == Severity.CRITICAL

    result2 = ScanResult()
    result2.dependencies.append(DependencyScore(name="b", risk_score=0.0))
    assert result2.overall_risk == Severity.INFO
