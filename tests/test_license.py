"""Tests for license analysis."""

from supply_chain.analyzers.license import (
    analyze_license,
    classify_license,
    normalize_license,
)
from supply_chain.scoring import DependencyScore, FindingCategory, Severity


def test_normalize_mit():
    assert normalize_license("mit") == "MIT"
    assert normalize_license("MIT") == "MIT"


def test_normalize_apache():
    assert normalize_license("apache 2.0") == "Apache-2.0"
    assert normalize_license("apache-2") == "Apache-2.0"


def test_classify_permissive():
    assert classify_license("MIT") == "permissive"
    assert classify_license("Apache-2.0") == "permissive"
    assert classify_license("BSD-3-Clause") == "permissive"


def test_classify_copyleft():
    assert classify_license("GPL-3.0") == "copyleft"
    assert classify_license("AGPL-3.0") == "copyleft"


def test_classify_restrictive():
    assert classify_license("SSPL-1.0") == "restrictive"


def test_classify_unknown():
    assert classify_license("SOME-WEIRD-LICENSE") == "unclassified"


def test_no_license():
    dep = DependencyScore(name="test-pkg")
    analyze_license(dep, license_id=None)
    findings = [f for f in dep.findings if f.category == FindingCategory.LICENSE]
    assert len(findings) == 1
    assert findings[0].severity == Severity.MEDIUM


def test_copyleft_with_permissive_project():
    dep = DependencyScore(name="test-pkg")
    analyze_license(dep, license_id="GPL-3.0", project_license="MIT")
    findings = [f for f in dep.findings if f.category == FindingCategory.LICENSE]
    assert len(findings) == 1
    assert findings[0].severity == Severity.HIGH


def test_permissive_no_issue():
    dep = DependencyScore(name="test-pkg")
    analyze_license(dep, license_id="MIT", project_license="MIT")
    assert len(dep.findings) == 0


def test_restrictive_license():
    dep = DependencyScore(name="test-pkg")
    analyze_license(dep, license_id="SSPL-1.0")
    findings = [f for f in dep.findings if f.severity == Severity.HIGH]
    assert len(findings) >= 1
