"""Risk scoring for dependency analysis results."""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import List, Optional


class Severity(Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


class FindingCategory(Enum):
    TYPOSQUAT = "typosquat"
    MAINTAINER = "maintainer"
    ABANDONMENT = "abandonment"
    VULNERABILITY = "vulnerability"
    LICENSE = "license"
    METADATA = "metadata"


@dataclass
class Finding:
    category: FindingCategory
    severity: Severity
    package: str
    title: str
    description: str
    recommendation: str
    evidence: Optional[str] = None


@dataclass
class DependencyScore:
    name: str
    version: Optional[str] = None
    ecosystem: str = "pypi"
    risk_score: float = 0.0
    findings: List[Finding] = field(default_factory=list)

    @property
    def severity(self) -> Severity:
        if self.risk_score >= 9.0:
            return Severity.CRITICAL
        if self.risk_score >= 7.0:
            return Severity.HIGH
        if self.risk_score >= 4.0:
            return Severity.MEDIUM
        if self.risk_score >= 1.0:
            return Severity.LOW
        return Severity.INFO

    def add_finding(self, finding: Finding) -> None:
        self.findings.append(finding)
        weight = {
            Severity.CRITICAL: 10.0,
            Severity.HIGH: 7.0,
            Severity.MEDIUM: 4.0,
            Severity.LOW: 1.5,
            Severity.INFO: 0.5,
        }
        self.risk_score = min(10.0, self.risk_score + weight.get(finding.severity, 0))


@dataclass
class ScanResult:
    source_file: Optional[str] = None
    dependencies: List[DependencyScore] = field(default_factory=list)

    @property
    def total_packages(self) -> int:
        return len(self.dependencies)

    @property
    def critical_count(self) -> int:
        return sum(1 for d in self.dependencies if d.severity == Severity.CRITICAL)

    @property
    def high_count(self) -> int:
        return sum(1 for d in self.dependencies if d.severity == Severity.HIGH)

    @property
    def medium_count(self) -> int:
        return sum(1 for d in self.dependencies if d.severity == Severity.MEDIUM)

    @property
    def low_count(self) -> int:
        return sum(1 for d in self.dependencies if d.severity == Severity.LOW)

    @property
    def clean_count(self) -> int:
        return sum(1 for d in self.dependencies if d.severity == Severity.INFO)

    @property
    def total_findings(self) -> int:
        return sum(len(d.findings) for d in self.dependencies)

    @property
    def overall_risk(self) -> Severity:
        if self.critical_count > 0:
            return Severity.CRITICAL
        if self.high_count > 0:
            return Severity.HIGH
        if self.medium_count > 0:
            return Severity.MEDIUM
        if self.low_count > 0:
            return Severity.LOW
        return Severity.INFO
