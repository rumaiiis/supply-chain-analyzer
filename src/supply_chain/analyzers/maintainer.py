"""Maintainer compromise signal detection."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
from typing import List, Optional

from supply_chain.scoring import (
    DependencyScore,
    Finding,
    FindingCategory,
    Severity,
)


@dataclass
class MaintainerInfo:
    username: str
    email: Optional[str] = None
    joined_date: Optional[datetime] = None
    package_count: int = 0
    is_new: bool = False
    ownership_changed: bool = False
    previous_owner: Optional[str] = None
    change_date: Optional[datetime] = None


def analyze_maintainer(dep: DependencyScore, info: Optional[MaintainerInfo] = None) -> None:
    if info is None:
        return

    if info.ownership_changed:
        dep.add_finding(Finding(
            category=FindingCategory.MAINTAINER,
            severity=Severity.HIGH,
            package=dep.name,
            title="Recent ownership transfer detected",
            description=(
                f"Package '{dep.name}' ownership transferred from '{info.previous_owner}' "
                f"to '{info.username}'. Ownership transfers can indicate account compromise "
                f"or social engineering attacks targeting package maintainers."
            ),
            recommendation=(
                "Review the new maintainer's profile and recent package changes. "
                "Check for unexpected code modifications after the transfer."
            ),
            evidence=f"Previous owner: {info.previous_owner}, New owner: {info.username}",
        ))

    if info.is_new and info.package_count <= 1:
        dep.add_finding(Finding(
            category=FindingCategory.MAINTAINER,
            severity=Severity.MEDIUM,
            package=dep.name,
            title="New maintainer with minimal track record",
            description=(
                f"Package '{dep.name}' is maintained by '{info.username}' who has "
                f"only {info.package_count} published package(s) and a recently created account. "
                f"While not inherently malicious, this pattern is common in supply chain attacks."
            ),
            recommendation=(
                "Review the package source code manually before trusting it. "
                "Consider pinning to a specific version and reviewing diffs on updates."
            ),
            evidence=f"Maintainer: {info.username}, Package count: {info.package_count}",
        ))


def check_maintainer_signals(dep: DependencyScore, metadata: dict) -> List[Finding]:
    findings: List[Finding] = []

    maintainers = metadata.get("maintainers", [])
    if not maintainers:
        dep.add_finding(Finding(
            category=FindingCategory.MAINTAINER,
            severity=Severity.LOW,
            package=dep.name,
            title="No maintainer information available",
            description=(
                f"Package '{dep.name}' has no public maintainer information. "
                f"This makes it difficult to assess the trustworthiness of updates."
            ),
            recommendation="Review the package source repository for contributor information.",
        ))

    if metadata.get("single_maintainer", False):
        dep.add_finding(Finding(
            category=FindingCategory.MAINTAINER,
            severity=Severity.LOW,
            package=dep.name,
            title="Single maintainer (bus factor = 1)",
            description=(
                f"Package '{dep.name}' has only one maintainer. If that account is "
                f"compromised or abandoned, there is no backup maintainer to respond."
            ),
            recommendation="Consider the risk of depending on single-maintainer packages.",
            evidence=f"Maintainers: {len(maintainers)}",
        ))

    return findings
