"""Package abandonment detection."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Optional

from supply_chain.scoring import (
    DependencyScore,
    Finding,
    FindingCategory,
    Severity,
)

STALE_THRESHOLD_DAYS = 365
ABANDONED_THRESHOLD_DAYS = 730
HIGH_ISSUE_RATIO = 0.7


def analyze_abandonment(
    dep: DependencyScore,
    last_release: Optional[datetime] = None,
    open_issues: int = 0,
    total_issues: int = 0,
    last_commit: Optional[datetime] = None,
    archived: bool = False,
) -> None:
    now = datetime.now(timezone.utc)

    if archived:
        dep.add_finding(Finding(
            category=FindingCategory.ABANDONMENT,
            severity=Severity.HIGH,
            package=dep.name,
            title="Repository is archived",
            description=(
                f"The source repository for '{dep.name}' is archived. "
                f"No further updates or security patches will be provided."
            ),
            recommendation=(
                "Find an actively maintained alternative. Archived packages "
                "will not receive security patches for new vulnerabilities."
            ),
        ))
        return

    if last_release:
        days_since = (now - last_release).days
        if days_since > ABANDONED_THRESHOLD_DAYS:
            dep.add_finding(Finding(
                category=FindingCategory.ABANDONMENT,
                severity=Severity.HIGH,
                package=dep.name,
                title="Package appears abandoned",
                description=(
                    f"Package '{dep.name}' has not had a release in {days_since} days "
                    f"(last release: {last_release.strftime('%Y-%m-%d')}). "
                    f"Abandoned packages are unlikely to receive security patches."
                ),
                recommendation="Find an actively maintained alternative.",
                evidence=f"Last release: {last_release.strftime('%Y-%m-%d')}, Days: {days_since}",
            ))
        elif days_since > STALE_THRESHOLD_DAYS:
            dep.add_finding(Finding(
                category=FindingCategory.ABANDONMENT,
                severity=Severity.MEDIUM,
                package=dep.name,
                title="Package may be stale",
                description=(
                    f"Package '{dep.name}' has not had a release in {days_since} days. "
                    f"This may indicate reduced maintenance activity."
                ),
                recommendation=(
                    "Monitor the project for activity. Consider alternatives "
                    "if security patches are needed."
                ),
                evidence=f"Last release: {last_release.strftime('%Y-%m-%d')}, Days: {days_since}",
            ))

    if total_issues > 10:
        ratio = open_issues / total_issues if total_issues > 0 else 0
        if ratio > HIGH_ISSUE_RATIO:
            dep.add_finding(Finding(
                category=FindingCategory.ABANDONMENT,
                severity=Severity.MEDIUM,
                package=dep.name,
                title="High ratio of unresolved issues",
                description=(
                    f"Package '{dep.name}' has {open_issues}/{total_issues} open issues "
                    f"({ratio:.0%} open). A high open issue ratio can indicate "
                    f"reduced maintainer engagement."
                ),
                recommendation="Check if security-related issues are being addressed.",
                evidence=f"Open: {open_issues}, Total: {total_issues}, Ratio: {ratio:.0%}",
            ))

    if last_commit:
        days_since_commit = (now - last_commit).days
        if days_since_commit > ABANDONED_THRESHOLD_DAYS:
            dep.add_finding(Finding(
                category=FindingCategory.ABANDONMENT,
                severity=Severity.MEDIUM,
                package=dep.name,
                title="No recent commit activity",
                description=(
                    f"The source repository for '{dep.name}' has not had a commit "
                    f"in {days_since_commit} days."
                ),
                recommendation="Verify the project is still being maintained.",
                evidence=f"Last commit: {last_commit.strftime('%Y-%m-%d')}",
            ))
