"""Package metadata analysis for suspicious patterns."""

from __future__ import annotations

from typing import Optional

from supply_chain.scoring import (
    DependencyScore,
    Finding,
    FindingCategory,
    Severity,
)


def analyze_metadata(
    dep: DependencyScore,
    description: Optional[str] = None,
    homepage: Optional[str] = None,
    repository: Optional[str] = None,
    has_readme: bool = True,
    download_count: int = -1,
    version_count: int = 1,
    has_install_hooks: bool = False,
) -> None:
    if not description or len(description.strip()) < 10:
        dep.add_finding(Finding(
            category=FindingCategory.METADATA,
            severity=Severity.LOW,
            package=dep.name,
            title="Missing or minimal package description",
            description=(
                f"Package '{dep.name}' has no meaningful description. "
                f"Legitimate packages typically have clear documentation."
            ),
            recommendation="Review the package source code before using it.",
        ))

    if not homepage and not repository:
        dep.add_finding(Finding(
            category=FindingCategory.METADATA,
            severity=Severity.MEDIUM,
            package=dep.name,
            title="No homepage or repository URL",
            description=(
                f"Package '{dep.name}' does not link to a source repository or homepage. "
                f"This makes it difficult to audit the code or verify the maintainer."
            ),
            recommendation=(
                "Look for the package source manually. "
                "Packages without a verifiable source should be treated with caution."
            ),
        ))

    if not has_readme:
        dep.add_finding(Finding(
            category=FindingCategory.METADATA,
            severity=Severity.LOW,
            package=dep.name,
            title="No README or documentation",
            description=(
                f"Package '{dep.name}' lacks a README. Well-maintained packages "
                f"typically include documentation."
            ),
            recommendation="Check the package source for documentation.",
        ))

    if 0 <= download_count < 100:
        dep.add_finding(Finding(
            category=FindingCategory.METADATA,
            severity=Severity.MEDIUM,
            package=dep.name,
            title="Very low download count",
            description=(
                f"Package '{dep.name}' has only {download_count} downloads. "
                f"Low adoption may indicate a new, untested, or malicious package."
            ),
            recommendation="Verify the package is legitimate before using it.",
            evidence=f"Downloads: {download_count}",
        ))

    if has_install_hooks:
        dep.add_finding(Finding(
            category=FindingCategory.METADATA,
            severity=Severity.HIGH,
            package=dep.name,
            title="Package uses install-time hooks",
            description=(
                f"Package '{dep.name}' executes code during installation (setup.py hooks). "
                f"Install hooks can be used to execute arbitrary code on your system "
                f"before you even import the package."
            ),
            recommendation=(
                "Review setup.py before installing. Consider using "
                "--no-build-isolation to inspect what runs during install."
            ),
        ))

    if version_count == 1:
        dep.add_finding(Finding(
            category=FindingCategory.METADATA,
            severity=Severity.LOW,
            package=dep.name,
            title="Only one version published",
            description=(
                f"Package '{dep.name}' has only one published version. "
                f"This may indicate a newly created or experimental package."
            ),
            recommendation="Monitor for updates and verify the package source.",
            evidence=f"Version count: {version_count}",
        ))
