"""License compatibility and risk analysis."""

from __future__ import annotations

from typing import Dict, List, Optional, Set

from supply_chain.scoring import (
    DependencyScore,
    Finding,
    FindingCategory,
    Severity,
)

COPYLEFT_LICENSES: Set[str] = {
    "GPL-2.0", "GPL-2.0-only", "GPL-2.0-or-later",
    "GPL-3.0", "GPL-3.0-only", "GPL-3.0-or-later",
    "AGPL-3.0", "AGPL-3.0-only", "AGPL-3.0-or-later",
    "LGPL-2.1", "LGPL-2.1-only", "LGPL-2.1-or-later",
    "LGPL-3.0", "LGPL-3.0-only", "LGPL-3.0-or-later",
    "MPL-2.0", "EUPL-1.2", "CPAL-1.0", "OSL-3.0",
}

PERMISSIVE_LICENSES: Set[str] = {
    "MIT", "Apache-2.0", "BSD-2-Clause", "BSD-3-Clause",
    "ISC", "0BSD", "Unlicense", "CC0-1.0", "WTFPL",
    "Zlib", "PSF-2.0", "Python-2.0", "BSL-1.0",
}

RESTRICTIVE_LICENSES: Set[str] = {
    "SSPL-1.0", "BUSL-1.1", "Elastic-2.0",
    "Commons-Clause", "Prosperity-3.0",
}

UNKNOWN_RISK_LICENSES: Set[str] = {
    "NOASSERTION", "UNKNOWN", "CUSTOM", "PROPRIETARY",
}

LICENSE_ALIASES: Dict[str, str] = {
    "mit": "MIT",
    "apache 2.0": "Apache-2.0",
    "apache-2": "Apache-2.0",
    "apache 2": "Apache-2.0",
    "apache": "Apache-2.0",
    "bsd": "BSD-3-Clause",
    "bsd-2": "BSD-2-Clause",
    "bsd-3": "BSD-3-Clause",
    "gpl": "GPL-3.0",
    "gpl2": "GPL-2.0",
    "gpl3": "GPL-3.0",
    "gplv2": "GPL-2.0",
    "gplv3": "GPL-3.0",
    "lgpl": "LGPL-3.0",
    "agpl": "AGPL-3.0",
    "mpl": "MPL-2.0",
    "isc": "ISC",
    "unlicense": "Unlicense",
    "public domain": "Unlicense",
    "cc0": "CC0-1.0",
    "python": "PSF-2.0",
    "psf": "PSF-2.0",
}


def normalize_license(raw: str) -> str:
    cleaned = raw.strip()
    lower = cleaned.lower()
    if lower in LICENSE_ALIASES:
        return LICENSE_ALIASES[lower]
    return cleaned


def classify_license(license_id: str) -> str:
    normalized = normalize_license(license_id)
    if normalized in RESTRICTIVE_LICENSES:
        return "restrictive"
    if normalized in COPYLEFT_LICENSES:
        return "copyleft"
    if normalized in PERMISSIVE_LICENSES:
        return "permissive"
    if normalized.upper() in UNKNOWN_RISK_LICENSES:
        return "unknown"
    return "unclassified"


def check_compatibility(
    project_license: str, dependency_licenses: List[str]
) -> List[str]:
    proj_class = classify_license(project_license)
    incompatible = []

    for dep_license in dependency_licenses:
        dep_class = classify_license(dep_license)
        if proj_class == "permissive" and dep_class == "copyleft":
            incompatible.append(dep_license)
        if dep_class == "restrictive":
            incompatible.append(dep_license)

    return incompatible


def analyze_license(
    dep: DependencyScore,
    license_id: Optional[str] = None,
    project_license: str = "MIT",
) -> None:
    if not license_id or license_id.upper() in ("UNKNOWN", "NOASSERTION", ""):
        dep.add_finding(Finding(
            category=FindingCategory.LICENSE,
            severity=Severity.MEDIUM,
            package=dep.name,
            title="No license information found",
            description=(
                f"Package '{dep.name}' does not declare a license. "
                f"Using unlicensed code may expose your project to legal risk."
            ),
            recommendation=(
                "Contact the maintainer to clarify licensing. "
                "Consider replacing with a properly licensed alternative."
            ),
        ))
        return

    normalized = normalize_license(license_id)
    classification = classify_license(normalized)

    if classification == "copyleft":
        proj_class = classify_license(project_license)
        if proj_class == "permissive":
            dep.add_finding(Finding(
                category=FindingCategory.LICENSE,
                severity=Severity.HIGH,
                package=dep.name,
                title=f"Copyleft license ({normalized}) may be incompatible",
                description=(
                    f"Package '{dep.name}' uses copyleft license '{normalized}', "
                    f"which may require your project (licensed under '{project_license}') "
                    f"to also be released under a copyleft license."
                ),
                recommendation=(
                    "Review the copyleft obligations. Consider whether your usage "
                    "triggers the copyleft requirement, or find a permissively licensed "
                    "alternative."
                ),
                evidence=f"Package license: {normalized}, Project license: {project_license}",
            ))
        else:
            dep.add_finding(Finding(
                category=FindingCategory.LICENSE,
                severity=Severity.LOW,
                package=dep.name,
                title=f"Copyleft license: {normalized}",
                description=(
                    f"Package '{dep.name}' uses copyleft license '{normalized}'. "
                    f"Be aware of the obligations this imposes."
                ),
                recommendation="Review copyleft license obligations for your use case.",
                evidence=f"License: {normalized}",
            ))

    elif classification == "restrictive":
        dep.add_finding(Finding(
            category=FindingCategory.LICENSE,
            severity=Severity.HIGH,
            package=dep.name,
            title=f"Restrictive or non-open-source license: {normalized}",
            description=(
                f"Package '{dep.name}' uses license '{normalized}' which may impose "
                f"significant restrictions on commercial use or redistribution."
            ),
            recommendation=(
                "Review the license terms carefully. This license may prohibit "
                "certain uses or require specific compliance measures."
            ),
            evidence=f"License: {normalized}",
        ))

    elif classification == "unclassified":
        dep.add_finding(Finding(
            category=FindingCategory.LICENSE,
            severity=Severity.LOW,
            package=dep.name,
            title=f"Uncommon license: {normalized}",
            description=(
                f"Package '{dep.name}' uses license '{normalized}' which is not in "
                f"the standard classification database."
            ),
            recommendation="Review the license terms manually to assess compatibility.",
            evidence=f"License: {normalized}",
        ))
