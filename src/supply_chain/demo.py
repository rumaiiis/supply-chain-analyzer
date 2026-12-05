"""Demo mode with synthetic package data for testing."""

from __future__ import annotations

from datetime import datetime, timezone, timedelta

from supply_chain.analyzers.abandonment import analyze_abandonment
from supply_chain.analyzers.license import analyze_license
from supply_chain.analyzers.maintainer import MaintainerInfo, analyze_maintainer
from supply_chain.analyzers.metadata import analyze_metadata
from supply_chain.analyzers.typosquat import analyze_typosquatting
from supply_chain.analyzers.vulnerability import analyze_vulnerabilities
from supply_chain.scoring import DependencyScore, ScanResult


def generate_demo_scan() -> ScanResult:
    result = ScanResult(source_file="demo_requirements.txt")
    now = datetime.now(timezone.utc)

    dep1 = DependencyScore(name="reqeusts", version="2.28.0", ecosystem="pypi")
    analyze_typosquatting(dep1)
    analyze_vulnerabilities(dep1)
    result.dependencies.append(dep1)

    dep2 = DependencyScore(name="flask", version="2.3.0", ecosystem="pypi")
    analyze_vulnerabilities(dep2)
    analyze_license(dep2, license_id="MIT")
    result.dependencies.append(dep2)

    dep3 = DependencyScore(name="djang0", version="4.2.0", ecosystem="pypi")
    analyze_typosquatting(dep3)
    result.dependencies.append(dep3)

    dep4 = DependencyScore(name="pyyaml", version="5.4.1", ecosystem="pypi")
    analyze_vulnerabilities(dep4)
    analyze_abandonment(
        dep4,
        last_release=now - timedelta(days=800),
        open_issues=45,
        total_issues=60,
    )
    result.dependencies.append(dep4)

    dep5 = DependencyScore(name="shady-crypto-lib", version="0.1.0", ecosystem="pypi")
    analyze_metadata(
        dep5,
        description="",
        homepage=None,
        repository=None,
        has_readme=False,
        download_count=12,
        version_count=1,
        has_install_hooks=True,
    )
    info = MaintainerInfo(
        username="newuser2024",
        package_count=1,
        is_new=True,
    )
    analyze_maintainer(dep5, info)
    result.dependencies.append(dep5)

    dep6 = DependencyScore(name="pillow", version="9.5.0", ecosystem="pypi")
    analyze_vulnerabilities(dep6)
    analyze_license(dep6, license_id="MIT")
    result.dependencies.append(dep6)

    dep7 = DependencyScore(name="crypto-utils", version="1.0.0", ecosystem="pypi")
    analyze_license(dep7, license_id="AGPL-3.0", project_license="MIT")
    result.dependencies.append(dep7)

    dep8 = DependencyScore(name="abandoned-logger", version="0.2.0", ecosystem="pypi")
    analyze_abandonment(
        dep8,
        last_release=now - timedelta(days=1200),
        open_issues=89,
        total_issues=95,
        archived=True,
    )
    result.dependencies.append(dep8)

    dep9 = DependencyScore(name="numpy", version="1.24.0", ecosystem="pypi")
    analyze_license(dep9, license_id="BSD-3-Clause")
    result.dependencies.append(dep9)

    dep10 = DependencyScore(name="urllib3", version="1.26.0", ecosystem="pypi")
    analyze_vulnerabilities(dep10)
    result.dependencies.append(dep10)

    dep11 = DependencyScore(name="jinja2", version="3.1.0", ecosystem="pypi")
    analyze_vulnerabilities(dep11)
    result.dependencies.append(dep11)

    dep12 = DependencyScore(name="cryptography", version="41.0.0", ecosystem="pypi")
    analyze_vulnerabilities(dep12)
    result.dependencies.append(dep12)

    dep13 = DependencyScore(name="suspicious-data-tool", version="0.0.1", ecosystem="pypi")
    info2 = MaintainerInfo(
        username="pkg_hijacker",
        package_count=1,
        is_new=True,
        ownership_changed=True,
        previous_owner="trusted_dev",
    )
    analyze_maintainer(dep13, info2)
    analyze_metadata(
        dep13,
        description="data tool",
        homepage=None,
        repository=None,
        download_count=3,
        version_count=1,
    )
    result.dependencies.append(dep13)

    dep14 = DependencyScore(name="internal-lib", version="2.0.0", ecosystem="pypi")
    analyze_license(dep14, license_id="SSPL-1.0", project_license="MIT")
    result.dependencies.append(dep14)

    dep15 = DependencyScore(name="pandas", version="2.1.0", ecosystem="pypi")
    analyze_license(dep15, license_id="BSD-3-Clause")
    result.dependencies.append(dep15)

    dep16 = DependencyScore(name="lod-ash", version="4.17.0", ecosystem="npm")
    analyze_typosquatting(dep16)
    result.dependencies.append(dep16)

    dep17 = DependencyScore(name="express", version="4.18.0", ecosystem="npm")
    analyze_vulnerabilities(dep17)
    analyze_license(dep17, license_id="MIT")
    result.dependencies.append(dep17)

    dep18 = DependencyScore(name="axios", version="1.5.0", ecosystem="npm")
    analyze_vulnerabilities(dep18)
    result.dependencies.append(dep18)

    dep19 = DependencyScore(name="scipy", version="1.11.0", ecosystem="pypi")
    analyze_license(dep19, license_id="BSD-3-Clause")
    result.dependencies.append(dep19)

    dep20 = DependencyScore(name="old-xml-parser", version="0.9.0", ecosystem="pypi")
    analyze_abandonment(
        dep20,
        last_release=now - timedelta(days=950),
        open_issues=30,
        total_issues=35,
        last_commit=now - timedelta(days=1100),
    )
    analyze_license(dep20, license_id="UNKNOWN")
    result.dependencies.append(dep20)

    result.dependencies.sort(key=lambda d: d.risk_score, reverse=True)
    return result
