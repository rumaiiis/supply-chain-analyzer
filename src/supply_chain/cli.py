"""CLI entry point for supply-chain-analyzer."""

from __future__ import annotations

import sys
from pathlib import Path

import click

from supply_chain import __version__
from supply_chain.demo import generate_demo_scan
from supply_chain.reporter import generate_html_report
from supply_chain.scanner import scan_directory, scan_file, scan_single_package
from supply_chain.scoring import ScanResult, Severity

SEVERITY_COLORS_CLI = {
    Severity.CRITICAL: "red",
    Severity.HIGH: "yellow",
    Severity.MEDIUM: "yellow",
    Severity.LOW: "blue",
    Severity.INFO: "white",
}


@click.group()
@click.version_option(version=__version__)
def main() -> None:
    """Supply chain security analyzer - scan dependencies for security risks."""
    pass


@main.command()
@click.option("--file", "-f", "filepath", help="Dependency file to scan")
@click.option("--dir", "-d", "directory", help="Project directory to scan")
@click.option("-o", "--output", help="Output HTML report path")
@click.option("--json", "json_output", is_flag=True, help="Output as JSON")
def scan(
    filepath: str | None,
    directory: str | None,
    output: str | None,
    json_output: bool,
) -> None:
    """Scan dependencies for security risks."""
    if not filepath and not directory:
        click.echo("Error: provide --file or --dir", err=True)
        sys.exit(1)

    click.echo(f"[*] Supply Chain Analyzer v{__version__}")

    if filepath:
        click.echo(f"[*] Scanning: {filepath}")
        result = scan_file(filepath)
    else:
        click.echo(f"[*] Scanning directory: {directory}")
        result = scan_directory(directory)  # type: ignore[arg-type]

    click.echo(f"[*] Analyzed {result.total_packages} packages")
    click.echo()

    _print_summary(result)

    if output:
        html = generate_html_report(result)
        Path(output).write_text(html, encoding="utf-8")
        click.echo(f"\n[+] HTML report saved: {output}")


@main.command()
@click.option("-o", "--output", default="demo_report.html", help="Output HTML report path")
def demo(output: str) -> None:
    """Generate a demo report with synthetic package data."""
    click.echo(f"[*] Supply Chain Analyzer v{__version__}")
    click.echo("[*] Generating demo scan with synthetic data...")

    result = generate_demo_scan()

    click.echo(f"[*] Demo scan: {result.total_packages} packages, "
               f"{result.total_findings} findings")
    click.echo()

    _print_summary(result)

    html = generate_html_report(result)
    Path(output).write_text(html, encoding="utf-8")
    click.echo(f"\n[+] HTML report saved: {output}")


@main.command()
@click.argument("package_name")
@click.option("--version", "-v", "version", help="Package version")
@click.option("--ecosystem", "-e", default="pypi", help="Package ecosystem (pypi/npm)")
def check(package_name: str, version: str | None, ecosystem: str) -> None:
    """Quick single package check."""
    click.echo(f"[*] Checking: {package_name} ({ecosystem})")

    dep = scan_single_package(package_name, version, ecosystem)

    if not dep.findings:
        click.secho(f"[+] No issues found for {package_name}", fg="green")
        return

    click.echo(f"[!] Risk score: {dep.risk_score:.1f}/10 ({dep.severity.value})")
    click.echo()

    for f in dep.findings:
        color = SEVERITY_COLORS_CLI.get(f.severity, "white")
        click.secho(f"  [{f.severity.value.upper()}] {f.title}", fg=color)
        click.echo(f"    {f.description}")
        click.secho(f"    Recommendation: {f.recommendation}", fg="cyan")
        click.echo()


def _print_summary(result: ScanResult) -> None:
    click.echo("Risk Summary:")
    click.echo(f"  Total packages:  {result.total_packages}")
    click.secho(
        f"  Critical:        {result.critical_count}",
        fg="red" if result.critical_count else None,
    )
    click.secho(
        f"  High:            {result.high_count}",
        fg="yellow" if result.high_count else None,
    )
    click.echo(f"  Medium:          {result.medium_count}")
    click.echo(f"  Low:             {result.low_count}")
    click.secho(
        f"  Clean:           {result.clean_count}",
        fg="green" if result.clean_count else None,
    )
    click.echo(f"  Total findings:  {result.total_findings}")

    if result.critical_count > 0 or result.high_count > 0:
        click.echo()
        click.echo("Top risks:")
        for dep in result.dependencies[:5]:
            if dep.findings:
                color = SEVERITY_COLORS_CLI.get(dep.severity, "white")
                click.secho(
                    f"  {dep.name} ({dep.version or 'any'}) - "
                    f"score {dep.risk_score:.1f} [{dep.severity.value}]",
                    fg=color,
                )
                for f in dep.findings[:2]:
                    click.echo(f"    - {f.title}")


if __name__ == "__main__":
    main()
