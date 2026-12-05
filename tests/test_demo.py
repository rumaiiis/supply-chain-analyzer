"""Tests for demo mode."""

from supply_chain.demo import generate_demo_scan
from supply_chain.reporter import generate_html_report


def test_demo_generates_data():
    result = generate_demo_scan()
    assert result.total_packages == 20
    assert result.total_findings > 0


def test_demo_has_critical_findings():
    result = generate_demo_scan()
    assert result.critical_count > 0


def test_demo_has_mixed_ecosystems():
    result = generate_demo_scan()
    ecosystems = {d.ecosystem for d in result.dependencies}
    assert "pypi" in ecosystems
    assert "npm" in ecosystems


def test_demo_sorted_by_risk():
    result = generate_demo_scan()
    scores = [d.risk_score for d in result.dependencies]
    assert scores == sorted(scores, reverse=True)


def test_demo_report_generates():
    result = generate_demo_scan()
    html = generate_html_report(result)
    assert len(html) > 1000
    assert "Supply Chain Security Report" in html
    assert "Critical" in html


def test_demo_report_has_charts():
    result = generate_demo_scan()
    html = generate_html_report(result)
    assert "<svg" in html
    assert "circle" in html or "path" in html or "rect" in html
