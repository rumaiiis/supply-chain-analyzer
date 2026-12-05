"""HTML report generator with dependency risk matrix and charts."""

from __future__ import annotations

from datetime import datetime
from typing import Dict, List

from supply_chain.scoring import (
    DependencyScore,
    FindingCategory,
    ScanResult,
    Severity,
)


SEVERITY_COLORS = {
    Severity.CRITICAL: "#dc2626",
    Severity.HIGH: "#ea580c",
    Severity.MEDIUM: "#d97706",
    Severity.LOW: "#2563eb",
    Severity.INFO: "#6b7280",
}

CATEGORY_LABELS = {
    FindingCategory.TYPOSQUAT: "Typosquatting",
    FindingCategory.MAINTAINER: "Maintainer Risk",
    FindingCategory.ABANDONMENT: "Abandonment",
    FindingCategory.VULNERABILITY: "Vulnerability",
    FindingCategory.LICENSE: "License Risk",
    FindingCategory.METADATA: "Metadata",
}


def generate_html_report(result: ScanResult) -> str:
    now = datetime.now().strftime("%Y-%m-%d %H:%M")
    source = result.source_file or "unknown"

    category_counts = _count_by_category(result)
    severity_counts = _count_by_severity(result)

    html = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>Supply Chain Security Report</title>
<style>
* {{ margin: 0; padding: 0; box-sizing: border-box; }}
body {{ font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif;
       background: #0f172a; color: #e2e8f0; line-height: 1.6; }}
.container {{ max-width: 1200px; margin: 0 auto; padding: 20px; }}
.header {{ background: linear-gradient(135deg, #1e293b, #334155);
           border-radius: 12px; padding: 30px; margin-bottom: 24px;
           border: 1px solid #475569; }}
.header h1 {{ font-size: 28px; color: #f8fafc; margin-bottom: 8px; }}
.header .meta {{ color: #94a3b8; font-size: 14px; }}
.summary-grid {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(200px, 1fr));
                 gap: 16px; margin-bottom: 24px; }}
.summary-card {{ background: #1e293b; border-radius: 8px; padding: 20px;
                 border: 1px solid #334155; text-align: center; }}
.summary-card .number {{ font-size: 36px; font-weight: 700; }}
.summary-card .label {{ color: #94a3b8; font-size: 13px; text-transform: uppercase;
                        letter-spacing: 0.5px; margin-top: 4px; }}
.card {{ background: #1e293b; border-radius: 8px; padding: 24px;
         border: 1px solid #334155; margin-bottom: 24px; }}
.card h2 {{ font-size: 18px; color: #f8fafc; margin-bottom: 16px;
            padding-bottom: 8px; border-bottom: 1px solid #334155; }}
.risk-table {{ width: 100%; border-collapse: collapse; }}
.risk-table th {{ text-align: left; padding: 10px 12px; background: #0f172a;
                  color: #94a3b8; font-size: 12px; text-transform: uppercase;
                  letter-spacing: 0.5px; }}
.risk-table td {{ padding: 10px 12px; border-top: 1px solid #334155; }}
.risk-table tr:hover {{ background: #334155; }}
.badge {{ display: inline-block; padding: 2px 8px; border-radius: 4px;
          font-size: 11px; font-weight: 600; text-transform: uppercase; }}
.badge-critical {{ background: #dc262633; color: #fca5a5; }}
.badge-high {{ background: #ea580c33; color: #fdba74; }}
.badge-medium {{ background: #d9770633; color: #fcd34d; }}
.badge-low {{ background: #2563eb33; color: #93c5fd; }}
.badge-info {{ background: #6b728033; color: #d1d5db; }}
.finding {{ background: #0f172a; border-radius: 6px; padding: 14px;
            margin-bottom: 10px; border-left: 3px solid #475569; }}
.finding-title {{ font-weight: 600; color: #f8fafc; margin-bottom: 4px; }}
.finding-desc {{ color: #94a3b8; font-size: 13px; margin-bottom: 6px; }}
.finding-rec {{ color: #22d3ee; font-size: 13px; }}
.chart-container {{ display: flex; justify-content: center; margin: 20px 0; }}
.footer {{ text-align: center; color: #64748b; font-size: 12px; padding: 20px 0; }}
.score-bar {{ height: 6px; background: #334155; border-radius: 3px; overflow: hidden; }}
.score-fill {{ height: 100%; border-radius: 3px; }}
</style>
</head>
<body>
<div class="container">
  <div class="header">
    <h1>Supply Chain Security Report</h1>
    <div class="meta">Source: {source} | Generated: {now} | supply-chain-analyzer v1.0.0</div>
  </div>

  <div class="summary-grid">
    <div class="summary-card">
      <div class="number">{result.total_packages}</div>
      <div class="label">Total Packages</div>
    </div>
    <div class="summary-card">
      <div class="number" style="color: #dc2626">{result.critical_count}</div>
      <div class="label">Critical</div>
    </div>
    <div class="summary-card">
      <div class="number" style="color: #ea580c">{result.high_count}</div>
      <div class="label">High</div>
    </div>
    <div class="summary-card">
      <div class="number" style="color: #d97706">{result.medium_count}</div>
      <div class="label">Medium</div>
    </div>
    <div class="summary-card">
      <div class="number" style="color: #2563eb">{result.low_count}</div>
      <div class="label">Low</div>
    </div>
    <div class="summary-card">
      <div class="number" style="color: #22c55e">{result.clean_count}</div>
      <div class="label">Clean</div>
    </div>
  </div>

  <div class="card">
    <h2>Risk Distribution</h2>
    <div class="chart-container">
      {_generate_severity_pie(severity_counts)}
    </div>
  </div>

  <div class="card">
    <h2>Findings by Category</h2>
    <div class="chart-container">
      {_generate_category_bar(category_counts)}
    </div>
  </div>

  <div class="card">
    <h2>Dependency Risk Matrix</h2>
    <table class="risk-table">
      <thead>
        <tr>
          <th>Package</th>
          <th>Version</th>
          <th>Ecosystem</th>
          <th>Risk Score</th>
          <th>Severity</th>
          <th>Findings</th>
        </tr>
      </thead>
      <tbody>
        {"".join(_render_dep_row(d) for d in result.dependencies)}
      </tbody>
    </table>
  </div>

  {_render_findings_detail(result)}

  <div class="footer">
    Generated by supply-chain-analyzer v1.0.0
  </div>
</div>
</body>
</html>"""
    return html


def _render_dep_row(dep: DependencyScore) -> str:
    badge_class = f"badge-{dep.severity.value}"
    score_color = SEVERITY_COLORS.get(dep.severity, "#6b7280")
    score_pct = min(100, dep.risk_score * 10)
    return f"""<tr>
  <td><strong>{dep.name}</strong></td>
  <td>{dep.version or '-'}</td>
  <td>{dep.ecosystem}</td>
  <td>
    <div style="display: flex; align-items: center; gap: 8px;">
      <span>{dep.risk_score:.1f}</span>
      <div class="score-bar" style="flex: 1;">
        <div class="score-fill" style="width: {score_pct}%; background: {score_color};"></div>
      </div>
    </div>
  </td>
  <td><span class="badge {badge_class}">{dep.severity.value}</span></td>
  <td>{len(dep.findings)}</td>
</tr>"""


def _render_findings_detail(result: ScanResult) -> str:
    sections = []
    for dep in result.dependencies:
        if not dep.findings:
            continue
        findings_html = ""
        for f in dep.findings:
            badge_class = f"badge-{f.severity.value}"
            cat_label = CATEGORY_LABELS.get(f.category, f.category.value)
            findings_html += f"""<div class="finding" style="border-left-color: {SEVERITY_COLORS.get(f.severity, '#475569')};">
  <div class="finding-title">
    <span class="badge {badge_class}">{f.severity.value}</span>
    <span class="badge" style="background: #475569; color: #e2e8f0;">{cat_label}</span>
    {f.title}
  </div>
  <div class="finding-desc">{f.description}</div>
  <div class="finding-rec">Recommendation: {f.recommendation}</div>
</div>"""
        sections.append(f"""<div class="card">
  <h2>{dep.name} ({len(dep.findings)} findings)</h2>
  {findings_html}
</div>""")
    return "\n".join(sections)


def _count_by_category(result: ScanResult) -> Dict[FindingCategory, int]:
    counts: Dict[FindingCategory, int] = {}
    for dep in result.dependencies:
        for f in dep.findings:
            counts[f.category] = counts.get(f.category, 0) + 1
    return counts


def _count_by_severity(result: ScanResult) -> Dict[Severity, int]:
    counts: Dict[Severity, int] = {}
    for dep in result.dependencies:
        for f in dep.findings:
            counts[f.severity] = counts.get(f.severity, 0) + 1
    return counts


def _generate_severity_pie(counts: Dict[Severity, int]) -> str:
    total = sum(counts.values())
    if total == 0:
        return '<svg width="300" height="200"><text x="150" y="100" text-anchor="middle" fill="#94a3b8">No findings</text></svg>'

    items = [
        (Severity.CRITICAL, "Critical"),
        (Severity.HIGH, "High"),
        (Severity.MEDIUM, "Medium"),
        (Severity.LOW, "Low"),
        (Severity.INFO, "Info"),
    ]

    svg_parts = ['<svg width="400" height="220" viewBox="0 0 400 220">']
    cx, cy, r = 120, 110, 80
    start_angle = 0

    import math
    for severity, label in items:
        count = counts.get(severity, 0)
        if count == 0:
            continue
        angle = (count / total) * 360
        end_angle = start_angle + angle
        large_arc = 1 if angle > 180 else 0
        x1 = cx + r * math.cos(math.radians(start_angle - 90))
        y1 = cy + r * math.sin(math.radians(start_angle - 90))
        x2 = cx + r * math.cos(math.radians(end_angle - 90))
        y2 = cy + r * math.sin(math.radians(end_angle - 90))
        color = SEVERITY_COLORS[severity]

        if angle >= 359.9:
            svg_parts.append(
                f'<circle cx="{cx}" cy="{cy}" r="{r}" fill="{color}" opacity="0.8"/>'
            )
        else:
            svg_parts.append(
                f'<path d="M{cx},{cy} L{x1:.1f},{y1:.1f} A{r},{r} 0 {large_arc},1 '
                f'{x2:.1f},{y2:.1f} Z" fill="{color}" opacity="0.8"/>'
            )
        start_angle = end_angle

    legend_x = 240
    legend_y = 40
    for severity, label in items:
        count = counts.get(severity, 0)
        if count == 0:
            continue
        color = SEVERITY_COLORS[severity]
        pct = (count / total) * 100
        svg_parts.append(
            f'<rect x="{legend_x}" y="{legend_y}" width="12" height="12" '
            f'rx="2" fill="{color}" opacity="0.8"/>'
        )
        svg_parts.append(
            f'<text x="{legend_x + 18}" y="{legend_y + 10}" fill="#e2e8f0" '
            f'font-size="12">{label}: {count} ({pct:.0f}%)</text>'
        )
        legend_y += 24

    svg_parts.append("</svg>")
    return "\n".join(svg_parts)


def _generate_category_bar(counts: Dict[FindingCategory, int]) -> str:
    if not counts:
        return '<svg width="400" height="200"><text x="200" y="100" text-anchor="middle" fill="#94a3b8">No findings</text></svg>'

    max_val = max(counts.values()) if counts else 1
    bar_width = 50
    gap = 15
    items = list(counts.items())
    total_width = len(items) * (bar_width + gap)
    height = 220

    svg_parts = [f'<svg width="{max(total_width + 40, 400)}" height="{height}" '
                 f'viewBox="0 0 {max(total_width + 40, 400)} {height}">']

    colors = {
        FindingCategory.TYPOSQUAT: "#dc2626",
        FindingCategory.MAINTAINER: "#ea580c",
        FindingCategory.ABANDONMENT: "#d97706",
        FindingCategory.VULNERABILITY: "#7c3aed",
        FindingCategory.LICENSE: "#2563eb",
        FindingCategory.METADATA: "#6b7280",
    }

    x = 30
    for category, count in items:
        bar_height = max(5, (count / max_val) * 150)
        y = 170 - bar_height
        color = colors.get(category, "#6b7280")
        label = CATEGORY_LABELS.get(category, category.value)

        svg_parts.append(
            f'<rect x="{x}" y="{y}" width="{bar_width}" height="{bar_height}" '
            f'rx="4" fill="{color}" opacity="0.8"/>'
        )
        svg_parts.append(
            f'<text x="{x + bar_width // 2}" y="{y - 5}" text-anchor="middle" '
            f'fill="#e2e8f0" font-size="12" font-weight="600">{count}</text>'
        )
        svg_parts.append(
            f'<text x="{x + bar_width // 2}" y="190" text-anchor="middle" '
            f'fill="#94a3b8" font-size="10" transform="rotate(-30, '
            f'{x + bar_width // 2}, 190)">{label}</text>'
        )
        x += bar_width + gap

    svg_parts.append("</svg>")
    return "\n".join(svg_parts)
