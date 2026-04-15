"""
Reporter — renders scan results in multiple formats.

Supported formats:
  terminal  – Rich coloured table (default)
  json      – Machine-readable JSON
  html      – Self-contained HTML report
  sarif     – SARIF 2.1.0 (GitHub Security tab)
  junit     – JUnit XML (GitLab / Jenkins)
"""

from __future__ import annotations

import json
import xml.etree.ElementTree as ET
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional

from rich.console import Console
from rich.panel import Panel
from rich.rule import Rule as RichRule
from rich.table import Table
from rich.text import Text
from rich import box

from infracheck.models import Category, Finding, ScanResult, Severity


# ── Terminal Reporter ─────────────────────────────────────────────────────────

class TerminalReporter:
    def __init__(self, console: Optional[Console] = None):
        self.console = console or Console()

    def report(self, result: ScanResult, min_severity: Severity = Severity.LOW) -> None:
        c = self.console
        visible = [f for f in result.sorted_findings() if f.severity >= min_severity]

        # ── Header ──
        c.print()
        c.print(Panel(
            "[bold white]infracheck[/bold white] v2.0  •  Terraform Security & Best Practices Scanner\n"
            "[dim]github.com/asier-caballero/infracheck  |  55 rules  |  AWS · Azure · GCP[/dim]",
            style="bold blue", box=box.ROUNDED,
        ))

        # ── Summary bar ──
        counts = result.count_by_severity()
        parts = []
        for sev in (Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM, Severity.LOW):
            n = counts.get(sev, 0)
            parts.append(f"{sev.label}[/{sev.color}] [{sev.color}]{n}[/{sev.color}]" if False
                         else f"[{sev.color}]{sev.label}: {n}[/{sev.color}]")

        c.print(f"\n  📁 [dim]Path:[/dim] [white]{result.path}[/white]   "
                f"[dim]Files:[/dim] [white]{result.files_scanned}[/white]   "
                f"[dim]Findings:[/dim] [white]{len(visible)}[/white]"
                + (f"   [dim]Suppressed (baseline):[/dim] [white]{result.suppressed}[/white]" if result.suppressed else "")
                + f"   [dim]Duration:[/dim] [white]{result.duration_ms:.0f}ms[/white]")
        c.print("  " + "   ".join(parts))

        # ── Score ──
        color, label = result.score_label
        bar_filled = result.score // 5
        bar = "█" * bar_filled + "░" * (20 - bar_filled)
        c.print(Panel(
            f"[bold {color}]Security Score: {result.score}/100[/bold {color}]  [{color}]{bar}[/{color}]\n"
            f"[{color}]{label}[/{color}]",
            box=box.SIMPLE_HEAVY, expand=False,
        ))

        if not visible:
            c.print("\n[green]✅ No findings at or above the selected severity threshold.[/green]\n")
            return

        # ── Findings table ──
        c.print()
        table = Table(
            box=box.MINIMAL_HEAVY_HEAD, show_header=True,
            header_style="bold white", border_style="dim",
            row_styles=["", "dim"], expand=True,
        )
        table.add_column("Sev", width=10, no_wrap=True)
        table.add_column("Category", width=16, no_wrap=True)
        table.add_column("Rule ID", width=14, no_wrap=True)
        table.add_column("Resource", width=35)
        table.add_column("File : Line", width=30)
        table.add_column("Issue", ratio=1)

        for f in visible:
            table.add_row(
                Text(f.severity.label, style=f.severity.color),
                f"{f.category.icon} {f.category}",
                f"[bold cyan]{f.rule_id}[/bold cyan]",
                f"[italic]{f.resource}[/italic]",
                f"[dim]{Path(f.file).name}[/dim]:[cyan]{f.line}[/cyan]",
                f.title,
            )
        c.print(table)

        # ── Category breakdown ──
        c.print()
        cat_counts = result.count_by_category()
        cat_parts = [f"{cat.icon} [{_cat_rich_color(cat)}]{cat}: {n}[/{_cat_rich_color(cat)}]"
                     for cat, n in sorted(cat_counts.items(), key=lambda x: -x[1])]
        c.print("  " + "   ".join(cat_parts))

        # ── Recommendations (deduplicated by rule) ──
        c.print()
        c.print(RichRule("[bold]Recommendations[/bold]", style="dim"))
        seen: set[str] = set()
        for f in visible:
            if f.rule_id in seen:
                continue
            seen.add(f.rule_id)
            c.print(f"\n  [{f.severity.color}]{f.severity.label}[/{f.severity.color}]  "
                    f"[bold cyan]{f.rule_id}[/bold cyan]  {f.title}")
            c.print(f"  [dim]→ {f.recommendation}[/dim]")
            if f.references:
                c.print(f"  [dim]📎 {f.references[0]}[/dim]")

        c.print()
        c.print("[dim]Export: --output json | html | sarif | junit[/dim]")
        c.print()


def _cat_rich_color(cat: Category) -> str:
    return {
        Category.SECURITY: "magenta",
        Category.FINOPS: "green",
        Category.RELIABILITY: "blue",
        Category.BEST_PRACTICE: "white",
        Category.COMPLIANCE: "yellow",
    }.get(cat, "white")


# ── JSON Reporter ─────────────────────────────────────────────────────────────

class JSONReporter:
    def report(self, result: ScanResult, min_severity: Severity = Severity.LOW) -> str:
        visible = [f for f in result.sorted_findings() if f.severity >= min_severity]
        output = {
            "infracheck_version": "2.0.0",
            "generated_at": datetime.now(timezone.utc).isoformat(),
            "path": result.path,
            "files_scanned": result.files_scanned,
            "score": result.score,
            "duration_ms": round(result.duration_ms, 1),
            "suppressed": result.suppressed,
            "summary": {
                str(sev): count
                for sev, count in result.count_by_severity().items()
            },
            "total_findings": len(visible),
            "findings": [f.to_dict() for f in visible],
        }
        return json.dumps(output, indent=2, ensure_ascii=False)


# ── HTML Reporter ─────────────────────────────────────────────────────────────

class HTMLReporter:
    def report(self, result: ScanResult, min_severity: Severity = Severity.LOW) -> str:
        visible = [f for f in result.sorted_findings() if f.severity >= min_severity]
        counts = result.count_by_severity()
        score_color = {"green": "#16a34a", "yellow": "#ca8a04", "dark_orange": "#ea580c", "red": "#dc2626"}[result.score_label[0]]
        now = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")

        def sev_badge(sev: Severity) -> str:
            return f'<span class="badge" style="background:{sev.html_color}">{sev}</span>'

        def finding_rows() -> str:
            if not visible:
                return '<tr><td colspan="6" style="text-align:center;padding:2rem;color:#6b7280">✅ No findings at selected severity</td></tr>'
            rows = []
            for f in visible:
                rows.append(f"""
                <tr>
                  <td>{sev_badge(f.severity)}</td>
                  <td><span class="cat-badge" style="background:{f.category.html_color}20;color:{f.category.html_color}">{f.category.icon} {f.category}</span></td>
                  <td><code class="rule-id">{f.rule_id}</code></td>
                  <td class="mono">{_esc(f.resource)}</td>
                  <td class="mono">{_esc(Path(f.file).name)}:{f.line}</td>
                  <td>{_esc(f.title)}</td>
                </tr>""")
            return "".join(rows)

        def rec_cards() -> str:
            seen: set[str] = set()
            cards = []
            for f in visible:
                if f.rule_id in seen:
                    continue
                seen.add(f.rule_id)
                refs_html = "".join(
                    f'<a href="{r}" target="_blank" rel="noopener">{r}</a>' for r in f.references
                )
                fix_html = f'<pre class="fix-example"><code>{_esc(f.fix_example)}</code></pre>' if f.fix_example else ""
                cards.append(f"""
                <div class="rec-card">
                  <div class="rec-header">
                    <span class="badge" style="background:{f.severity.html_color}">{f.severity}</span>
                    <code class="rule-id">{f.rule_id}</code>
                    <strong>{_esc(f.title)}</strong>
                  </div>
                  <p class="rec-desc">{_esc(f.description)}</p>
                  <div class="rec-fix"><strong>🔧 Fix:</strong> {_esc(f.recommendation)}</div>
                  {fix_html}
                  {f'<div class="rec-refs"><strong>📎 References:</strong> {refs_html}</div>' if refs_html else ''}
                </div>""")
            return "".join(cards) if cards else "<p>No recommendations.</p>"

        bar_pct = result.score
        return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>infracheck Report — {_esc(result.path)}</title>
<style>
  *{{box-sizing:border-box;margin:0;padding:0}}
  body{{font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',sans-serif;background:#0f172a;color:#e2e8f0;line-height:1.6}}
  .container{{max-width:1200px;margin:0 auto;padding:2rem}}
  header{{background:linear-gradient(135deg,#1e3a5f,#0f172a);padding:2rem;border-radius:12px;margin-bottom:2rem;border:1px solid #1e40af}}
  header h1{{font-size:1.8rem;color:#60a5fa;margin-bottom:.25rem}}
  header .meta{{color:#94a3b8;font-size:.9rem}}
  .score-section{{display:grid;grid-template-columns:1fr 1fr 1fr 1fr 1fr;gap:1rem;margin-bottom:2rem}}
  .score-card{{background:#1e293b;border-radius:10px;padding:1.5rem;text-align:center;border:1px solid #334155}}
  .score-card .num{{font-size:2.5rem;font-weight:700;line-height:1}}
  .score-card .label{{color:#94a3b8;font-size:.85rem;margin-top:.5rem}}
  .score-main{{background:#1e293b;border-radius:10px;padding:1.5rem;border:1px solid #334155;display:flex;flex-direction:column;justify-content:center}}
  .score-num{{font-size:3rem;font-weight:800;color:{score_color}}}
  .score-bar-bg{{height:8px;background:#334155;border-radius:4px;margin:.75rem 0}}
  .score-bar{{height:8px;background:{score_color};border-radius:4px;width:{bar_pct}%;transition:width 1s ease}}
  .badge{{display:inline-block;padding:.2rem .6rem;border-radius:4px;font-size:.75rem;font-weight:600;color:#fff;white-space:nowrap}}
  .cat-badge{{display:inline-block;padding:.2rem .6rem;border-radius:4px;font-size:.75rem;font-weight:500;white-space:nowrap}}
  .rule-id{{background:#1e3a5f;color:#60a5fa;padding:.1rem .4rem;border-radius:3px;font-size:.8rem;font-family:monospace}}
  section{{background:#1e293b;border-radius:10px;padding:1.5rem;margin-bottom:2rem;border:1px solid #334155}}
  section h2{{font-size:1.1rem;margin-bottom:1rem;color:#e2e8f0}}
  table{{width:100%;border-collapse:collapse;font-size:.875rem}}
  th{{text-align:left;padding:.75rem .5rem;border-bottom:2px solid #334155;color:#94a3b8;font-weight:600;white-space:nowrap}}
  td{{padding:.6rem .5rem;border-bottom:1px solid #1e293b;vertical-align:top}}
  tr:hover td{{background:#0f172a}}
  .mono{{font-family:monospace;font-size:.8rem;color:#94a3b8}}
  .rec-card{{background:#0f172a;border:1px solid #334155;border-radius:8px;padding:1.25rem;margin-bottom:1rem}}
  .rec-header{{display:flex;align-items:center;gap:.5rem;margin-bottom:.75rem;flex-wrap:wrap}}
  .rec-desc{{color:#94a3b8;font-size:.875rem;margin-bottom:.75rem}}
  .rec-fix{{background:#1e293b;border-left:3px solid #3b82f6;padding:.75rem;border-radius:0 6px 6px 0;font-size:.875rem;margin-bottom:.5rem}}
  .rec-refs{{font-size:.8rem;color:#64748b;margin-top:.5rem}}
  .rec-refs a{{color:#60a5fa;text-decoration:none}}
  .fix-example{{background:#020817;border:1px solid #334155;border-radius:6px;padding:1rem;overflow-x:auto;margin:.5rem 0}}
  .fix-example code{{font-size:.8rem;color:#a5f3fc;font-family:monospace}}
  footer{{text-align:center;color:#475569;font-size:.8rem;padding:1rem}}
  @media(max-width:768px){{.score-section{{grid-template-columns:1fr 1fr}}}}
</style>
</head>
<body>
<div class="container">
  <header>
    <h1>🔍 infracheck Report</h1>
    <div class="meta">
      Path: <strong>{_esc(result.path)}</strong> &nbsp;·&nbsp;
      Files scanned: <strong>{result.files_scanned}</strong> &nbsp;·&nbsp;
      Generated: <strong>{now}</strong> &nbsp;·&nbsp;
      Duration: <strong>{result.duration_ms:.0f}ms</strong>
      {f' &nbsp;·&nbsp; Baseline suppressed: <strong>{result.suppressed}</strong>' if result.suppressed else ''}
    </div>
  </header>

  <div class="score-section">
    <div class="score-main score-card">
      <div class="score-num">{result.score}<span style="font-size:1.5rem;color:#94a3b8">/100</span></div>
      <div class="score-bar-bg"><div class="score-bar"></div></div>
      <div class="label" style="color:{score_color}">{result.score_label[1]}</div>
    </div>
    <div class="score-card">
      <div class="num" style="color:#dc2626">{counts.get(Severity.CRITICAL,0)}</div>
      <div class="label">🔴 Critical</div>
    </div>
    <div class="score-card">
      <div class="num" style="color:#ea580c">{counts.get(Severity.HIGH,0)}</div>
      <div class="label">🟠 High</div>
    </div>
    <div class="score-card">
      <div class="num" style="color:#d97706">{counts.get(Severity.MEDIUM,0)}</div>
      <div class="label">🟡 Medium</div>
    </div>
    <div class="score-card">
      <div class="num" style="color:#0891b2">{counts.get(Severity.LOW,0)}</div>
      <div class="label">🔵 Low</div>
    </div>
  </div>

  <section>
    <h2>📋 Findings ({len(visible)})</h2>
    <table>
      <thead>
        <tr>
          <th>Severity</th><th>Category</th><th>Rule</th>
          <th>Resource</th><th>File:Line</th><th>Issue</th>
        </tr>
      </thead>
      <tbody>{finding_rows()}</tbody>
    </table>
  </section>

  <section>
    <h2>🔧 Recommendations</h2>
    {rec_cards()}
  </section>

  <footer>
    Generated by <strong>infracheck v2.0.0</strong> &nbsp;·&nbsp;
    <a href="https://github.com/asier-caballero/infracheck" style="color:#60a5fa">github.com/asier-caballero/infracheck</a>
    &nbsp;·&nbsp; Author: <a href="https://linkedin.com/in/asier-caballero" style="color:#60a5fa">Asier Caballero</a>
  </footer>
</div>
</body>
</html>"""


def _esc(s: str) -> str:
    """HTML-escape a string."""
    return (s
            .replace("&", "&amp;")
            .replace("<", "&lt;")
            .replace(">", "&gt;")
            .replace('"', "&quot;"))


# ── SARIF Reporter ────────────────────────────────────────────────────────────

class SARIFReporter:
    """
    SARIF 2.1.0 — compatible with GitHub Code Scanning and VS Code SARIF viewer.
    https://docs.oasis-open.org/sarif/sarif/v2.1.0/sarif-v2.1.0.html
    """

    _SARIF_LEVELS = {
        Severity.CRITICAL: "error",
        Severity.HIGH: "error",
        Severity.MEDIUM: "warning",
        Severity.LOW: "note",
        Severity.INFO: "none",
    }

    def report(self, result: ScanResult, min_severity: Severity = Severity.LOW) -> str:
        from infracheck.rules import ALL_RULES

        visible = [f for f in result.sorted_findings() if f.severity >= min_severity]
        rules_used = {f.rule_id for f in visible}

        sarif_rules = []
        for r in ALL_RULES:
            if r.id not in rules_used:
                continue
            sarif_rules.append({
                "id": r.id,
                "name": r.id.replace("-", ""),
                "shortDescription": {"text": r.title},
                "fullDescription": {"text": r.description},
                "helpUri": r.references[0] if r.references else "https://github.com/asier-caballero/infracheck",
                "help": {"text": r.recommendation, "markdown": f"**Fix:** {r.recommendation}"},
                "defaultConfiguration": {"level": self._SARIF_LEVELS[r.severity]},
                "properties": {
                    "tags": [str(r.category), str(r.severity)],
                    "precision": "high",
                    "security-severity": str(self._cvss_score(r.severity)),
                },
            })

        results = []
        for f in visible:
            results.append({
                "ruleId": f.rule_id,
                "level": self._SARIF_LEVELS[f.severity],
                "message": {"text": f"{f.title}\n\n{f.description}\n\nFix: {f.recommendation}"},
                "locations": [{
                    "physicalLocation": {
                        "artifactLocation": {"uri": f.file.replace("\\", "/"), "uriBaseId": "%SRCROOT%"},
                        "region": {"startLine": max(1, f.line)},
                    },
                    "logicalLocations": [{"name": f.resource, "kind": "resource"}],
                }],
                "fingerprints": {"infracheck/v1": f.fingerprint},
                "properties": {
                    "category": str(f.category),
                    "resource": f.resource,
                },
            })

        sarif = {
            "version": "2.1.0",
            "$schema": "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json",
            "runs": [{
                "tool": {
                    "driver": {
                        "name": "infracheck",
                        "version": "2.0.0",
                        "informationUri": "https://github.com/asier-caballero/infracheck",
                        "rules": sarif_rules,
                    }
                },
                "results": results,
                "artifacts": [{"location": {"uri": result.path}}],
            }],
        }
        return json.dumps(sarif, indent=2, ensure_ascii=False)

    def _cvss_score(self, sev: Severity) -> float:
        return {
            Severity.CRITICAL: 9.0,
            Severity.HIGH: 7.0,
            Severity.MEDIUM: 5.0,
            Severity.LOW: 2.0,
            Severity.INFO: 0.0,
        }[sev]


# ── JUnit XML Reporter ────────────────────────────────────────────────────────

class JUnitReporter:
    """
    JUnit XML format — compatible with GitLab CI, Jenkins, and CircleCI.
    Each rule becomes a test suite; each finding becomes a test failure.
    """

    def report(self, result: ScanResult, min_severity: Severity = Severity.LOW) -> str:
        visible = [f for f in result.sorted_findings() if f.severity >= min_severity]

        # Group findings by rule_id
        by_rule: dict[str, list[Finding]] = {}
        for f in visible:
            by_rule.setdefault(f.rule_id, []).append(f)

        from infracheck.rules import ALL_RULES, RULES_BY_ID

        root = ET.Element("testsuites",
                          name="infracheck",
                          tests=str(len(visible) or 1),
                          failures=str(len(visible)),
                          time=str(round(result.duration_ms / 1000, 3)))

        if not visible:
            suite = ET.SubElement(root, "testsuite", name="infracheck", tests="1", failures="0")
            ET.SubElement(suite, "testcase", name="no_findings", classname="infracheck")
            return ET.tostring(root, encoding="unicode", xml_declaration=True)

        for rule_id, findings in sorted(by_rule.items()):
            rule = RULES_BY_ID.get(rule_id)
            suite_name = f"infracheck.{rule_id}"
            suite = ET.SubElement(root, "testsuite",
                                  name=suite_name,
                                  tests=str(len(findings)),
                                  failures=str(len(findings)))
            for f in findings:
                case = ET.SubElement(suite, "testcase",
                                     name=f"{f.resource}:{f.line}",
                                     classname=rule_id,
                                     file=f.file,
                                     line=str(f.line))
                failure = ET.SubElement(case, "failure",
                                        message=f.title,
                                        type=str(f.severity))
                failure.text = (
                    f"Rule: {f.rule_id}\n"
                    f"Severity: {f.severity}\n"
                    f"Resource: {f.resource}\n"
                    f"File: {f.file}:{f.line}\n\n"
                    f"Description:\n{f.description}\n\n"
                    f"Recommendation:\n{f.recommendation}"
                )

        ET.indent(root, space="  ")
        return ET.tostring(root, encoding="unicode", xml_declaration=True)


# ── Reporter factory ──────────────────────────────────────────────────────────

FORMATS = ("terminal", "json", "html", "sarif", "junit")


def get_reporter(fmt: str) -> TerminalReporter | JSONReporter | HTMLReporter | SARIFReporter | JUnitReporter:
    mapping = {
        "terminal": TerminalReporter,
        "json": JSONReporter,
        "html": HTMLReporter,
        "sarif": SARIFReporter,
        "junit": JUnitReporter,
    }
    cls = mapping.get(fmt.lower())
    if not cls:
        raise ValueError(f"Unknown output format '{fmt}'. Valid: {', '.join(FORMATS)}")
    return cls()
