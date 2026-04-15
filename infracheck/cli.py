"""infracheck CLI — entry point for all commands."""

from __future__ import annotations

import sys
from pathlib import Path
from typing import Optional

import typer
from rich.console import Console
from rich.table import Table
from rich.panel import Panel
from rich import box

from infracheck.models import Severity
from infracheck.config import InfracheckConfig
from infracheck.reporter import FORMATS

app = typer.Typer(
    name="infracheck",
    help="🔍 infracheck v2.0 — Terraform Security & Best-Practices Scanner",
    add_completion=False,
    rich_markup_mode="rich",
    no_args_is_help=True,
)
console = Console()
err_console = Console(stderr=True)


# ── scan ──────────────────────────────────────────────────────────────────────

@app.command()
def scan(
    path: Path = typer.Argument(..., help="Path to a Terraform directory or .tf file.", exists=True),
    output: str = typer.Option("terminal", "--output", "-o",
        help=f"Output format: {' | '.join(FORMATS)}"),
    output_file: Optional[Path] = typer.Option(None, "--output-file", "-f",
        help="Write output to file instead of stdout."),
    min_severity: str = typer.Option("LOW", "--min-severity", "-s",
        help="Minimum severity: CRITICAL | HIGH | MEDIUM | LOW"),
    fail_on: Optional[str] = typer.Option(None, "--fail-on",
        help="Exit code 1 if findings at this severity or above exist."),
    config_file: Optional[Path] = typer.Option(None, "--config", "-c",
        help="Path to .infracheck.yml config file."),
    baseline_file: Optional[Path] = typer.Option(None, "--baseline",
        help="Path to baseline JSON file. New findings only will be reported."),
    no_baseline: bool = typer.Option(False, "--no-baseline",
        help="Ignore baseline file even if present."),
):
    """
    Scan Terraform files for misconfigurations, security issues and FinOps risks.

    \b
    Examples:
      infracheck scan ./infra/
      infracheck scan ./infra/ --min-severity HIGH
      infracheck scan ./infra/ --output html --output-file report.html
      infracheck scan ./infra/ --output json > report.json
      infracheck scan ./infra/ --output sarif > results.sarif
      infracheck scan ./infra/ --fail-on HIGH
      infracheck scan ./infra/ --baseline .infracheck-baseline.json
    """
    from infracheck.scanner import Scanner
    from infracheck.baseline import BaselineManager
    from infracheck.reporter import get_reporter

    # Load config
    cfg = InfracheckConfig.load(config_file)

    # Validate formats and severities early
    try:
        min_sev = Severity.from_str(min_severity)
    except ValueError as e:
        err_console.print(f"[red]Error:[/red] {e}")
        raise typer.Exit(1)

    fail_sev: Optional[Severity] = None
    if fail_on:
        try:
            fail_sev = Severity.from_str(fail_on)
        except ValueError as e:
            err_console.print(f"[red]Error:[/red] {e}")
            raise typer.Exit(1)

    # Load baseline
    baseline: Optional[BaselineManager] = None
    if not no_baseline:
        bpath = baseline_file or (Path(cfg.baseline_file) if cfg.baseline_file else None)
        if bpath:
            baseline = BaselineManager(str(bpath))
            loaded = baseline.load()
            if loaded and output == "terminal":
                console.print(f"[dim]📋 Baseline loaded: {bpath} ({baseline.size} known findings)[/dim]")

    # Scan
    scanner = Scanner(config=cfg)
    result = scanner.scan(path, baseline=baseline)

    # Report
    try:
        reporter = get_reporter(output)
    except ValueError as e:
        err_console.print(f"[red]Error:[/red] {e}")
        raise typer.Exit(1)

    if output == "terminal":
        reporter.report(result, min_sev)
    else:
        text = reporter.report(result, min_sev)
        if output_file:
            output_file.write_text(text, encoding="utf-8")
            console.print(f"[green]✅ Report written to {output_file}[/green]")
        else:
            print(text)

    # CI exit code
    effective_fail_sev = fail_sev or cfg.fail_on
    if effective_fail_sev:
        has_blocking = any(
            f.severity >= effective_fail_sev
            for f in result.findings
            if f.severity >= min_sev
        )
        if has_blocking:
            if output == "terminal":
                err_console.print(
                    f"\n[red]❌ Failing: findings at {effective_fail_sev} or above detected.[/red]"
                )
            raise typer.Exit(1)


# ── rules ─────────────────────────────────────────────────────────────────────

@app.command()
def rules(
    provider: Optional[str] = typer.Option(None, "--provider", "-p",
        help="Filter by provider: aws | azure | gcp | general"),
    category: Optional[str] = typer.Option(None, "--category",
        help="Filter by category: security | finops | reliability | compliance | best_practice"),
    severity: Optional[str] = typer.Option(None, "--severity",
        help="Filter by default severity: CRITICAL | HIGH | MEDIUM | LOW"),
):
    """List all available scanning rules with filtering options."""
    from infracheck.rules import ALL_RULES

    filtered = ALL_RULES

    if provider:
        pmap = {
            "aws": "AWS-", "azure": "AZ-", "gcp": "GCP-",
            "general": "G",
        }
        prefix = pmap.get(provider.lower(), provider.upper())
        filtered = [r for r in filtered if r.id.startswith(prefix)]

    if category:
        cat_lower = category.lower().replace(" ", "_")
        filtered = [r for r in filtered
                    if str(r.category).lower().replace(" ", "_") == cat_lower
                    or r.category.name.lower() == cat_lower]

    if severity:
        try:
            sev = Severity.from_str(severity)
            filtered = [r for r in filtered if r.severity == sev]
        except ValueError as e:
            err_console.print(f"[red]Error:[/red] {e}")
            raise typer.Exit(1)

    table = Table(
        box=box.MINIMAL_HEAVY_HEAD, show_header=True,
        header_style="bold white", border_style="dim",
    )
    table.add_column("Rule ID", width=16, no_wrap=True, style="bold cyan")
    table.add_column("Severity", width=11)
    table.add_column("Category", width=16)
    table.add_column("Title", ratio=1)

    for r in filtered:
        table.add_row(
            r.id,
            f"[{r.severity.color}]{r.severity.label}[/{r.severity.color}]",
            f"{r.category.icon} {r.category}",
            r.title,
        )

    console.print()
    console.print(f"  [bold]infracheck rules[/bold]  [dim]{len(filtered)} rules{' (filtered)' if provider or category or severity else ''}[/dim]")
    console.print()
    console.print(table)
    console.print()


# ── baseline ──────────────────────────────────────────────────────────────────

@app.command()
def baseline(
    path: Path = typer.Argument(..., help="Terraform path to scan and save as baseline.", exists=True),
    output_file: Path = typer.Option(
        Path(".infracheck-baseline.json"), "--output", "-o",
        help="Baseline output file.",
    ),
    config_file: Optional[Path] = typer.Option(None, "--config", "-c"),
):
    """
    Scan and save current findings as a baseline.
    Future runs with --baseline will only report NEW findings.

    \b
    Example:
      infracheck baseline ./infra/ --output .infracheck-baseline.json
    """
    from infracheck.scanner import Scanner
    from infracheck.baseline import BaselineManager

    cfg = InfracheckConfig.load(config_file)
    scanner = Scanner(config=cfg)
    result = scanner.scan(path)

    bm = BaselineManager(str(output_file))
    bm.save(result)

    console.print(Panel(
        f"[green]✅ Baseline saved to {output_file}[/green]\n"
        f"[dim]{len(result.findings)} findings recorded — future runs will only report new issues.[/dim]",
        box=box.ROUNDED,
    ))


# ── init ──────────────────────────────────────────────────────────────────────

@app.command()
def init(
    output: Path = typer.Option(Path(".infracheck.yml"), "--output", "-o",
        help="Where to write the config file."),
    force: bool = typer.Option(False, "--force", help="Overwrite existing file."),
):
    """Create a default .infracheck.yml configuration file in the current directory."""
    if output.exists() and not force:
        err_console.print(f"[yellow]Warning:[/yellow] {output} already exists. Use --force to overwrite.")
        raise typer.Exit(1)

    template = """\
# infracheck configuration
# Documentation: https://github.com/asier-caballero/infracheck

# Minimum severity to report (CRITICAL, HIGH, MEDIUM, LOW)
min_severity: LOW

# Exit with code 1 if findings at this level are found (useful in CI)
# fail_on: HIGH

# Output format (terminal, json, html, sarif, junit)
output: terminal

# Baseline file for suppressing existing findings
# baseline: .infracheck-baseline.json

rules:
  # Disable specific rules
  disabled: []
  #   - G002  # Disable missing tags check

  # Override severity or ignore specific resources
  overrides: {}
  #   G003:
  #     severity: LOW
  #   AWS-RDS-005:
  #     ignore_resources:
  #       - aws_db_instance.staging

paths:
  ignore:
    - .terraform/**
    - "**/.terraform/**"
    - "**/examples/**"
    - "**/test/**"
    - "**/tests/**"

best_practices:
  required_tags:
    - environment
    - owner
    - project
"""
    output.write_text(template, encoding="utf-8")
    console.print(Panel(
        f"[green]✅ Created {output}[/green]\n"
        "[dim]Edit it to customise rules, ignore paths, and required tags.[/dim]",
        box=box.ROUNDED,
    ))


# ── diff ──────────────────────────────────────────────────────────────────────

@app.command()
def diff(
    path: Path = typer.Argument(..., help="Terraform path to scan.", exists=True),
    baseline_file: Path = typer.Option(
        Path(".infracheck-baseline.json"), "--baseline", "-b",
        help="Baseline to compare against.",
    ),
    config_file: Optional[Path] = typer.Option(None, "--config", "-c"),
):
    """
    Show only NEW findings compared to a baseline.
    Identical to: infracheck scan --baseline <file>

    \b
    Example:
      infracheck diff ./infra/ --baseline .infracheck-baseline.json
    """
    from infracheck.scanner import Scanner
    from infracheck.baseline import BaselineManager
    from infracheck.reporter import TerminalReporter

    cfg = InfracheckConfig.load(config_file)
    bm = BaselineManager(str(baseline_file))
    if not bm.load():
        err_console.print(f"[red]Error:[/red] Baseline file not found: {baseline_file}")
        err_console.print("Run [bold]infracheck baseline ./infra/[/bold] first.")
        raise typer.Exit(1)

    scanner = Scanner(config=cfg)
    result = scanner.scan(path, baseline=bm)

    reporter = TerminalReporter(console)
    reporter.report(result)

    if result.suppressed:
        console.print(f"[dim]ℹ️  {result.suppressed} existing findings suppressed by baseline.[/dim]\n")


# ── version ───────────────────────────────────────────────────────────────────

@app.command()
def version():
    """Print infracheck version and exit."""
    from infracheck import __version__
    from infracheck.rules import ALL_RULES
    console.print(f"infracheck v{__version__}  |  {len(ALL_RULES)} rules  |  Python {sys.version.split()[0]}")


if __name__ == "__main__":
    app()
