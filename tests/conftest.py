"""Shared pytest fixtures."""

import pytest
from infracheck.config import InfracheckConfig
from infracheck.parser import parse_file
from infracheck.models import Severity, Category, Finding, ScanResult


@pytest.fixture
def cfg() -> InfracheckConfig:
    return InfracheckConfig()


def check(rule, tf: str, cfg=None):
    """Helper: parse TF content and run rule, returning findings."""
    if cfg is None:
        cfg = InfracheckConfig()
    blocks = parse_file(tf)
    return rule.check(blocks, "test.tf", tf, cfg)


def assert_no_findings(rule, tf: str, cfg=None):
    findings = check(rule, tf, cfg)
    assert findings == [], f"Expected 0 findings, got {len(findings)}: {[f.title for f in findings]}"


def assert_finding(rule, tf: str, count: int = 1, severity: Severity = None, cfg=None):
    findings = check(rule, tf, cfg)
    assert len(findings) == count, f"Expected {count} findings, got {len(findings)}: {[f.title for f in findings]}"
    if severity:
        for f in findings:
            assert f.severity == severity, f"Expected {severity}, got {f.severity}"
    return findings
