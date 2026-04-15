"""Core data models for infracheck."""

from __future__ import annotations

import hashlib
from dataclasses import dataclass, field
from enum import Enum
from typing import Any


# ── Enumerations ──────────────────────────────────────────────────────────────


class Severity(Enum):
    CRITICAL = 4
    HIGH = 3
    MEDIUM = 2
    LOW = 1
    INFO = 0

    def __str__(self) -> str:
        return self.name

    def __lt__(self, other: Severity) -> bool:
        return self.value < other.value

    def __le__(self, other: Severity) -> bool:
        return self.value <= other.value

    def __gt__(self, other: Severity) -> bool:
        return self.value > other.value

    def __ge__(self, other: Severity) -> bool:
        return self.value >= other.value

    @classmethod
    def from_str(cls, value: str) -> Severity:
        try:
            return cls[value.upper()]
        except KeyError:
            valid = ", ".join(s.name for s in cls)
            raise ValueError(f"Unknown severity '{value}'. Valid: {valid}") from None

    @property
    def label(self) -> str:
        icons = {
            Severity.CRITICAL: "🔴 CRITICAL",
            Severity.HIGH: "🟠 HIGH",
            Severity.MEDIUM: "🟡 MEDIUM",
            Severity.LOW: "🔵 LOW",
            Severity.INFO: "⚪ INFO",
        }
        return icons[self]

    @property
    def color(self) -> str:
        colors = {
            Severity.CRITICAL: "bold red",
            Severity.HIGH: "red",
            Severity.MEDIUM: "yellow",
            Severity.LOW: "cyan",
            Severity.INFO: "dim",
        }
        return colors[self]

    @property
    def html_color(self) -> str:
        colors = {
            Severity.CRITICAL: "#dc2626",
            Severity.HIGH: "#ea580c",
            Severity.MEDIUM: "#d97706",
            Severity.LOW: "#0891b2",
            Severity.INFO: "#6b7280",
        }
        return colors[self]

    @property
    def score_deduction(self) -> int:
        deductions = {
            Severity.CRITICAL: 20,
            Severity.HIGH: 10,
            Severity.MEDIUM: 5,
            Severity.LOW: 2,
            Severity.INFO: 0,
        }
        return deductions[self]


class Category(Enum):
    SECURITY = "Security"
    FINOPS = "FinOps"
    RELIABILITY = "Reliability"
    BEST_PRACTICE = "Best Practice"
    COMPLIANCE = "Compliance"

    def __str__(self) -> str:
        return self.value

    @property
    def icon(self) -> str:
        icons = {
            Category.SECURITY: "🔒",
            Category.FINOPS: "💰",
            Category.RELIABILITY: "♻️",
            Category.BEST_PRACTICE: "📋",
            Category.COMPLIANCE: "📜",
        }
        return icons[self]

    @property
    def html_color(self) -> str:
        colors = {
            Category.SECURITY: "#7c3aed",
            Category.FINOPS: "#059669",
            Category.RELIABILITY: "#2563eb",
            Category.BEST_PRACTICE: "#64748b",
            Category.COMPLIANCE: "#b45309",
        }
        return colors[self]


# ── Finding ───────────────────────────────────────────────────────────────────


@dataclass
class Finding:
    rule_id: str
    severity: Severity
    title: str
    description: str
    resource: str
    file: str
    line: int
    recommendation: str
    category: Category
    fix_example: str = ""
    references: list[str] = field(default_factory=list)

    @property
    def fingerprint(self) -> str:
        """Stable hash used for baseline deduplication."""
        key = f"{self.rule_id}:{self.resource}:{self.file}"
        return hashlib.sha256(key.encode()).hexdigest()[:16]

    def to_dict(self) -> dict[str, Any]:
        return {
            "rule_id": self.rule_id,
            "severity": str(self.severity),
            "category": str(self.category),
            "title": self.title,
            "description": self.description,
            "resource": self.resource,
            "file": self.file,
            "line": self.line,
            "recommendation": self.recommendation,
            "fix_example": self.fix_example,
            "references": self.references,
            "fingerprint": self.fingerprint,
        }

    @classmethod
    def from_dict(cls, data: dict) -> Finding:
        return cls(
            rule_id=data["rule_id"],
            severity=Severity.from_str(data["severity"]),
            title=data["title"],
            description=data["description"],
            resource=data["resource"],
            file=data["file"],
            line=data["line"],
            recommendation=data["recommendation"],
            category=Category[data["category"].upper().replace(" ", "_")],
            fix_example=data.get("fix_example", ""),
            references=data.get("references", []),
        )


# ── Scan result ───────────────────────────────────────────────────────────────


@dataclass
class ScanResult:
    path: str
    findings: list[Finding] = field(default_factory=list)
    files_scanned: int = 0
    score: int = 100
    duration_ms: float = 0.0
    suppressed: int = 0

    def compute_score(self) -> int:
        total = sum(f.severity.score_deduction for f in self.findings)
        self.score = max(0, 100 - total)
        return self.score

    def by_severity(self, severity: Severity) -> list[Finding]:
        return [f for f in self.findings if f.severity == severity]

    def count_by_severity(self) -> dict[Severity, int]:
        return {s: len(self.by_severity(s)) for s in Severity if s != Severity.INFO}

    def count_by_category(self) -> dict[Category, int]:
        counts: dict[Category, int] = {}
        for f in self.findings:
            counts[f.category] = counts.get(f.category, 0) + 1
        return counts

    @property
    def score_label(self) -> tuple[str, str]:
        if self.score >= 90:
            return "green", "Excellent"
        elif self.score >= 70:
            return "yellow", "Good — review findings"
        elif self.score >= 50:
            return "dark_orange", "Needs improvement"
        else:
            return "red", "Critical issues found"

    def sorted_findings(self) -> list[Finding]:
        return sorted(self.findings, key=lambda f: (-f.severity.value, f.file, f.line))
