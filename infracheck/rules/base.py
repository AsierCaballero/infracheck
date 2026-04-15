"""Abstract base class for all infracheck rules."""

from __future__ import annotations

from abc import ABC, abstractmethod
from typing import TYPE_CHECKING

from infracheck.models import Category, Finding, Severity
from infracheck.parser import Block

if TYPE_CHECKING:
    from infracheck.config import InfracheckConfig


class Rule(ABC):
    """
    Abstract base class for all scanning rules.

    Subclasses must define:
        id          - unique rule identifier (e.g. "AWS-S3-001")
        title       - short human-readable title
        description - one or two sentence explanation
        recommendation - actionable fix guidance
        category    - Category enum value
        severity    - default Severity enum value
    """

    id: str
    title: str
    description: str
    recommendation: str
    category: Category
    severity: Severity
    fix_example: str = ""
    references: list[str] = []

    @abstractmethod
    def check(
        self,
        blocks: list[Block],
        file_path: str,
        content: str,
        config: "InfracheckConfig",
    ) -> list[Finding]:
        """
        Analyse parsed blocks and return findings.

        Args:
            blocks:    Top-level blocks parsed from the .tf file.
            file_path: Absolute or relative path to the source file.
            content:   Raw file content (for pattern matching when needed).
            config:    Active InfracheckConfig (for required_tags, overrides…).
        """
        ...

    # ── Factory helpers ───────────────────────────────────────────────────────

    def _finding(
        self,
        resource: str,
        file: str,
        line: int,
        title_suffix: str = "",
        severity: Severity | None = None,
    ) -> Finding:
        """Convenience method to build a Finding from rule metadata."""
        title = self.title
        if title_suffix:
            title = f"{title} — {title_suffix}"
        return Finding(
            rule_id=self.id,
            severity=severity or self.severity,
            title=title,
            description=self.description,
            resource=resource,
            file=file,
            line=line,
            recommendation=self.recommendation,
            category=self.category,
            fix_example=self.fix_example,
            references=list(self.references),
        )

    def _is_suppressed(self, block: Block, config: "InfracheckConfig") -> bool:
        resource = f"{block.resource_type}.{block.resource_name}"
        return config.is_resource_ignored(self.id, resource)
