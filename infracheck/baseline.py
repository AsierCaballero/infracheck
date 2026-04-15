"""Baseline management — suppress existing findings in CI."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Optional

from infracheck.models import Finding, ScanResult


DEFAULT_BASELINE_FILE = ".infracheck-baseline.json"


class BaselineManager:
    """
    Manage a baseline file that records known findings.
    In CI, only NEW findings (not in baseline) cause failures.
    """

    def __init__(self, baseline_path: Optional[str] = None):
        self.path = Path(baseline_path or DEFAULT_BASELINE_FILE)
        self._fingerprints: set[str] = set()
        self._loaded = False

    def load(self) -> bool:
        """Load baseline file. Returns True if file existed."""
        if not self.path.exists():
            return False
        try:
            data = json.loads(self.path.read_text(encoding="utf-8"))
            self._fingerprints = set(data.get("fingerprints", []))
            self._loaded = True
            return True
        except (json.JSONDecodeError, KeyError):
            return False

    def save(self, result: ScanResult) -> None:
        """Save current findings as the new baseline."""
        fingerprints = [f.fingerprint for f in result.findings]
        data = {
            "version": 1,
            "path": result.path,
            "total_findings": len(result.findings),
            "fingerprints": fingerprints,
            "findings": [f.to_dict() for f in result.findings],
        }
        self.path.write_text(
            json.dumps(data, indent=2, ensure_ascii=False), encoding="utf-8"
        )

    def filter_new(self, result: ScanResult) -> tuple[list[Finding], int]:
        """
        Split findings into new (not in baseline) and suppressed.
        Returns (new_findings, suppressed_count).
        """
        if not self._loaded:
            return result.findings, 0

        new: list[Finding] = []
        suppressed = 0
        for f in result.findings:
            if f.fingerprint in self._fingerprints:
                suppressed += 1
            else:
                new.append(f)
        return new, suppressed

    @property
    def loaded(self) -> bool:
        return self._loaded

    @property
    def size(self) -> int:
        return len(self._fingerprints)
