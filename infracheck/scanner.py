"""Scanner — discovers .tf files, applies rules, handles config and baseline."""

from __future__ import annotations

import fnmatch
import time
from pathlib import Path
from typing import Optional

from infracheck.baseline import BaselineManager
from infracheck.config import InfracheckConfig
from infracheck.models import ScanResult
from infracheck.parser import parse_file
from infracheck.rules import ALL_RULES
from infracheck.rules.base import Rule


class Scanner:
    def __init__(
        self,
        rules: Optional[list[Rule]] = None,
        config: Optional[InfracheckConfig] = None,
    ):
        self.config = config or InfracheckConfig()
        all_rules = rules or ALL_RULES
        # Filter disabled rules from config
        self.rules = [r for r in all_rules if self.config.is_rule_enabled(r.id)]

    def scan(self, path: Path, baseline: Optional[BaselineManager] = None) -> ScanResult:
        t0 = time.monotonic()
        result = ScanResult(path=str(path))
        tf_files = self._collect_files(path)
        result.files_scanned = len(tf_files)

        for tf_file in tf_files:
            try:
                content = tf_file.read_text(encoding="utf-8")
                blocks = parse_file(content)
                for rule in self.rules:
                    try:
                        findings = rule.check(blocks, str(tf_file), content, self.config)
                        # Apply severity overrides and resource-level ignores
                        for f in findings:
                            if not self.config.is_resource_ignored(f.rule_id, f.resource):
                                f.severity = self.config.effective_severity(f.rule_id, f.severity)
                                result.findings.append(f)
                    except Exception as exc:
                        # Rule failures must never crash the scanner
                        _warn(f"Rule {rule.id} failed on {tf_file}: {exc}")
            except UnicodeDecodeError:
                _warn(f"Cannot decode {tf_file} as UTF-8, skipping")
            except Exception as exc:
                _warn(f"Error reading {tf_file}: {exc}")

        # Baseline suppression
        if baseline and baseline.loaded:
            new_findings, suppressed = baseline.filter_new(result)
            result.findings = new_findings
            result.suppressed = suppressed

        result.compute_score()
        result.duration_ms = (time.monotonic() - t0) * 1000
        return result

    # ── File discovery ────────────────────────────────────────────────────────

    def _collect_files(self, path: Path) -> list[Path]:
        if path.is_file() and path.suffix == ".tf":
            return [path]

        if not path.is_dir():
            return []

        all_tf = sorted(path.rglob("*.tf"))

        # Apply ignore patterns
        filtered: list[Path] = []
        for f in all_tf:
            rel = str(f.relative_to(path))
            if not self._is_ignored(rel):
                filtered.append(f)
        return filtered

    def _is_ignored(self, rel_path: str) -> bool:
        # Normalize separators
        rel_path = rel_path.replace("\\", "/")
        for pattern in self.config.ignore_paths:
            if fnmatch.fnmatch(rel_path, pattern):
                return True
            # Also match just the directory component
            parts = rel_path.split("/")
            for i in range(len(parts)):
                partial = "/".join(parts[:i + 1])
                if fnmatch.fnmatch(partial, pattern.rstrip("/*")):
                    return True
        return False


def _warn(msg: str) -> None:
    import sys
    print(f"\033[33m[WARN] {msg}\033[0m", file=sys.stderr)
