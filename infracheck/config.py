"""Configuration loader for .infracheck.yml."""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional

try:
    import yaml
    _YAML_AVAILABLE = True
except ImportError:
    _YAML_AVAILABLE = False

from infracheck.models import Severity


DEFAULT_CONFIG_NAMES = (".infracheck.yml", ".infracheck.yaml", "infracheck.yml")

_DEFAULT_REQUIRED_TAGS = ["environment", "owner", "project"]

_DEFAULT_IGNORE_PATHS = [
    ".terraform/**",
    "**/.terraform/**",
    "**/examples/**",
    "**/test/**",
    "**/tests/**",
]


@dataclass
class RuleConfig:
    enabled: bool = True
    severity_override: Optional[Severity] = None
    ignore_resources: list[str] = field(default_factory=list)


@dataclass
class InfracheckConfig:
    # General
    min_severity: Severity = Severity.LOW
    fail_on: Optional[Severity] = None
    output: str = "terminal"

    # Rules
    disabled_rules: list[str] = field(default_factory=list)
    rule_overrides: dict[str, RuleConfig] = field(default_factory=dict)

    # Paths
    ignore_paths: list[str] = field(default_factory=_DEFAULT_IGNORE_PATHS.copy)
    include_paths: list[str] = field(default_factory=list)

    # Best practice settings
    required_tags: list[str] = field(default_factory=_DEFAULT_REQUIRED_TAGS.copy)

    # FinOps
    large_instance_families: list[str] = field(default_factory=list)

    # Baseline
    baseline_file: Optional[str] = None

    @classmethod
    def load(cls, path: Optional[Path] = None) -> InfracheckConfig:
        """Load config from file, environment variables, or return defaults."""
        config = cls()

        # 1. Find config file
        config_file: Optional[Path] = None
        if path and path.exists():
            config_file = path
        else:
            for name in DEFAULT_CONFIG_NAMES:
                candidate = Path(name)
                if candidate.exists():
                    config_file = candidate
                    break

        if config_file and _YAML_AVAILABLE:
            config = cls._from_yaml(config_file)
        elif config_file and not _YAML_AVAILABLE:
            import warnings
            warnings.warn(
                f"Config file {config_file} found but PyYAML is not installed. "
                "Install it with: pip install pyyaml",
                stacklevel=2,
            )

        # 2. Environment variable overrides
        if env_sev := os.environ.get("INFRACHECK_MIN_SEVERITY"):
            try:
                config.min_severity = Severity.from_str(env_sev)
            except ValueError:
                pass

        if env_fail := os.environ.get("INFRACHECK_FAIL_ON"):
            try:
                config.fail_on = Severity.from_str(env_fail)
            except ValueError:
                pass

        if env_out := os.environ.get("INFRACHECK_OUTPUT"):
            config.output = env_out

        return config

    @classmethod
    def _from_yaml(cls, path: Path) -> InfracheckConfig:
        with open(path, encoding="utf-8") as f:
            raw: dict = yaml.safe_load(f) or {}

        config = cls()

        if sev := raw.get("min_severity"):
            config.min_severity = Severity.from_str(sev)

        if fail := raw.get("fail_on"):
            config.fail_on = Severity.from_str(fail)

        if out := raw.get("output"):
            config.output = str(out)

        if rules := raw.get("rules", {}):
            config.disabled_rules = rules.get("disabled", []) or []
            for rule_id, override in (rules.get("overrides") or {}).items():
                rc = RuleConfig()
                if "enabled" in override:
                    rc.enabled = bool(override["enabled"])
                if "severity" in override:
                    rc.severity_override = Severity.from_str(override["severity"])
                if "ignore_resources" in override:
                    rc.ignore_resources = list(override["ignore_resources"])
                config.rule_overrides[rule_id] = rc

        if paths := raw.get("paths", {}):
            if ignore := paths.get("ignore"):
                config.ignore_paths = list(ignore)
            if include := paths.get("include"):
                config.include_paths = list(include)

        if bp := raw.get("best_practices", {}):
            if tags := bp.get("required_tags"):
                config.required_tags = list(tags)

        if baseline := raw.get("baseline"):
            config.baseline_file = str(baseline)

        return config

    def is_rule_enabled(self, rule_id: str) -> bool:
        if rule_id in self.disabled_rules:
            return False
        override = self.rule_overrides.get(rule_id)
        if override and not override.enabled:
            return False
        return True

    def effective_severity(self, rule_id: str, default: Severity) -> Severity:
        override = self.rule_overrides.get(rule_id)
        if override and override.severity_override:
            return override.severity_override
        return default

    def is_resource_ignored(self, rule_id: str, resource: str) -> bool:
        override = self.rule_overrides.get(rule_id)
        if override:
            return resource in override.ignore_resources
        return False
