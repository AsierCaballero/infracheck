"""Tests for models, scoring, fingerprints, and serialisation."""

import pytest
from infracheck.models import Severity, Category, Finding, ScanResult


class TestSeverity:
    def test_ordering(self):
        assert Severity.CRITICAL > Severity.HIGH > Severity.MEDIUM > Severity.LOW > Severity.INFO

    def test_from_str_valid(self):
        assert Severity.from_str("critical") == Severity.CRITICAL
        assert Severity.from_str("HIGH") == Severity.HIGH
        assert Severity.from_str("Medium") == Severity.MEDIUM

    def test_from_str_invalid(self):
        with pytest.raises(ValueError):
            Severity.from_str("EXTREME")

    def test_score_deductions(self):
        assert Severity.CRITICAL.score_deduction == 20
        assert Severity.HIGH.score_deduction == 10
        assert Severity.MEDIUM.score_deduction == 5
        assert Severity.LOW.score_deduction == 2
        assert Severity.INFO.score_deduction == 0


class TestFinding:
    def _make(self, sev=Severity.HIGH, rule="TEST-001"):
        return Finding(
            rule_id=rule,
            severity=sev,
            title="Test finding",
            description="Test description",
            resource="aws_s3_bucket.test",
            file="main.tf",
            line=10,
            recommendation="Fix it",
            category=Category.SECURITY,
        )

    def test_fingerprint_is_stable(self):
        f1 = self._make()
        f2 = self._make()
        assert f1.fingerprint == f2.fingerprint

    def test_fingerprint_differs_by_resource(self):
        f1 = self._make()
        f2 = Finding(
            rule_id="TEST-001", severity=Severity.HIGH, title="t", description="d",
            resource="aws_s3_bucket.other", file="main.tf", line=10,
            recommendation="r", category=Category.SECURITY,
        )
        assert f1.fingerprint != f2.fingerprint

    def test_to_dict_roundtrip(self):
        f = self._make()
        d = f.to_dict()
        assert d["rule_id"] == "TEST-001"
        assert d["severity"] == "HIGH"
        assert d["category"] == "Security"
        assert "fingerprint" in d

    def test_from_dict(self):
        f = self._make()
        d = f.to_dict()
        restored = Finding.from_dict(d)
        assert restored.rule_id == f.rule_id
        assert restored.severity == f.severity
        assert restored.resource == f.resource


class TestScanResult:
    def _make_finding(self, sev: Severity):
        return Finding(
            rule_id="X", severity=sev, title="t", description="d",
            resource="r", file="f.tf", line=1, recommendation="r",
            category=Category.SECURITY,
        )

    def test_score_empty(self):
        r = ScanResult(path=".", files_scanned=0)
        assert r.compute_score() == 100

    def test_score_with_critical(self):
        r = ScanResult(path=".", files_scanned=1)
        r.findings = [self._make_finding(Severity.CRITICAL)]
        assert r.compute_score() == 80  # 100 - 20

    def test_score_with_multiple(self):
        r = ScanResult(path=".", files_scanned=1)
        r.findings = [
            self._make_finding(Severity.CRITICAL),  # -20
            self._make_finding(Severity.HIGH),       # -10
            self._make_finding(Severity.MEDIUM),     # -5
            self._make_finding(Severity.LOW),        # -2
        ]
        assert r.compute_score() == 63  # 100 - 37

    def test_score_minimum_zero(self):
        r = ScanResult(path=".", files_scanned=1)
        # 6 CRITICAL = -120, should clamp to 0
        r.findings = [self._make_finding(Severity.CRITICAL)] * 6
        assert r.compute_score() == 0

    def test_count_by_severity(self):
        r = ScanResult(path=".", files_scanned=1)
        r.findings = [
            self._make_finding(Severity.CRITICAL),
            self._make_finding(Severity.CRITICAL),
            self._make_finding(Severity.HIGH),
        ]
        counts = r.count_by_severity()
        assert counts[Severity.CRITICAL] == 2
        assert counts[Severity.HIGH] == 1
        assert counts[Severity.MEDIUM] == 0

    def test_sorted_findings_order(self):
        r = ScanResult(path=".", files_scanned=1)
        r.findings = [
            self._make_finding(Severity.LOW),
            self._make_finding(Severity.CRITICAL),
            self._make_finding(Severity.MEDIUM),
        ]
        sorted_f = r.sorted_findings()
        assert sorted_f[0].severity == Severity.CRITICAL

    def test_score_label_excellent(self):
        r = ScanResult(path=".", files_scanned=1)
        r.score = 95
        assert r.score_label[0] == "green"

    def test_score_label_critical(self):
        r = ScanResult(path=".", files_scanned=1)
        r.score = 20
        assert r.score_label[0] == "red"
