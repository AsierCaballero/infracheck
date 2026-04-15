# 🔍 infracheck

> **Terraform Security & Best-Practices Scanner** — 70 rules · AWS · Azure · GCP

[![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-blue.svg)](https://python.org)
[![Rules: 70](https://img.shields.io/badge/rules-70-brightgreen.svg)](#rules)
[![Providers](https://img.shields.io/badge/providers-AWS%20%C2%B7%20Azure%20%C2%B7%20GCP-orange.svg)](#rules)
[![Formats](https://img.shields.io/badge/output-terminal%20%7C%20json%20%7C%20html%20%7C%20sarif%20%7C%20junit-purple.svg)](#output-formats)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)

`infracheck` is a zero-dependency* CLI that statically scans Terraform `.tf` files and flags misconfigurations before they reach production. It covers security vulnerabilities, FinOps risks, reliability gaps, and compliance requirements across **AWS, Azure, and GCP**.

> Built by [Asier Caballero](https://linkedin.com/in/asier-caballero) — Senior DevOps Engineer & Cloud Architect.

## ✨ Features

- **70 rules** across Security, FinOps, Reliability, Compliance, Best Practice
- **3 cloud providers**: AWS (31) · Azure (13) · GCP (11)
- **5 output formats**: terminal · JSON · HTML · SARIF · JUnit XML
- **Configurable** via `.infracheck.yml` — disable rules, override severities, ignore paths
- **Baseline mode** — suppress known findings in CI, report only new issues
- **CI/CD native** — `--fail-on`, SARIF for GitHub Security tab, JUnit for GitLab
- **Pre-commit hook** support
- **Security score** 0–100 with severity-weighted deductions
- **Zero cloud credentials** — fully static analysis

## 📦 Installation

```bash
pip install infracheck

# or from source
git clone https://github.com/asier-caballero/infracheck
cd infracheck && pip install -e ".[dev]"
```

## 🚀 Quick Start

```bash
infracheck scan ./infra/                                    # terminal output
infracheck scan ./infra/ --min-severity HIGH                # filter severity
infracheck scan ./infra/ --output html -f report.html       # HTML report
infracheck scan ./infra/ --output json > report.json        # JSON
infracheck scan ./infra/ --output sarif > results.sarif     # GitHub Security tab
infracheck scan ./infra/ --output junit > results.xml       # GitLab / Jenkins
infracheck scan ./infra/ --fail-on HIGH                     # CI exit code
infracheck rules --provider aws --severity CRITICAL         # list rules
infracheck init                                             # create .infracheck.yml
infracheck baseline ./infra/                                # save baseline
infracheck diff ./infra/                                    # new findings only
```

## ⚙️ Configuration

```bash
infracheck init   # generates .infracheck.yml
```

```yaml
min_severity: LOW
fail_on: HIGH
rules:
  disabled: []
  overrides:
    AWS-RDS-005:
      ignore_resources:
        - aws_db_instance.staging
paths:
  ignore:
    - .terraform/**
    - "**/examples/**"
best_practices:
  required_tags: [environment, owner, project]
```

## 🔌 CI/CD

### GitHub Actions
```yaml
- run: pip install infracheck
- run: infracheck scan ./infra/ --output sarif -f results.sarif
- uses: github/codeql-action/upload-sarif@v3
  with: { sarif_file: results.sarif }
- run: infracheck scan ./infra/ --fail-on HIGH
```

### GitLab CI
```yaml
infracheck:
  script:
    - pip install infracheck
    - infracheck scan ./infra/ --output junit -f report.xml
    - infracheck scan ./infra/ --fail-on HIGH
  artifacts:
    reports:
      junit: report.xml
```

## 🏗️ Architecture

```
infracheck/
├── cli.py          # scan, rules, baseline, init, diff, version
├── scanner.py      # file discovery + rule orchestration
├── parser.py       # lightweight HCL block parser
├── reporter.py     # terminal · JSON · HTML · SARIF · JUnit
├── config.py       # .infracheck.yml + env var overrides
├── baseline.py     # fingerprint-based CI suppression
├── models.py       # Finding, ScanResult, Severity, Category
└── rules/
    ├── general.py   # G001–G008
    ├── aws/         # S3, EC2, IAM, RDS, Network, Logging (31 rules)
    ├── azure/       # Storage, Network, Compute, Database (13 rules)
    └── gcp/         # GCS, GCE, IAM, Cloud SQL (11 rules)
```

## 🧪 Tests

```bash
pytest tests/ -v                              # 155 tests
pytest tests/ --cov=infracheck               # with coverage
pytest tests/test_rules_aws.py               # AWS rules only
```

## 👤 Author

**Asier Caballero** — Senior DevOps Engineer & Cloud Architect, Málaga, Spain  
[linkedin.com/in/asier-caballero](https://linkedin.com/in/asier-caballero) · asier.caballero1@gmail.com

## 📄 License

MIT
