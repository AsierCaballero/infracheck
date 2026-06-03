# infracheck

Terraform Security and Best-Practices Scanner — 70 rules across AWS, Azure and GCP.

[![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-blue.svg)](https://python.org)
[![Rules: 70](https://img.shields.io/badge/rules-70-brightgreen.svg)](#rules)
[![Providers](https://img.shields.io/badge/providers-AWS%20%C2%B7%20Azure%20%C2%B7%20GCP-orange.svg)](#rules)
[![Formats](https://img.shields.io/badge/output-terminal%20%7C%20json%20%7C%20html%20%7C%20sarif%20%7C%20junit-purple.svg)](#output-formats)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)

`infracheck` is a zero-dependency* CLI that statically scans Terraform `.tf` files and flags misconfigurations before they reach production. It covers security vulnerabilities, FinOps risks, reliability gaps, and compliance requirements across **AWS, Azure, and GCP**.

> Built by [Asier Caballero](https://linkedin.com/in/asier-caballero) — Senior DevOps Engineer & Cloud Architect.

## Features

- **70 rules** across Security, FinOps, Reliability, Compliance, Best Practice
- **3 cloud providers**: AWS (31) · Azure (13) · GCP (11)
- **5 output formats**: terminal · JSON · HTML · SARIF · JUnit XML
- **Configurable** via `.infracheck.yml` — disable rules, override severities, ignore paths
- **Baseline mode** — suppress known findings in CI, report only new issues
- **CI/CD native** — `--fail-on`, SARIF for GitHub Security tab, JUnit for GitLab
- **Pre-commit hook** support
- **Security score** 0–100 with severity-weighted deductions
- **Zero cloud credentials** — fully static analysis

## Installation
## Quick Start
## CI/CD
## Architecture
## Tests
## Author
## License

MIT
