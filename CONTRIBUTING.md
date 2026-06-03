# Contributing

## Development Setup

```bash
git clone https://github.com/AsierCaballero/infracheck.git
cd infracheck
make install
make test
```

## Adding a New Rule

1. Create rule file in `infracheck/rules/<provider>/`
2. Add rule class extending `BaseRule`
3. Register in `infracheck/rules/__init__.py`
4. Add tests in `tests/`
5. Run `make test` to verify

## Commit Convention

Use conventional commits: `feat:`, `fix:`, `docs:`, `test:`, `ci:`, `chore:`
