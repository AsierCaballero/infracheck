.PHONY: install test lint clean

install:
	pip install -e ".[dev]"

test:
	pytest --cov=infracheck -v

lint:
	ruff check infracheck/
	mypy infracheck/

clean:
	rm -rf .pytest_cache/ __pycache__/
	rm -rf *.egg-info/
	rm -rf .coverage htmlcov/
