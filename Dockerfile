FROM python:3.11-slim

LABEL maintainer="Asier Caballero <asier.caballero1@gmail.com>"
LABEL description="infracheck - Terraform Security & Best-Practices Scanner"

WORKDIR /app

RUN pip install --no-cache-dir pipenv

COPY pyproject.toml ./
RUN pip install --no-cache-dir -e .

COPY . .

ENTRYPOINT ["infracheck"]
CMD ["--help"]
