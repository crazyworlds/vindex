FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

WORKDIR /app

COPY pyproject.toml README.md ./
COPY vindex ./vindex

# Install with every optional backend (YARA, Sigma, MySQL, PostgreSQL, STIX).
RUN pip install --no-cache-dir --upgrade pip \
    && pip install --no-cache-dir ".[all]"

COPY config.example.yaml ./

ENTRYPOINT ["vindex"]
CMD ["--help"]
