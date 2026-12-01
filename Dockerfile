FROM python:3.11-slim

WORKDIR /app

RUN pip install --no-cache-dir --upgrade pip

COPY pyproject.toml README.md ./
RUN pip install --no-cache-dir -e .

COPY vindex ./vindex
COPY config.example.yaml ./

ENV VINDEX_CONFIG=config.example.yaml

ENTRYPOINT ["vindex"]
CMD ["--help"]
