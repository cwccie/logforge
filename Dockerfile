FROM python:3.11-slim AS base

WORKDIR /app

COPY pyproject.toml README.md LICENSE ./
COPY src/ src/

RUN pip install --no-cache-dir .

ENTRYPOINT ["logforge"]
CMD ["--help"]

FROM base AS parser-engine
CMD ["parse"]

FROM base AS api
EXPOSE 8080
CMD ["--help"]
