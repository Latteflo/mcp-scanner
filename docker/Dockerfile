FROM python:3.12-slim AS base
WORKDIR /app
RUN useradd --create-home --uid 1000 scanner \
    && mkdir reports && chown scanner:scanner reports

# Runs the test suite: docker build --target test -t mcp-scanner-test .
FROM base AS test
COPY . .
RUN pip install --no-cache-dir -e ".[dev]" && chown -R scanner:scanner /app
USER scanner
CMD ["pytest"]

FROM base
COPY pyproject.toml README.md ./
COPY src/ src/
RUN pip install --no-cache-dir . && rm -rf pyproject.toml README.md src build
USER scanner
EXPOSE 8080
ENTRYPOINT ["mcp-scanner"]
CMD ["--help"]
