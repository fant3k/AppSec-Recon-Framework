FROM python:3.13-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

WORKDIR /app

RUN useradd --create-home --uid 10001 scanner

COPY pyproject.toml README_EN.md LICENSE ./
COPY appsec_framework ./appsec_framework
COPY examples ./examples
COPY wordlists ./wordlists
RUN python -m pip install --no-cache-dir .

RUN mkdir -p /app/reports && chown -R scanner:scanner /app
USER scanner

ENTRYPOINT ["appsec-recon"]
CMD ["--help"]
