FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

WORKDIR /app

COPY pyproject.toml README.md ./
COPY src ./src

RUN python -m pip install --no-cache-dir .

RUN groupadd --system minimon \
    && useradd --system --gid minimon --home-dir /app minimon \
    && chown -R minimon:minimon /app

USER minimon

ENTRYPOINT ["minimon"]
