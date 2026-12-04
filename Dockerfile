
FROM python:3.11-slim

WORKDIR /app

ENV PYTHONDONTWRITEBYTECODE=1
ENV PYTHONUNBUFFERED=1

COPY requirements.txt .

RUN pip install --no-cache-dir --upgrade pip \
    && pip install --no-cache-dir -r requirements.txt

COPY app/ ./app/
COPY config.yaml .
COPY README.md .

RUN groupadd --system --gid 10001 rdrs \
    && useradd --system \
        --uid 10001 \
        --gid rdrs \
        --home-dir /app \
        --no-create-home \
        --shell /usr/sbin/nologin \
        rdrs \
    && mkdir -p \
        /app/data/sandbox \
        /app/data/quarantine \
        /app/logs \
        /app/reports \
    && chown -R rdrs:rdrs \
        /app/data \
        /app/logs \
        /app/reports

USER 10001:10001

EXPOSE 8000

CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000"]
