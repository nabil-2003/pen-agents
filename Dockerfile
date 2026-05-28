FROM python:3.12-slim

WORKDIR /app

RUN apt-get update && apt-get install -y --no-install-recommends \
    curl \
    && rm -rf /var/lib/apt/lists/*

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt \
    && playwright install chromium --with-deps || true

COPY . .

ENV PYTHONPATH=/app
ENV OUTPUT_DIR=/app/output

RUN mkdir -p /app/output

ENTRYPOINT ["python", "main.py"]
CMD ["--help"]
