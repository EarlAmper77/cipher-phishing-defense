FROM python:3.11-slim

WORKDIR /app

# Install minimal system dependencies for scientific wheels
RUN apt-get update && apt-get install -y --no-install-recommends build-essential \
    && rm -rf /var/lib/apt/lists/*

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# Copy only runtime backend code & trained ML artifact (never bake .env or local OAuth tokens into the image)
COPY main.py detector.py feature_extractor.py sanitizer.py categorizer.py llm_reasoner.py feedback_store.py gmail_client.py cipher_tfidf_lr.joblib ./

RUN mkdir -p /app/data

ENV PYTHONUNBUFFERED=1
ENV GEMINI_ENRICH_ANALYSIS=0

EXPOSE 8000

CMD ["sh", "-c", "uvicorn main:app --host 0.0.0.0 --port ${PORT:-8000}"]
