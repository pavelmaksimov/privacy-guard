FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    HF_HOME=/models/hf \
    HF_HUB_OFFLINE=1 \
    HF_HUB_DISABLE_TELEMETRY=1 \
    DO_NOT_TRACK=1 \
    OMP_NUM_THREADS=4

RUN apt-get update && \
    apt-get install -y --no-install-recommends poppler-utils curl libgomp1 git && \
    rm -rf /var/lib/apt/lists/* && \
    useradd -m -u 1000 appuser

WORKDIR /app

# Install CPU-only PyTorch so pip does not pull multi-GB CUDA wheels
RUN pip install --index-url https://download.pytorch.org/whl/cpu torch && \
    pip install fastapi "uvicorn[standard]" python-multipart openpyxl pillow

# Optional Russian/multilingual NER (Red Madrobot pii-guard, Apache-2.0) + offline LiteParse OCR
ARG INSTALL_PII_GUARD=1
ARG INSTALL_OCR=1
RUN if [ "$INSTALL_PII_GUARD" = "1" ]; then \
      pip install --extra-index-url https://download.pytorch.org/whl/cpu "git+https://github.com/redmadrobot-rnd/pii-guard.git#egg=pii-guard[ner]" && \
      pip install --no-deps https://github.com/explosion/spacy-models/releases/download/ru_core_news_sm-3.8.0/ru_core_news_sm-3.8.0-py3-none-any.whl; \
    fi && \
    if [ "$INSTALL_OCR" = "1" ]; then \
      pip install liteparse; \
    fi

COPY pyproject.toml /app/pyproject.toml
COPY src /app/src
RUN pip install --no-deps -e /app && \
    mkdir -p /home/appuser/.cache/liteparse && \
    chown -R appuser:appuser /app /home/appuser/.cache

USER appuser
EXPOSE 8090

CMD ["uvicorn", "privacy_guard.server:app", "--host", "0.0.0.0", "--port", "8090", "--no-access-log"]
