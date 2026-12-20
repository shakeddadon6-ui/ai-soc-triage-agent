# AI SOC Triage — safe synthetic demo image (no API keys, no network calls).
# The full live pipeline (Gemini/AbuseIPDB) is intentionally NOT the default:
# this image runs demo_app.py with SOC_DEMO_MODE=1 over fictional RFC 5737 data.
FROM python:3.12-slim

LABEL org.opencontainers.image.title="ai-soc-triage-agent" \
      org.opencontainers.image.version="1.0.0" \
      org.opencontainers.image.source="https://github.com/shakeddadon6-ui/ai-soc-triage-agent"

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    SOC_DEMO_MODE=1 \
    HOME=/tmp

WORKDIR /app
COPY requirements-demo.txt ./
RUN pip install --no-cache-dir -r requirements-demo.txt \
 && useradd --create-home --uid 10001 appuser
COPY demo_app.py ./
COPY src/ ./src/
COPY VERSION CHANGELOG.md ./
USER appuser
EXPOSE 8501
HEALTHCHECK --interval=30s --timeout=5s --start-period=20s --retries=3 \
  CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8501/_stcore/health', timeout=4)"
CMD ["streamlit", "run", "demo_app.py", "--server.port", "8501", "--server.address", "0.0.0.0", "--server.headless", "true"]
