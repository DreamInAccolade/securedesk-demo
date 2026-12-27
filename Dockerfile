FROM python:3.14-slim

ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
WORKDIR /app

# The app does not run as root inside the container.
RUN useradd --create-home --uid 10001 securedesk && mkdir /data && chown securedesk /data

COPY pyproject.toml README.md constraints.txt ./
COPY securedesk ./securedesk
COPY attacks ./attacks
RUN pip install --no-cache-dir . -c constraints.txt

USER securedesk
ENV SECUREDESK_DB=/data/securedesk.db
EXPOSE 8000
HEALTHCHECK --interval=10s --timeout=3s --retries=5 CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/health')"
CMD ["uvicorn", "securedesk.api:app", "--host", "0.0.0.0", "--port", "8000"]
