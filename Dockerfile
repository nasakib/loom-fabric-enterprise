FROM python:3.12-slim

WORKDIR /app

COPY pyproject.toml LICENSE COMMERCIAL_LICENSE.md README.md ./
COPY loom_enterprise ./loom_enterprise

RUN pip install --no-cache-dir fastapi uvicorn cryptography psutil pydantic httpx

EXPOSE 8087

ENV LOOM_ENTERPRISE_DB=/app/data/enterprise_state.db

CMD ["python", "-m", "loom_enterprise.demo", "--host", "0.0.0.0", "--port", "8087", "--no-browser"]
