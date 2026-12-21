# Lab target. Build from the repo root:
#   docker build -f labs/guardrail_demo/Dockerfile -t guardrail-demo .
#   docker run -p 8000:8000 guardrail-demo
#   docker run -p 8001:8001 -e MODE=hardened -e PORT=8001 guardrail-demo
FROM python:3.13-slim

WORKDIR /app
COPY labs/guardrail_demo/app.py /app/app.py

ENV MODE=vulnerable \
    PORT=8000 \
    PYTHONUNBUFFERED=1

EXPOSE 8000

HEALTHCHECK --interval=30s --timeout=3s \
    CMD python -c "import urllib.request,sys; sys.exit(0 if urllib.request.urlopen('http://127.0.0.1:8000/health', timeout=2).status==200 else 1)"

CMD ["python", "app.py"]
