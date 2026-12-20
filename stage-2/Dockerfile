FROM python:3.12-slim
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 EXPOSURE_DB=/data/exposure-stage2.sqlite3
WORKDIR /app
COPY service.py /app/service.py
COPY dashboard.html /app/dashboard.html
VOLUME ["/data"]
EXPOSE 8080
CMD ["python", "/app/service.py"]
