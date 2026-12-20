FROM python:3.12-slim
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 EXPOSURE_DB=/data/exposure.sqlite3
WORKDIR /app
COPY requirements.txt /app/requirements.txt
RUN pip install --no-cache-dir -r /app/requirements.txt
COPY service.py /app/service.py
VOLUME ["/data"]
EXPOSE 8080
CMD ["python", "/app/service.py"]
