FROM python:3.12-slim

WORKDIR /app

RUN useradd -m -u 1000 cybershield

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY app ./app
COPY alembic.ini ./alembic.ini
COPY alembic ./alembic

RUN mkdir -p /app/storage && chown -R cybershield:cybershield /app

USER cybershield

EXPOSE 8000

CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000"]
