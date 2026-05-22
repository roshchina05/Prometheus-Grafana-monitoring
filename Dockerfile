FROM python:3.11-slim

WORKDIR /app

# Системные зависимости для сборки cryptography и matplotlib
RUN apt-get update && apt-get install -y --no-install-recommends \
    gcc \
    libc6-dev \
    && rm -rf /var/lib/apt/lists/*

# Python-зависимости
RUN pip install --no-cache-dir django cryptography matplotlib numpy psycopg2-binary django-prometheus

COPY . .

EXPOSE 8000

CMD ["sh", "-c", "python manage.py migrate && python manage.py runserver 0.0.0.0:8000"]