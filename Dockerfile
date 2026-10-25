FROM python:3.11-slim

ENV DEBIAN_FRONTEND=noninteractive \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

WORKDIR /app

# Siber istihbarat, adli bilişim (DFIR) ve steganografi sistem araçlarını kur
RUN apt-get update && apt-get install -y --no-install-recommends \
    file \
    libimage-exiftool-perl \
    binwalk \
    steghide \
    ffmpeg \
    binutils \
    tesseract-ocr \
    libjpeg-turbo-progs \
    unzip \
    p7zip-full \
    wamerican \
    ruby \
    ruby-dev \
    build-essential \
    libglib2.0-0 \
    && gem install zsteg --no-document \
    && apt-get purge -y --auto-remove build-essential ruby-dev \
    && rm -rf /var/lib/apt/lists/*

# Non-root appuser oluştur (AppSec & Docker Hardening)
RUN useradd -u 1000 -m -s /bin/bash appuser && \
    mkdir -p /app/uploads /app/reports && \
    chown -R appuser:appuser /app

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY . .
RUN chown -R appuser:appuser /app

USER appuser

EXPOSE 8000

CMD ["uvicorn", "app:app", "--host", "0.0.0.0", "--port", "8000"]
