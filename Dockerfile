# Base image Python minimal untuk memperkecil attack surface
FROM python:3.11-slim

# Nonaktifkan file .pyc, pastikan log stdout real-time, dan hemat cache pip
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

# Direktori kerja aplikasi di dalam container
WORKDIR /app

# Salin dan instal dependensi terlebih dahulu agar memanfaatkan layer cache Docker
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# Salin kode aplikasi (file sensitif dikecualikan melalui .dockerignore)
COPY . .

# Buat non-root user, siapkan direktori database /app/data, lalu atur kepemilikan
RUN groupadd --system appuser \
    && useradd --system --gid appuser --no-create-home --shell /usr/sbin/nologin appuser \
    && mkdir -p /app/data \
    && chown -R appuser:appuser /app

# Dokumentasikan port layanan web Flask
EXPOSE 5000

# Jalankan container dengan prinsip Least Privilege (non-root)
USER appuser

# Pemeriksaan kesehatan aplikasi ringan menggunakan stdlib Python
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:5000/health', timeout=3)" || exit 1

# Jalankan aplikasi Flask (host=0.0.0.0, port=5000, debug=False)
CMD ["python", "app.py"]
