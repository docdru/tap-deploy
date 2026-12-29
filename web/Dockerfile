FROM python:3.13-slim@sha256:8ecf205d1da0963036b80808e1d91b2a92c6eb305ecf9e663b5b4934e33d0f1f
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
COPY requirements.txt /tmp/requirements.txt
RUN pip install --no-cache-dir --require-hashes --only-binary :all: -r /tmp/requirements.txt \
    && rm /tmp/requirements.txt
WORKDIR /srv
COPY app.py ./
COPY templates templates
COPY static static
USER 8010:8010
EXPOSE 8000
HEALTHCHECK --interval=30s --timeout=5s --start-interval=1s --start-period=20s \
    CMD ["python", "-c", "import urllib.request as u; u.urlopen('http://127.0.0.1:8000/healthz', timeout=3)"]
# One worker on purpose: sessions live in its memory.
CMD ["gunicorn", "--bind=0.0.0.0:8000", "--workers=1", "--threads=8", "--timeout=90", \
     "--worker-tmp=/dev/shm", "--no-control-socket", "app:main()"]
