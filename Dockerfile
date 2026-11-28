# Pinned base image (Python 3.12.7 on Debian bookworm, slim)
FROM python:3.12.7-slim-bookworm

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PYTHONHASHSEED=0 \
    PYTHONPATH=/app/src \
    PIP_DISABLE_PIP_VERSION_CHECK=1

WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir --no-deps -r requirements.txt

COPY src ./src
COPY tests ./tests

# The image does not build unless every invariant test passes.
RUN python -m pytest -q -p no:cacheprovider

# Default: end-to-end demo (generate -> audit -> score -> HTML report) into /app/out
CMD ["python", "-m", "voiceguard", "demo", "--calls", "100000", "--out", "/app/out"]
