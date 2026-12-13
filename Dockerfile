ARG PYTHON_IMAGE=python:3.12-slim-bookworm
FROM ${PYTHON_IMAGE}
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 \
    TRACEDNS_VT_CACHE_FILE=/var/lib/tracedns/vt_cache.json \
    MISP_SIGHTING_BATCH_FILE=/var/lib/tracedns/misp_sighting_batch.json
WORKDIR /opt/tracedns
COPY requirements-bootstrap.txt constraints.txt requirements.txt requirements-ens.txt ./
RUN python -m pip install --no-cache-dir -r requirements-bootstrap.txt \
    && python -m pip install --no-cache-dir -r requirements-ens.txt \
    && python -m pip check \
    && groupadd --gid 10001 tracedns \
    && useradd --no-create-home --home-dir /var/lib/tracedns --uid 10001 --gid tracedns tracedns \
    && install -d -m 0700 -o tracedns -g tracedns /var/lib/tracedns
# .dockerignore admits runtime sources only, not operator data or test tooling.
COPY . ./
USER tracedns
EXPOSE 8000
HEALTHCHECK --interval=30s --timeout=5s --start-period=15s --retries=3 CMD ["python", "deploy/healthcheck.py"]
CMD ["sh", "deploy/start.sh"]
