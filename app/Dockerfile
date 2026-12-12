# No "# syntax=" directive on purpose: it makes BuildKit pull a frontend image at build time.
# Chainguard Python 3.15 build and runtime variants, pinned by digest: tags are mutable.
FROM cgr.dev/chainguard/python@sha256:f9787fd8b83bff1c880282e2b9f6cb218dc1125492dd16b000e161e7fa7371a1 AS deps
# In the bank this points at the internal PyPI mirror; pinned hashes mean the mirror need not be trusted.
ARG PIP_INDEX_URL=https://pypi.org/simple
# Set by the build from the commit time: hash-based .pyc files and fixed timestamps keep the image reproducible.
ARG SOURCE_DATE_EPOCH
WORKDIR /app
COPY requirements.txt .
# The venv gets no pip of its own, so no package manager reaches the runtime image.
RUN python -m venv --without-pip venv \
 && python -m pip --python venv/bin/python install --no-cache-dir --require-hashes --only-binary=:all: -r requirements.txt

FROM deps AS test
COPY app.py test_app.py ./
RUN venv/bin/python -m unittest -v test_app

FROM cgr.dev/chainguard/python@sha256:ea8da0eebd0c6105286dfb7e69897f8df87cb49308dfa906ef44600b3dbe5e1f
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
WORKDIR /app
COPY --from=deps /app/venv venv
COPY app.py .
USER 65532:65532
EXPOSE 8080
HEALTHCHECK --interval=30s --timeout=3s CMD ["/app/venv/bin/python", "-c", "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8080/livez', timeout=2)"]
ENTRYPOINT ["/app/venv/bin/python", "app.py"]
