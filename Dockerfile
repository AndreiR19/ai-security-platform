FROM python:3.12-slim@sha256:5e2bdb1b0d542d5039cffb8181c65930093949194a65c365dfb1b0fe13a4fa5b AS builder

COPY requirements-runtime.txt /tmp/
RUN python -m venv --without-pip /opt/venv \
    && pip --python /opt/venv/bin/python install --no-cache-dir \
        --require-hashes --only-binary=:all: --no-deps \
        -r /tmp/requirements-runtime.txt

FROM builder AS loader-builder

COPY requirements-loader.txt /tmp/
RUN pip --python /opt/venv/bin/python install --no-cache-dir \
        --require-hashes --only-binary=:all: --no-deps \
        -r /tmp/requirements-loader.txt

FROM python:3.12-slim@sha256:5e2bdb1b0d542d5039cffb8181c65930093949194a65c365dfb1b0fe13a4fa5b AS runtime

RUN apt-get update \
    && apt-get install -y --no-install-recommends --only-upgrade \
    zlib1g=1:1.3.dfsg+really1.3.1-1+deb13u1 \
    libzstd1=1.5.7+dfsg-1+deb13u1 \
    libssl3t64=3.5.10-1~deb13u1 \
    openssl=3.5.10-1~deb13u1 \
    openssl-provider-legacy=3.5.10-1~deb13u1 \
    libc6=2.41-12+deb13u6 \
    libc-bin=2.41-12+deb13u6 \
    && rm -rf /var/lib/apt/lists/* \
    && python -m pip uninstall -y pip \
    && rm -rf /usr/local/lib/python3.12/ensurepip

RUN groupadd --system --gid 10001 appgroup \
    && useradd --system --uid 10001 --gid 10001 --shell /usr/sbin/nologin \
    --no-create-home appuser

COPY --from=builder /opt/venv /opt/venv
ENV PATH="/opt/venv/bin:$PATH"

WORKDIR /app
COPY src/ /app/src

FROM runtime AS loader

COPY --from=loader-builder /opt/venv /opt/venv
COPY scripts/__init__.py scripts/load.py /app/scripts/

USER 10001:10001

ENTRYPOINT ["python", "-m", "scripts.load"]

FROM runtime AS analyst

RUN mkdir -p /app/data/samples
COPY scripts/__init__.py scripts/detect.py scripts/analyze.py /app/scripts/

USER 10001:10001

ENTRYPOINT ["python", "-m", "scripts.analyze"]

FROM runtime AS detector

COPY scripts/__init__.py scripts/detect.py /app/scripts/

USER 10001:10001

ENTRYPOINT ["python", "-m", "scripts.detect"]
