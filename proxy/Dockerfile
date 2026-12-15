FROM debian:trixie-slim@sha256:8aa5a7bf5a1955bddbe7d74fcdd0b91ab30e74362a8b73af672b0481b35b44a0

RUN apt-get update \
    && apt-get install -y --no-install-recommends tinyproxy-bin=1.11.2-1 \
    && apt-get install -y --no-install-recommends --only-upgrade \
    libzstd1=1.5.7+dfsg-1+deb13u1 \
    libssl3t64=3.5.10-1~deb13u1 \
    openssl-provider-legacy=3.5.10-1~deb13u1 \
    libc6=2.41-12+deb13u6 \
    libc-bin=2.41-12+deb13u6 \
    && rm -rf /var/lib/apt/lists/*

RUN groupadd --system --gid 10002 proxygroup \
    && useradd --system --uid 10002 --gid 10002 --shell /usr/sbin/nologin \
    --no-create-home proxyuser

COPY tinyproxy.conf filter /etc/tinyproxy/

USER 10002:10002

EXPOSE 8888

ENTRYPOINT ["tinyproxy", "-d", "-c", "/etc/tinyproxy/tinyproxy.conf"]
