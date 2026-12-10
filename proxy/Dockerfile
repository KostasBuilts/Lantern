# Lantern egress proxy: Squid with TLS inspection support (squid-openssl), driven by Lantern's lists.
FROM debian:trixie-slim
RUN apt-get update && apt-get install -y --no-install-recommends squid-openssl openssl ca-certificates \
    && rm -rf /var/lib/apt/lists/*
COPY lantern-redirect /usr/local/bin/lantern-redirect
COPY entrypoint.sh /usr/local/bin/lantern-proxy
EXPOSE 3128
ENTRYPOINT ["/usr/local/bin/lantern-proxy"]
