FROM debian:bookworm-slim AS gateway

ENV DEBIAN_FRONTEND=noninteractive

RUN apt-get update \
    && apt-get install -y --no-install-recommends \
        ca-certificates \
        dnsmasq-base \
        iproute2 \
        libcharon-extra-plugins \
        libstrongswan-standard-plugins \
        nftables \
        strongswan-charon \
        strongswan-swanctl \
        tini \
    && rm -rf /var/lib/apt/lists/*

COPY deploy/local-strongswan/entrypoint.sh /usr/local/sbin/secure-transmission-strongswan
COPY deploy/local-strongswan/swanctl.conf /opt/secure-transmission/swanctl.conf
COPY deploy/local-strongswan/dnsmasq.conf /opt/secure-transmission/dnsmasq.conf
COPY deploy/local-strongswan/strongswan.conf /etc/strongswan.conf

RUN chmod 0755 /usr/local/sbin/secure-transmission-strongswan

ENTRYPOINT ["/usr/bin/tini", "--", "/usr/local/sbin/secure-transmission-strongswan"]

FROM gateway AS integration-test

RUN apt-get update \
    && apt-get install -y --no-install-recommends \
        curl \
        dnsutils \
    && rm -rf /var/lib/apt/lists/*

COPY deploy/local-strongswan/integration-client.sh /usr/local/sbin/secure-transmission-ike-integration
COPY deploy/local-strongswan/swanctl.integration-client.conf /opt/secure-transmission/swanctl.integration-client.conf

RUN chmod 0755 /usr/local/sbin/secure-transmission-ike-integration

ENTRYPOINT ["/usr/bin/tini", "--", "/usr/local/sbin/secure-transmission-ike-integration"]
