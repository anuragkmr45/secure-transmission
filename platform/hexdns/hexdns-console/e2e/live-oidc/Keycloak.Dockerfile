FROM quay.io/keycloak/keycloak@sha256:2eb3cd316835c990e69e26ade292ffa78f6fb0db7d5fc6377463c162e1979ac0 AS builder

ENV KC_DB=dev-file

RUN /opt/keycloak/bin/kc.sh build

FROM quay.io/keycloak/keycloak@sha256:2eb3cd316835c990e69e26ade292ffa78f6fb0db7d5fc6377463c162e1979ac0

ARG HEXDNS_SOURCE_FINGERPRINT
ARG HEXDNS_LIVE_OIDC_RUN_ID

COPY --from=builder /opt/keycloak/ /opt/keycloak/

LABEL com.hexdns.live-oidc.base-image-id="sha256:2eb3cd316835c990e69e26ade292ffa78f6fb0db7d5fc6377463c162e1979ac0" \
      com.hexdns.live-oidc.source-fingerprint=$HEXDNS_SOURCE_FINGERPRINT \
      com.hexdns.live-oidc.run=$HEXDNS_LIVE_OIDC_RUN_ID
