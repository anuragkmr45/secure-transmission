FROM golang:1.22-alpine AS build

ARG VERSION
WORKDIR /src
COPY services/agent/go.mod ./services/agent/
RUN cd services/agent && go mod download

COPY services/agent/ ./services/agent/
COPY VERSION ./VERSION
RUN printf '%s\n' "$VERSION" > /tmp/expected-version \
    && cmp -s /tmp/expected-version ./VERSION \
    && test "$(wc -l < ./VERSION | tr -d '[:space:]')" = 1 \
    && grep -Eq '^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(-((0|[1-9][0-9]*|[0-9A-Za-z-]*[A-Za-z-][0-9A-Za-z-]*)(\.(0|[1-9][0-9]*|[0-9A-Za-z-]*[A-Za-z-][0-9A-Za-z-]*))*))?$' ./VERSION \
    && cd services/agent \
    && CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags "-X main.buildVersion=$VERSION" -o /out/hexdns-agent ./cmd/hexdns-agent

FROM alpine:3.20

ARG VERSION
RUN apk add --no-cache ca-certificates \
    && addgroup -S -g 10001 hexdns \
    && adduser -S -D -H -u 10001 -G hexdns hexdns \
    && mkdir -p /etc/hexdns-agent /var/lib/hexdns-agent \
    && chown 10001:10001 /var/lib/hexdns-agent

COPY --from=build /out/hexdns-agent /usr/local/bin/hexdns-agent
COPY VERSION /app/VERSION

RUN printf '%s\n' "$VERSION" > /tmp/expected-version \
    && cmp -s /tmp/expected-version /app/VERSION \
    && test "$(wc -l < /app/VERSION | tr -d '[:space:]')" = 1 \
    && grep -Eq '^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(-((0|[1-9][0-9]*|[0-9A-Za-z-]*[A-Za-z-][0-9A-Za-z-]*)(\.(0|[1-9][0-9]*|[0-9A-Za-z-]*[A-Za-z-][0-9A-Za-z-]*))*))?$' /app/VERSION

ENV HEXDNS_AGENT_VERSION=$VERSION
ENV HEXDNS_AGENT_MANAGER_URL=https://hexdns-manager.ops.prod.internal:8443
ENV HEXDNS_AGENT_RUNTIME_PROFILE=production
ENV HEXDNS_AGENT_AUTH_MODE=mtls
ENV HEXDNS_AGENT_REQUIRE_MTLS=true
ENV HEXDNS_AGENT_CERTIFICATE_RENEWAL_ENABLED=true
ENV HEXDNS_AGENT_CERTIFICATE_KEY_ROTATION_ENABLED=true
ENV HEXDNS_AGENT_VERIFY_DESIRED_STATE_SIGNATURE=true
ENV HEXDNS_AGENT_DESIRED_STATE_EXPIRY_ENFORCED=true
ENV HEXDNS_AGENT_REQUIRE_ZONE_DELIVERY_FENCES=true
ENV HEXDNS_AGENT_ALLOW_APPLY=false
ENV HEXDNS_AGENT_ALLOW_SERVICE_RELOAD=false
ENV HEXDNS_AGENT_ALLOW_SERVICE_RESTART=false
ENV HEXDNS_AGENT_HEALTH_GATE_ENABLED=true
ENV HEXDNS_AGENT_ENABLE_CONFIG_VALIDATION=true
ENV HEXDNS_AGENT_ENABLE_DNS_PROBES=true
LABEL org.opencontainers.image.version=$VERSION

USER 10001:10001
WORKDIR /var/lib/hexdns-agent
EXPOSE 18080
HEALTHCHECK --interval=30s --timeout=5s --start-period=5s --retries=3 CMD wget -q -O /dev/null http://127.0.0.1:18080/healthz || exit 1
ENTRYPOINT ["hexdns-agent"]
CMD ["run"]
