FROM golang:1.22-alpine AS build

ARG VERSION
WORKDIR /src
COPY services/manager-api/go.mod services/manager-api/go.sum ./
RUN go mod download

COPY services/manager-api/ ./
COPY VERSION /src/VERSION
RUN printf '%s\n' "$VERSION" > /tmp/expected-version \
    && cmp -s /tmp/expected-version /src/VERSION \
    && test "$(wc -l < /src/VERSION | tr -d '[:space:]')" = 1 \
    && grep -Eq '^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(-((0|[1-9][0-9]*|[0-9A-Za-z-]*[A-Za-z-][0-9A-Za-z-]*)(\.(0|[1-9][0-9]*|[0-9A-Za-z-]*[A-Za-z-][0-9A-Za-z-]*))*))?$' /src/VERSION \
    && CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags "-X main.buildVersion=$VERSION" -o /out/hexdns-manager ./cmd/hexdns-manager

FROM alpine:3.20

ARG VERSION
RUN apk add --no-cache ca-certificates
WORKDIR /app

COPY --from=build /out/hexdns-manager /usr/local/bin/hexdns-manager
COPY services/manager-api/migrations /app/migrations
COPY VERSION /app/VERSION

RUN printf '%s\n' "$VERSION" > /tmp/expected-version \
    && cmp -s /tmp/expected-version /app/VERSION \
    && test "$(wc -l < /app/VERSION | tr -d '[:space:]')" = 1 \
    && grep -Eq '^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(-((0|[1-9][0-9]*|[0-9A-Za-z-]*[A-Za-z-][0-9A-Za-z-]*)(\.(0|[1-9][0-9]*|[0-9A-Za-z-]*[A-Za-z-][0-9A-Za-z-]*))*))?$' /app/VERSION
ENV HEXDNS_MANAGER_VERSION=$VERSION
ENV HEXDNS_MIGRATIONS_DIR=/app/migrations
LABEL org.opencontainers.image.version=$VERSION
EXPOSE 8080 8443

ENTRYPOINT ["hexdns-manager"]
