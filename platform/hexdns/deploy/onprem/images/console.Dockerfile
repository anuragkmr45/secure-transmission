FROM oven/bun:1.3.5-alpine AS build

ARG VERSION
WORKDIR /app
COPY hexdns-console/package.json hexdns-console/bun.lock hexdns-console/bunfig.toml ./
RUN bun install --frozen-lockfile --ignore-scripts

COPY hexdns-console/ ./
COPY VERSION /app/VERSION

ARG VITE_HEXDNS_API_MODE=api
ARG VITE_HEXDNS_USE_MOCKS=false
ARG VITE_HEXDNS_API_BASE_URL=/
ARG VITE_HEXDNS_API_TIMEOUT_MS=15000
ARG VITE_HEXDNS_APP_VERSION
ARG VITE_HEXDNS_ENVIRONMENT=onprem-dev

ENV VITE_HEXDNS_API_MODE=$VITE_HEXDNS_API_MODE
ENV VITE_HEXDNS_USE_MOCKS=$VITE_HEXDNS_USE_MOCKS
ENV VITE_HEXDNS_API_BASE_URL=$VITE_HEXDNS_API_BASE_URL
ENV VITE_HEXDNS_API_TIMEOUT_MS=$VITE_HEXDNS_API_TIMEOUT_MS
ENV VITE_HEXDNS_APP_VERSION=$VITE_HEXDNS_APP_VERSION
ENV VITE_HEXDNS_ENVIRONMENT=$VITE_HEXDNS_ENVIRONMENT
ENV HEXDNS_PRODUCT_VERSION=$VERSION

RUN printf '%s\n' "$VERSION" > /tmp/expected-version \
    && cmp -s /tmp/expected-version /app/VERSION \
    && test "$(wc -l < /app/VERSION | tr -d '[:space:]')" = 1 \
    && grep -Eq '^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(-((0|[1-9][0-9]*|[0-9A-Za-z-]*[A-Za-z-][0-9A-Za-z-]*)(\.(0|[1-9][0-9]*|[0-9A-Za-z-]*[A-Za-z-][0-9A-Za-z-]*))*))?$' /app/VERSION \
    && test "$VITE_HEXDNS_APP_VERSION" = "$VERSION" \
    && bun run build

FROM node:22-alpine

ARG VERSION
WORKDIR /app
COPY --from=build /app/package.json ./package.json
COPY --from=build /app/node_modules ./node_modules
COPY --from=build /app/dist ./dist
COPY --from=build /app/VERSION ./VERSION
COPY deploy/onprem/images/console-server.mjs ./console-server.mjs
COPY hexdns-console/server/bff-session.mjs ./bff-session.mjs
COPY hexdns-console/server/bff-session-store.mjs ./bff-session-store.mjs
COPY hexdns-console/csp-nonce.mjs ./csp-nonce.mjs
COPY hexdns-console/csp-security.server.mjs ./csp-security.server.mjs
COPY hexdns-console/server/oidc-client.mjs ./oidc-client.mjs
COPY hexdns-console/server/tls-reload.mjs ./tls-reload.mjs

RUN printf '%s\n' "$VERSION" > /tmp/expected-version \
    && cmp -s /tmp/expected-version /app/VERSION \
    && test "$(wc -l < /app/VERSION | tr -d '[:space:]')" = 1 \
    && grep -Eq '^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(-((0|[1-9][0-9]*|[0-9A-Za-z-]*[A-Za-z-][0-9A-Za-z-]*)(\.(0|[1-9][0-9]*|[0-9A-Za-z-]*[A-Za-z-][0-9A-Za-z-]*))*))?$' /app/VERSION
LABEL org.opencontainers.image.version=$VERSION
ENV NODE_ENV=production
ENV HOST=0.0.0.0
ENV PORT=443
ENV HEXDNS_CONSOLE_TLS_CERT_FILE=/tls/server.crt
ENV HEXDNS_CONSOLE_TLS_KEY_FILE=/tls/server.key
ENV HEXDNS_BFF_MANAGER_URL=https://hexdns-manager.lan.internal:8443
ENV HEXDNS_BFF_PUBLIC_ORIGIN=https://hexdns-manager.lan.internal
ENV HEXDNS_BFF_MANAGER_CA_FILE=/tls/ca.crt
ENV HEXDNS_BFF_LOGIN_RATE_LIMIT_WINDOW_MS=60000
ENV HEXDNS_BFF_LOGIN_RATE_LIMIT_MAX_ATTEMPTS=10
ENV HEXDNS_BFF_LOGIN_ACCOUNT_RATE_LIMIT_WINDOW_MS=300000
ENV HEXDNS_BFF_LOGIN_ACCOUNT_RATE_LIMIT_MAX_ATTEMPTS=10
ENV HEXDNS_BFF_API_RATE_LIMIT_WINDOW_MS=60000
ENV HEXDNS_BFF_API_RATE_LIMIT_MAX_REQUESTS=600
ENV HEXDNS_BFF_RATE_LIMIT_MAX_KEYS_PER_LIMITER=20000
ENV HEXDNS_BFF_TRUSTED_PROXY_ADDRESSES=
ENV HEXDNS_BFF_AUTH_MODE=local
ENV HEXDNS_BFF_SESSION_STORE=postgres
ENV HEXDNS_BFF_DATABASE_URL_FILE=/run/secrets/hexdns-bff-database-url
ENV HEXDNS_BFF_SESSION_KEYRING_FILE=/run/secrets/hexdns-bff-session-keyring
ENV HEXDNS_BFF_RATE_LIMIT_HASH_KEY_FILE=/run/secrets/hexdns-bff-rate-limit-hash-key
ENV HEXDNS_BFF_DATABASE_CA_FILE=/tls/database-ca.crt
ENV HEXDNS_BFF_DATABASE_TLS_MODE=verify-full
ENV HEXDNS_BFF_DATABASE_POOL_MAX=10
ENV HEXDNS_BFF_DATABASE_CONNECT_TIMEOUT_MS=5000
ENV HEXDNS_BFF_DATABASE_IDLE_TIMEOUT_MS=30000
ENV HEXDNS_BFF_DATABASE_QUERY_TIMEOUT_MS=15000
ENV HEXDNS_BFF_DATABASE_STATEMENT_TIMEOUT_MS=15000
ENV HEXDNS_BFF_DATABASE_LOCK_TIMEOUT_MS=5000
ENV HEXDNS_BFF_DATABASE_IDLE_TRANSACTION_TIMEOUT_MS=20000

EXPOSE 443
CMD ["node", "console-server.mjs"]
