ARG NODE_BASE_IMAGE=node:22.23.1-alpine3.24@sha256:16e22a550f3863206a3f701448c45f7912c6896a62de43add43bb9c86130c3e2
ARG NGINX_BASE_IMAGE=nginx:1.30.4-alpine3.24@sha256:97d490c12ba55b4946b01546d1c3ed324e8d41ab1c9fcb2a616aa470620e5b46

FROM ${NODE_BASE_IMAGE} AS api-build
WORKDIR /build/server

COPY server/package.json server/package-lock.json ./
RUN npm ci --no-audit --no-fund

COPY server/ ./
RUN npm run build \
    && npm prune --omit=dev --no-audit --no-fund

FROM ${NODE_BASE_IMAGE} AS api
ENV NODE_ENV=production \
    HOST=0.0.0.0 \
    PORT=3000
WORKDIR /app

COPY --from=api-build --chown=10001:10001 /build/server/package.json ./package.json
COPY --from=api-build --chown=10001:10001 /build/server/node_modules ./node_modules
COPY --from=api-build --chown=10001:10001 /build/server/dist ./dist
COPY --from=api-build --chown=10001:10001 /build/server/migrations ./migrations

USER 10001:10001
EXPOSE 3000
HEALTHCHECK --interval=15s --timeout=3s --start-period=20s --retries=4 \
  CMD ["node", "-e", "fetch('http://127.0.0.1:3000/api/v1/health/live').then(r=>{if(!r.ok)process.exit(1)}).catch(()=>process.exit(1))"]
CMD ["node", "dist/index.js"]

FROM ${NGINX_BASE_IMAGE} AS web
RUN rm -f /etc/nginx/conf.d/default.conf \
    && rm -rf /usr/share/nginx/html/*

COPY --chown=10001:10001 deploy/nginx/nginx.conf /etc/nginx/nginx.conf
COPY --chown=10001:10001 deploy/nginx/security-headers.conf /etc/nginx/snippets/security-headers.conf
COPY --chown=10001:10001 deploy/nginx/proxy-api.conf /etc/nginx/snippets/proxy-api.conf
COPY --chown=10001:10001 deploy/nginx/proxy-download.conf /etc/nginx/snippets/proxy-download.conf
COPY --chown=10001:10001 deploy/nginx/site.conf.template /etc/nginx/templates/site.conf.template
COPY --chown=10001:10001 --chmod=0555 deploy/nginx/entrypoint.sh /usr/local/bin/secure-transmission-nginx-entrypoint
COPY --chown=10001:10001 web/index.html web/styles.css /usr/share/nginx/html/
COPY --chown=10001:10001 web/access/ /usr/share/nginx/html/access/
COPY --chown=10001:10001 web/js/ /usr/share/nginx/html/js/
COPY --chown=10001:10001 web/tools/ /usr/share/nginx/html/tools/

USER 10001:10001
EXPOSE 8080 8443 8446 8447 9444
HEALTHCHECK --interval=15s --timeout=3s --start-period=10s --retries=4 \
  CMD ["wget", "-q", "-O", "/dev/null", "http://127.0.0.1:8080/nginx-health"]
ENTRYPOINT ["/usr/local/bin/secure-transmission-nginx-entrypoint"]
CMD ["nginx", "-g", "daemon off;"]

FROM ${NODE_BASE_IMAGE} AS support-assistant
ENV NODE_ENV=production \
    SUPPORT_ASSISTANT_LISTEN_HOST=0.0.0.0 \
    SUPPORT_ASSISTANT_LISTEN_PORT=8095
WORKDIR /app
COPY --chown=10004:10004 support-assistant/package.json ./package.json
COPY --chown=10004:10004 support-assistant/src ./src
USER 10004:10004
EXPOSE 8095
HEALTHCHECK --interval=15s --timeout=3s --start-period=10s --retries=4 \
  CMD ["node", "-e", "fetch('http://127.0.0.1:8095/healthz').then(r=>{if(!r.ok)process.exit(1)}).catch(()=>process.exit(1))"]
CMD ["node", "src/index.mjs"]

FROM ${NODE_BASE_IMAGE} AS demo-gateway
ENV NODE_ENV=production
WORKDIR /app
COPY --chown=10001:10001 demo/gateway/server.mjs ./server.mjs
COPY --chown=10001:10001 demo/gateway/session-binding.mjs ./session-binding.mjs
USER 10001:10001
EXPOSE 9443
CMD ["node", "server.mjs"]

FROM ${NODE_BASE_IMAGE} AS demo-app
ENV NODE_ENV=production
WORKDIR /app
COPY --chown=10001:10001 demo/application/server.mjs ./server.mjs
USER 10001:10001
EXPOSE 8444
CMD ["node", "server.mjs"]

FROM ${NODE_BASE_IMAGE} AS demo-tunnel-proxy
ENV NODE_ENV=production \
    LISTEN_HOST=0.0.0.0 \
    LISTEN_PORT=9443 \
    BACKEND_HOST=10.81.0.10 \
    BACKEND_PORT=8444 \
    HEALTH_PORT=9082 \
    CONNECT_TIMEOUT_MS=5000 \
    IDLE_TIMEOUT_MS=120000 \
    MAX_CONNECTIONS=128
WORKDIR /app
COPY --chown=10001:10001 demo/tunnel-proxy/server.mjs ./server.mjs
USER 10001:10001
EXPOSE 9443 9082
CMD ["node", "server.mjs"]

FROM ${NODE_BASE_IMAGE} AS gateway-agent
ENV NODE_ENV=production
WORKDIR /app
RUN apk add --no-cache ca-certificates strongswan
COPY gateway-agent/package.json ./gateway-agent/package.json
COPY gateway-agent/bin ./gateway-agent/bin
COPY gateway-agent/src ./gateway-agent/src
COPY shared ./shared
COPY deploy/local-strongswan/strongswan.conf /etc/strongswan.conf
COPY --chmod=0555 deploy/local-gateway-agent/entrypoint.sh /usr/local/bin/secure-transmission-gateway-agent
ENTRYPOINT ["/usr/local/bin/secure-transmission-gateway-agent"]
CMD ["node", "gateway-agent/bin/gateway-agent.mjs", "--config", "/etc/secure-transmission/gateway-agent.json"]

FROM ${NODE_BASE_IMAGE} AS firewall-reconciler
ENV NODE_ENV=production
WORKDIR /app
RUN apk add --no-cache ca-certificates conntrack-tools nftables
COPY firewall-reconciler/package.json ./firewall-reconciler/package.json
COPY firewall-reconciler/bin ./firewall-reconciler/bin
COPY firewall-reconciler/src ./firewall-reconciler/src
COPY shared ./shared
COPY --chmod=0555 deploy/local-firewall-reconciler/entrypoint.sh /usr/local/bin/secure-transmission-firewall-reconciler
ENTRYPOINT ["/usr/local/bin/secure-transmission-firewall-reconciler"]
CMD ["node", "firewall-reconciler/bin/firewall-reconciler.mjs", "watch", "--config", "/etc/secure-transmission/firewall.json", "--snapshot", "/run/secure-transmission-gateway-agent/gateway-policy.json"]
