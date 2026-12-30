FROM golang:1.22-alpine AS build
WORKDIR /src
COPY go.mod main.go ./
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/hexdns-unbound-exporter .

FROM mvance/unbound:1.22.0
COPY --from=build /out/hexdns-unbound-exporter /usr/local/bin/hexdns-unbound-exporter
HEALTHCHECK NONE
USER 1000:1000
ENTRYPOINT ["/usr/local/bin/hexdns-unbound-exporter"]
