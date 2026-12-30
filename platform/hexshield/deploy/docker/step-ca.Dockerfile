FROM golang:1.26.2-alpine@sha256:f85330846cde1e57ca9ec309382da3b8e6ae3ab943d2739500e08c86393a21b1 AS step_ca_builder

ENV PATH="/usr/local/go/bin:${PATH}" \
    GOBIN="/out" \
    CGO_ENABLED="0"

RUN apk add --no-cache ca-certificates git \
    && go install github.com/smallstep/certificates/cmd/step-ca@v0.30.2 \
    && go install github.com/smallstep/cli/cmd/step@v0.30.2 \
    && go version -m /out/step-ca | grep '^	/go1\.26\.2\|^/out/step-ca: go1\.26\.2' >/dev/null \
    && go version -m /out/step-ca | grep 'mod	github.com/smallstep/certificates	v0\.30\.2' >/dev/null \
    && go version -m /out/step | grep '^	/go1\.26\.2\|^/out/step: go1\.26\.2' >/dev/null \
    && go version -m /out/step | grep 'mod	github.com/smallstep/cli	v0\.30\.2' >/dev/null

FROM smallstep/step-ca:0.30.2@sha256:a2b17872915c193259b75a5474c398326f41bd199f0842093e52cf4182bc8270

USER root
COPY --from=step_ca_builder --chown=root:root /out/step-ca /usr/local/bin/step-ca
COPY --from=step_ca_builder --chown=root:root /out/step /usr/local/bin/step
RUN if [ -e /usr/local/bin/step-kms-plugin ]; then rm /usr/local/bin/step-kms-plugin; fi \
    && chmod 0755 /usr/local/bin/step-ca /usr/local/bin/step
USER step
