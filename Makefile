SHELL := /bin/sh
VPN := platform/vpn
SHIELD := platform/hexshield
DNS := platform/hexdns
GO ?= go
.DEFAULT_GOAL := check

.PHONY: check pins deps interop vpn shield dns dns-console writer-linux lab-check observer tls-interop demo

demo:
	ST_ERP_TRACE=1 GO="$(GO)" $(VPN)/server/node_modules/.bin/tsx --test tests/*-interop.test.mjs
	TSX_DISABLE_CACHE=1 node --import ./$(VPN)/server/node_modules/tsx/dist/loader.mjs docs/portfolio/benchmark.mjs

tls-interop:
	$(GO) -C tools/observer vet -tags interop ./...
	$(GO) -C tools/observer test -race -tags interop -v -count=1 -run '^TestHybridInterop$$' ./...

observer:
	$(GO) -C tools/observer vet ./...
	$(GO) -C tools/observer test -race -count=1 ./...

# Synthetic inputs only. Never collect host evidence from this target.
lab-check:
	node --test tests/erp-lab.test.mjs tests/erp-traffic.test.mjs $(VPN)/scripts/tests/run-target-packet-path-acceptance-guard.test.mjs \
		$(VPN)/scripts/tests/run-vpn-ha-traffic-acceptance-guard.test.mjs \
		$(VPN)/scripts/tests/collect-linux-target-packet-path-evidence.test.mjs \
		$(VPN)/scripts/tests/assemble-target-packet-path-evidence-bundle.test.mjs \
		$(VPN)/scripts/tests/verify-target-packet-path-evidence-bundle.test.mjs

# No dependency downloads, credentials, Docker, database or privileged networking.
check:
	node --test tests/contracts.test.mjs
	node --test --test-reporter=dot $(VPN)/gateway-agent/test/strongswan-adapter.test.mjs \
		$(VPN)/gateway-agent/test/gateway-agent.test.mjs $(VPN)/firewall-reconciler/test/nft-compiler.test.mjs
	npm --prefix $(SHIELD) run qa:hexdns:compat

# Requires the import ancestor and a clean repository, not a shallow checkout.
pins:
	npm --prefix $(SHIELD) run qa:hexdns:candidate-pin

deps:
	npm --prefix $(VPN)/server ci --ignore-scripts --no-audit --no-fund
	npm --prefix $(SHIELD) ci --ignore-scripts --no-audit --no-fund

interop:
	GO="$(GO)" $(VPN)/server/node_modules/.bin/tsx --test tests/*-interop.test.mjs

vpn:
	npm --prefix $(VPN)/server run typecheck
	npm --prefix $(VPN)/server test -- test/external-application-runtime.test.ts \
		test/integration-adapter.test.ts test/integration-contract-kit.test.ts \
		test/integration-polling-worker.test.ts test/integration-durable-worker.test.ts \
		test/gateway-policy-revalidation.test.ts test/tunnel-routes.test.ts test/tunnel-failover.test.ts
	node --test --test-reporter=dot $(VPN)/client/linux/test/platform.test.mjs $(VPN)/web/tests/resources.test.mjs

shield:
	cd $(SHIELD) && node --test --test-reporter=dot test/gateway-deployment.test.js test/secure-transmission-deployment.test.js \
		test/secure-transmission-snapshot.test.js test/hexdns-application-record-removal.test.js \
		test/hexdns-paths.test.js test/hexdns-credential-setup.test.js

dns:
	$(GO) -C $(DNS)/services/manager-api test ./internal/api ./internal/config ./internal/store ./internal/migrate ./cmd/hexdns-manager
	$(GO) -C $(DNS)/services/agent test ./internal/dnsprobe ./internal/resolvercache

dns-console:
	bun test ./$(DNS)/hexdns-console/src/lib/api-token-templates.test.ts ./$(DNS)/hexdns-console/src/lib/api-token-workflow.test.ts

writer-linux:
	$(GO) -C $(DNS)/services/agent test ./internal/writer
