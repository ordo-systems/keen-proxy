# Shared protocol tags. Full adds QUIC; lite must not, so HTTP/3 fails closed.
# See internal/runtime/engine/registry_lite.go for the curated registry.
PROTO_TAGS := with_utls,with_wireguard,with_awg,with_gvisor,with_xhttp,with_trusttunnel
TAGS ?= with_quic,$(PROTO_TAGS)
LDFLAGS := -s -w -buildid=
ifneq ($(RELEASE_VERSION),)
LDFLAGS += -X github.com/ordo-systems/keen-proxy/internal/api.releaseVersion=$(RELEASE_VERSION)
LDFLAGS += -X github.com/ordo-systems/keen-proxy/internal/api.releaseRevision=$(RELEASE_REVISION)
endif

# Use the compiler pinned by go.mod, not whichever Go is on PATH.
GO ?= env GOTOOLCHAIN=go$(shell awk '$$1 == "go" {print $$2}' go.mod) go
GOLANGCI_LINT_VERSION := v2.16.0
GOLANGCI_LINT ?= $(GO) run github.com/golangci/golangci-lint/v2/cmd/golangci-lint@$(GOLANGCI_LINT_VERSION)

# Prefer an installed nvm Node 22 toolchain; Vite needs Node 20.19+ or 22.12+.
NODE_BIN ?= $(shell ls -d $(HOME)/.nvm/versions/node/v22.*/bin 2>/dev/null | tail -1)
NPM := PATH="$(NODE_BIN):$$PATH" npm
# Preview identity is separate from the last published installer version.
DEMO_VERSION = $(shell PATH="$(NODE_BIN):$$PATH" node -p "require('./web/src/demo/release.json').version")

.PHONY: test test-race coverage vet lint web build ui-demo build-router build-router-lite build-router-ci build-router-lite-ci clean integration test-install check-language check-secrets test-secrets docs docs-preview memory-regression memory-regression-unit memory-stress memory-build-settings check-presets vulncheck sbom

check-language:
	python3 -B -m unittest discover -s test/language -v
	python3 tools/check-language.py

test-install:
	python3 -B -m unittest discover -s test/install -v
	python3 -B -m unittest discover -s test/entware -v

test-secrets:
	python3 -B -m unittest discover -s test/secrets -v

# Scan commits reachable from HEAD. CI uses the same script for pull requests.
check-secrets:
	tools/scan-secrets.sh history

# Verify the pinned catalog and attribution without network access.
check-presets:
	shasum -a 256 --check internal/domain/catalog/presets.sha256

test: check-language test-install memory-regression-unit test-secrets check-presets
	$(GO) test -tags $(TAGS) ./internal/... ./cmd/...
	$(GO) test -tags keenproxy_lite,$(PROTO_TAGS) ./internal/runtime/engine/ ./internal/protocols/links/

# The race detector needs cgo and a C toolchain on Linux, whatever CGO_ENABLED says.
test-race:
	CGO_ENABLED=1 $(GO) test -race -tags $(TAGS) ./internal/... ./cmd/...
	CGO_ENABLED=1 $(GO) test -race -tags keenproxy_lite,$(PROTO_TAGS) ./internal/runtime/engine/ ./internal/protocols/links/

# Known vulnerabilities in reachable Go code, the pinned toolchain's standard
# library, and production frontend packages. Needs network access.
vulncheck:
	tools/vulncheck.sh .

# SPDX SBOM of the router binaries already built in dist/ and the embedded panel.
sbom:
	tools/generate-sbom.sh dist dist/keenproxy.spdx.json "$(or $(RELEASE_VERSION),dev)"

coverage:
	$(GO) test -tags $(TAGS) -coverprofile=coverage.out ./internal/... ./cmd/...

vet:
	$(GO) vet -tags $(TAGS) ./...
	$(GO) vet -tags keenproxy_lite,$(PROTO_TAGS) ./internal/runtime/engine/ ./internal/protocols/links/

lint:
	$(GOLANGCI_LINT) run --build-tags $(TAGS) ./...
	$(GOLANGCI_LINT) run --build-tags keenproxy_lite,$(PROTO_TAGS) ./internal/runtime/engine/ ./internal/protocols/links/

# Share the actual full-build tags and compiler with both memory fixtures.
memory-build-settings:
	@printf '%s\n' '$(TAGS)'
	@$(GO) env GOVERSION

# Compare full daemons against the fixed accepted checkpoint before building.
memory-regression-unit:
	python3 -B -m unittest discover -s test/memory -p 'test_*.py' -v

memory-regression: memory-regression-unit
	sh test/memory/run.sh
# Continuous AWG stress of the current daemon only. Not a baseline comparison.
# Local builds require this and memory-regression. -o memory-stress and
# -o memory-regression only acknowledge both successful steps in the same job.
# Missing gate targets remain fatal. -o is not a bypass or a cache.
memory-stress:
	sh test/memory/run.sh --stress

# Embed the production web/dist assets when building with the ui tag.
web:
	cd web && $(NPM) ci --no-audit --no-fund && $(NPM) run build

build: memory-regression memory-stress web
	$(GO) build -tags $(TAGS),ui -o bin/keenproxy ./cmd/keenproxy

# Run the local preview without relabeling the normal development binary.
ui-demo: web
	$(GO) build -tags $(TAGS),ui -ldflags "-X github.com/ordo-systems/keen-proxy/internal/api.releaseVersion=v$(DEMO_VERSION)" -o bin/keenproxy-demo ./cmd/keenproxy
	mkdir -p bin/demo && ./bin/keenproxy-demo -ui-demo -config examples/demo.yaml

# Public targets keep both memory gates. CI-only names share the recipe and web
# prerequisite, but are not prerequisites of the public targets: parallel make
# must not compile before a failing gate finishes. CI-only names do not certify memory.
build-router: memory-regression memory-stress

# Cross-compile Linux router binaries; x86 uses baseline v1 and 32-bit SSE2.
build-router build-router-ci: web
	CGO_ENABLED=0 GOOS=linux GOARCH=amd64 GOAMD64=v1 $(GO) build -tags $(TAGS),ui -trimpath -ldflags "$(LDFLAGS)" -o dist/keenproxy-linux-amd64 ./cmd/keenproxy
	CGO_ENABLED=0 GOOS=linux GOARCH=386 GO386=sse2 $(GO) build -tags $(TAGS),ui -trimpath -ldflags "$(LDFLAGS)" -o dist/keenproxy-linux-386 ./cmd/keenproxy
	CGO_ENABLED=0 GOOS=linux GOARCH=arm GOARM=5,softfloat $(GO) build -tags $(TAGS),ui -trimpath -ldflags "$(LDFLAGS)" -o dist/keenproxy-linux-armv5 ./cmd/keenproxy
	CGO_ENABLED=0 GOOS=linux GOARCH=arm64 $(GO) build -tags $(TAGS),ui -trimpath -ldflags "$(LDFLAGS)" -o dist/keenproxy-linux-arm64 ./cmd/keenproxy
	CGO_ENABLED=0 GOOS=linux GOARCH=mipsle GOMIPS=softfloat $(GO) build -tags $(TAGS),ui -trimpath -ldflags "$(LDFLAGS)" -o dist/keenproxy-linux-mipsle ./cmd/keenproxy
	CGO_ENABLED=0 GOOS=linux GOARCH=mips GOMIPS=softfloat $(GO) build -tags $(TAGS),ui -trimpath -ldflags "$(LDFLAGS)" -o dist/keenproxy-linux-mipsbe ./cmd/keenproxy

# Use the reduced protocol registry for memory-constrained routers.
# See internal/runtime/engine/registry_lite.go for supported protocols.
LITE_TAGS := keenproxy_lite,$(PROTO_TAGS),ui
build-router-lite: memory-regression memory-stress
build-router-lite build-router-lite-ci: web
	CGO_ENABLED=0 GOOS=linux GOARCH=amd64 GOAMD64=v1 $(GO) build -tags $(LITE_TAGS) -trimpath -ldflags "$(LDFLAGS)" -o dist/keenproxy-lite-linux-amd64 ./cmd/keenproxy
	CGO_ENABLED=0 GOOS=linux GOARCH=386 GO386=sse2 $(GO) build -tags $(LITE_TAGS) -trimpath -ldflags "$(LDFLAGS)" -o dist/keenproxy-lite-linux-386 ./cmd/keenproxy
	CGO_ENABLED=0 GOOS=linux GOARCH=arm GOARM=5,softfloat $(GO) build -tags $(LITE_TAGS) -trimpath -ldflags "$(LDFLAGS)" -o dist/keenproxy-lite-linux-armv5 ./cmd/keenproxy
	CGO_ENABLED=0 GOOS=linux GOARCH=arm64 $(GO) build -tags $(LITE_TAGS) -trimpath -ldflags "$(LDFLAGS)" -o dist/keenproxy-lite-linux-arm64 ./cmd/keenproxy
	CGO_ENABLED=0 GOOS=linux GOARCH=mipsle GOMIPS=softfloat $(GO) build -tags $(LITE_TAGS) -trimpath -ldflags "$(LDFLAGS)" -o dist/keenproxy-lite-linux-mipsle ./cmd/keenproxy
	CGO_ENABLED=0 GOOS=linux GOARCH=mips GOMIPS=softfloat $(GO) build -tags $(LITE_TAGS) -trimpath -ldflags "$(LDFLAGS)" -o dist/keenproxy-lite-linux-mipsbe ./cmd/keenproxy

clean:
	rm -rf bin dist web/dist web/dist-demo site

# Build the documentation site with the browser demo, as the Pages workflow does.
DOCS_VENV := .venv-docs
DOCS_PORT ?= 8097
$(DOCS_VENV)/bin/mkdocs: docs/mkdocs/requirements.txt
	python3 -m venv $(DOCS_VENV)
	$(DOCS_VENV)/bin/pip install -q -r docs/mkdocs/requirements.txt
	touch $@

docs: $(DOCS_VENV)/bin/mkdocs
	DOCS_SITE_URL=http://localhost:$(DOCS_PORT)/ $(DOCS_VENV)/bin/mkdocs build -f docs/mkdocs/mkdocs.yml --strict
	cd web && $(NPM) ci --no-audit --no-fund && $(NPM) run build:demo
	mkdir -p site/demo
	cp -R web/dist-demo/. site/demo/

# Serve the built site at http://localhost:$(DOCS_PORT)/ (Russian at /ru/, demo at /demo/).
docs-preview: docs
	python3 -m http.server $(DOCS_PORT) --bind 127.0.0.1 --directory site

# Share the daemon build between both disposable network namespace fixtures.
.PHONY: integration-netns-binary integration-adguard
integration-netns-binary:
	CGO_ENABLED=0 GOOS=linux $(GO) build -tags $(TAGS) -o dist/keenproxy-test ./cmd/keenproxy

# The required Network integration job exercises the disposable network fixtures.
integration: integration-netns-binary integration-adguard
	CGO_ENABLED=0 GOOS=linux $(GO) build -tags $(TAGS) -o dist/sbserver-test ./test/netns/sbserver
	CGO_ENABLED=0 GOOS=linux $(GO) build -o dist/mkgeo-test ./test/netns/mkgeo
	CGO_ENABLED=0 GOOS=linux $(GO) test -c -tags $(TAGS),keenproxy_netns -o dist/keenproxy-daemon-test ./internal/runtime/daemon
	CGO_ENABLED=0 GOOS=linux $(GO) test -c -tags $(TAGS),keenproxy_netns -o dist/keenproxy-engine-test ./internal/runtime/engine
	CGO_ENABLED=0 GOOS=linux $(GO) test -c -tags $(TAGS),keenproxy_netns -o dist/keenproxy-subscription-test ./internal/protocols/subscription
	docker run --rm --privileged -v $(CURDIR)/dist/keenproxy-test:/work/keenproxy:ro \
		-v $(CURDIR)/dist/sbserver-test:/work/sbserver:ro \
		-v $(CURDIR)/dist/keenproxy-daemon-test:/work/keenproxy-daemon-test:ro \
		-v $(CURDIR)/dist/keenproxy-engine-test:/work/keenproxy-engine-test:ro \
		-v $(CURDIR)/dist/keenproxy-subscription-test:/work/keenproxy-subscription-test:ro \
		-v $(CURDIR)/dist/mkgeo-test:/work/mkgeo:ro \
		-v $(CURDIR)/tools:/work/tools:ro \
		-v $(CURDIR)/test/install:/work/test/install:ro \
		-v $(CURDIR)/test/netns:/work/test/netns:ro debian:bookworm-slim sh -c '\
		apt-get -qq update >/dev/null && apt-get -qq install -y --no-install-recommends \
		iptables nftables iproute2 iputils-ping dnsmasq-base curl dnsutils python3 wireguard-tools >/dev/null 2>&1 && \
		ip netns add policy-route-test && ip -n policy-route-test link set lo up && \
		ip netns exec policy-route-test /work/keenproxy-daemon-test -test.run "^TestEnrolledTProxyRollbackPreservesExistingPolicyRoute$$" -test.v && \
		ip netns del policy-route-test && ip netns add firewall-recovery-test && \
		ip netns exec firewall-recovery-test /work/keenproxy-daemon-test -test.run "^TestFirewallRecoversWhenChainDisappearsBeforeInsert$$" -test.v && \
		ip netns del firewall-recovery-test && ip netns add journal-redirect-test && \
		ip netns exec journal-redirect-test env KEENPROXY_REDIRECT_NETNS=router /work/keenproxy-daemon-test -test.run "^TestRedirectFlowSourceReachesSystemJournal$$" -test.v -test.timeout 20s && \
		ip netns del journal-redirect-test && \
		ip netns add dns-router-test && ip netns add dns-peer-test && \
		ip netns exec dns-router-test env KEENPROXY_DNS_NETNS=1 /work/keenproxy-daemon-test -test.run "^TestRouterVPNDNSEgress$$" -test.v -test.timeout 20s && \
		ip netns del dns-router-test && ip netns del dns-peer-test && ip netns add srs-egress-test && \
		ip -n srs-egress-test link set lo up && ip -n srs-egress-test link add srswan type dummy && \
		ip -n srs-egress-test addr add 192.0.2.2/24 dev srswan && ip -n srs-egress-test link set srswan up && \
		ip -n srs-egress-test route add default via 192.0.2.1 dev srswan && \
		ip -n srs-egress-test -6 addr add 2001:db8:1::2/64 dev srswan nodad && \
		ip -n srs-egress-test -6 route add default via 2001:db8:1::1 dev srswan && \
		ip netns exec srs-egress-test /work/keenproxy-engine-test -test.run "^TestSubscriptionEgressLinux" -test.v && \
		ip netns exec srs-egress-test /work/keenproxy-subscription-test -test.run "^TestNativeSRSEgressRoutes$$" -test.v && \
		ip netns del srs-egress-test && \
		for backend in legacy nft native; do \
			ip netns add dnat-router && \
			ip netns exec dnat-router sh /work/test/netns/dnat.sh $$backend && \
			for ns in dnat-client dnat-server dnat-wan dnat-router; do ip netns del $$ns || exit; done || exit; \
		done && ip netns add listener-router && \
		ip netns exec listener-router sh /work/test/netns/listener-loop.sh && \
		ip netns del listener-router && sh /work/test/netns/run.sh'

integration-adguard: integration-netns-binary
	docker build -t keenproxy-adguard-test -f test/netns/adguard.Dockerfile test/netns
	docker run --rm --init --privileged --network none \
		-v "$(CURDIR)/dist/keenproxy-test:/work/keenproxy:ro" \
		keenproxy-adguard-test timeout -k 5s 60s sh /work/adguard.sh

.PHONY: integration-openwrt
integration-openwrt:
	sh test/openwrt/run.sh "$(TAGS)" $(GO)

.PHONY: integration-entware
integration-entware:
	sh test/entware/run.sh "$(TAGS)" $(GO)
