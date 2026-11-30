# Commands from the repository root
- make test — language checks, installer tests, secret-scan contract tests, memory-gate unit tests, and tagged Go tests for internal and cmd.
- make test-race — the Go tests of make test with -race; sets CGO_ENABLED=1 and needs a C compiler on Linux.
- make check-secrets — checksum-pinned gitleaks scan of commits reachable from HEAD. CI uses the same script: pull requests scan `base..head`; `main` scans HEAD.
- make vet — go vet with the same tags, ./...
- make vulncheck — pinned govulncheck on ./cmd/keenproxy (linux/amd64, cgo off, go.mod toolchain, full and lite tags) and npm audit of production frontend packages; needs network. CI runs it in Security scans, daily, and against the latest release.
- make sbom — SPDX SBOM of router binaries already in dist/ plus production frontend packages; releases publish it as keenproxy.spdx.json.
- make web — npm ci and npm run build (vue-tsc + Vite).
- make build — web + bin/keenproxy with ui.
- make ui-demo — build bin/keenproxy-demo with the planned preview identity and run on :8086 with examples/demo.yaml, without network changes. Demo configuration is in memory; token: bin/demo/token.
- cd web && npm run dev — HMR, /api proxy on :8086; KEENPROXY_URL selects the backend. npm run typecheck checks TS/Vue separately.
- go run -tags with_wireguard,with_awg,with_gvisor ./cmd/keenproxy -dry-run -config examples/config.yaml -arp /dev/null — print artifacts without installing firewall rules. Output includes configuration: never publish it with real keys.
- make build-router / make build-router-lite — cross-compile Linux router binaries with CGO_ENABLED=0. See the Makefile for architectures and build tags. Both require a web build.
- make integration — Docker --privileged, Linux network namespaces; installs packages inside a container and requires network access and Docker. Run for changes to routing, firewall, or DNS behavior.
- CLI flags/default paths: cmd/keenproxy/main.go; tools/probe and separate Go modules: tools/README.md.

- npm --prefix web run build:demo builds the static browser demo. See the documentation workflow for the Pages build.
