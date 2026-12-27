# Documentation development

## Build locally

Use Python 3.12+ and Node 22.12+ to build the static documentation site and standalone browser demo in `site/` with `make docs` (or `make docs-preview` to serve it locally on port `8097`), or run the steps directly:

```sh
python3 -m venv .venv-docs
.venv-docs/bin/pip install -r website/requirements.txt
.venv-docs/bin/python website/build.py --output site --demo-url ../demo/ --check
cd web
npm ci
npm test
npm run build:demo
cd ..
mkdir -p site/demo
cp -R web/dist-demo/. site/demo/
python3 -m http.server 8097 --directory site
```

For a docs-only local preview without building the demo, run `.venv-docs/bin/python website/build.py --check` and serve `.agents-work/website/`.

Open `http://localhost:8097/` for the English homepage (`/en/`), `/ru/` for Russian, and `/demo/` for the independent demo. Legacy directory routes such as `/getting-started/` and `/ru/getting-started/` redirect to the corresponding flat locale pages while preserving `#anchor` fragments. The server serves static files only. `npm run build` still builds the normal router UI in `web/dist`; `build:demo` writes to `web/dist-demo`.

## Go test assertions

Project-owned Go tests use `github.com/stretchr/testify`:

- Use `require` for prerequisites that must stop the current test or subtest (setup errors, nil/length guards before dereferencing or indexing).
- Use `assert` for independent checks where continuing produces more useful failure output.
- Keep fatal assertions (`require`) on the goroutine running the test or subtest. Inside spawned goroutines and `httptest.NewServer` / mock server handlers, use `assert` or report errors back to the test goroutine via channels.
- Preserve semantic distinctions explicitly: use `Nil` vs `NotNil` + `Empty` / `Equal` when distinguishing `nil` from an empty slice or map, `Equal` vs `ElementsMatch` for ordered vs unordered slices, `ErrorIs` for error-chain matching, `ErrorAs` for error-type matching, `Same` or native `==` for exact sentinel, pointer, nil-interface, or opaque identity-token checks, and matching Go numeric or named types.
- Pass contextual failure messages (`msgAndArgs`) when table cases, inputs, or loop indices aid diagnosis.
- In allocation-counted benchmark hot loops (`b.ReportAllocs()`), guard error paths with an explicit `if` check before calling `require.FailNowf` so the happy path does not add assertion overhead.

## Go linter

Run `CGO_ENABLED=0 make lint` to run `golangci-lint` (configured in `.golangci.yml`) with the pinned Go toolchain across both the full-build tags and the lite-build tags for `internal/runtime/engine` and `internal/protocols/links`. The **Tests and builds** CI job runs `make lint` on every pull request. Override `GOLANGCI_LINT` to point at an already installed compatible binary.

## Go race detector

Run `make test-race` to repeat the full-build and lite Go tests of `make test` with `-race`. The race detector requires cgo, so the target sets `CGO_ENABLED=1` and needs a C compiler on Linux. Race-instrumented tests run several times slower. The **Go race detector** CI job runs the same target on every pull request. In a release run it skips only a draft revision that is an ancestor of, or equal to, the last `main` commit before the target existed; a missing target on any later revision fails the job. It finds only races that the tests actually execute and does not cover router builds, which use `CGO_ENABLED=0`.

## Go test coverage

Run `CGO_ENABLED=0 make coverage` to generate `coverage.out` with the same Go version, full-build tags, and Go packages as `make test`. Run `go tool cover -func=coverage.out` to inspect statement coverage locally. The report does not include the lite build, frontend, installer, or network integration tests.

The separate **Go coverage** workflow uploads the report to [Codecov](https://app.codecov.io/gh/ordo-systems/keen-proxy) using GitHub OIDC on pushes to `main` and manual runs on `main`. Enable the repository in Codecov before the first upload; no upload secret is required. The README badge tracks `main`. Coverage has no merge threshold and is not a release gate.

## Direct source address discovery

`GET /api/direct-sources` uses the panel's access and authorization rules. It returns a JSON array of objects with two string fields: `address` is a locally assigned IP address and `interface` is the name of the interface that has it. An empty inventory returns `[]`; failure to read the inventory returns HTTP 503. The list supplies candidates for [Direct source binding](user-guide.md#direct-source-address); it does not verify reachability or predict any NAT rewrite.

## Preset catalog

Manage presets in [keenproxy-presets](https://github.com/ordo-systems/keenproxy-presets). KeenProxy embeds the complete catalog at `internal/domain/catalog/presets.json`, pinned by `presets.version` and `presets.sha256` alongside it. Builds and routers do not download it. `make check-presets` verifies the vendored files offline.

`POST /api/presets/preview` merges the catalog's `domains` and `prefixes` into the draft using the same content revision as automatic preset updates. The legacy boolean request field `include_prefixes` is still accepted, but neither value changes the merge or is saved.

The **Update preset catalog** workflow checks for a newer stable release daily and supports manual runs on `main`. It verifies the release asset digests and checksums, then opens or updates one PR. It never merges the PR. Review additions and removals before merging.

Configure the `preset-updates` environment to allow only `main`, without required reviewers if scheduled runs should be unattended. Install a dedicated GitHub App on this repository only, with **Contents: Read and write** and **Pull requests: Read and write**. Set the environment variable `PRESET_BOT_APP_CLIENT_ID` and secret `PRESET_BOT_APP_PRIVATE_KEY`. Do not reuse the release app. App-authored PRs trigger normal CI.

Version-bump PRs and new releases verify that the vendored catalog, source notices, and licenses match the highest published stable catalog version. New releases repeat the check on the tagged source just before publication. Merge the reviewed catalog import first if the pin is stale. Published-release repairs keep the original pin.

## Embedded engine modules

Run `go mod download` after cloning; no Git submodules are required. Root `go.mod` keeps upstream import paths and pins sing-box-lx `v1.14.4-lx.37` plus the corresponding WireGuard/AWG, sing-tun, gVisor and uTLS forks through five versioned `replace` directives. Go does not inherit replacement directives from dependencies; keep all five pins in the root module and review them together when updating the engine.

The WireGuard/AWG replacement pins the exact [Leadaxe fork](https://github.com/Leadaxe/wireguard-go-awg2-lx) revision used by the sing-box-lx release. The receive queue uses packet-sized buffers.

The gVisor replacement pins [ordo-systems/gvisor-lx](https://github.com/ordo-systems/gvisor-lx): the Leadaxe gvisor-lx snapshot used by the sing-box-lx release plus one fix ported from upstream gVisor. Its TCP receiver accepts data and ACKs up to the furthest window edge it has already advertised. Without the fix, a tunnel connection with both directions backpressured could stall until an application timeout ([#240](https://github.com/ordo-systems/keen-proxy/issues/240)). Return to the Leadaxe pin once its snapshot includes the fix.

KeenProxy limits WireGuard/AWG socket reads on Linux to 32 datagrams per batch instead of 128. Each receive loop reserves 2 MiB instead of 8 MiB for those slots. The smaller batch disables receive GRO but keeps batched reads and transmit GSO.

Makefile and CI select Go **1.27.5** from the root `go.mod` `go` directive, preserving main's language floor. For direct commands, use `GOTOOLCHAIN=go1.27.5 go …` when your PATH selects a different compiler. Do not copy the entire upstream `LX_TAGS`: KeenProxy owns a smaller full/lite feature set and does not enable the tags requiring `-checklinkname=0`.

Release source archives contain the module manifests and build scripts. Rebuilding fetches the exact versions verified by `go.sum`; it does not require Git submodule initialization. Do not replace pins with `@latest`.

## Security scanning

`make vulncheck` runs `tools/vulncheck.sh`. It builds a pinned govulncheck and scans `./cmd/keenproxy` for linux/amd64 with cgo disabled, the `go.mod` toolchain, and both the full and lite Makefile tags, so standard-library advisories match the compiler and build configuration of the router binaries. Other architectures share the module set, but architecture-specific code is analyzed only for amd64; test tooling is outside the scan. It then runs `npm audit --omit=dev` for the frontend packages embedded in the panel. Govulncheck fails only on vulnerabilities reachable from KeenProxy code; module-only findings are informational. The scan needs network access to the Go vulnerability database and the npm registry.

The **Security scans** workflow runs the same check on pull requests, on `main`, and daily. Scheduled and manual runs also rescan the source of the latest published release with that release's toolchain, lockfiles, and tags, so advisories disclosed after a release surface without a new commit. A new advisory can fail an unrelated pull request: update the dependency or the `go` directive instead of skipping the scan. A failed release rescan calls for a patch release.

The **CodeQL** workflow analyzes Go (compiled with the full protocol tags), TypeScript/Vue, and the workflow files on pull requests, on `main`, and weekly. Findings appear in the repository's code scanning alerts. Repository rules decide whether either check is required for merging.

### Software bill of materials

New releases publish `keenproxy.spdx.json`, an SPDX 2.3 JSON SBOM listed in `SHA256SUMS`. When the release run attests its payload, the SBOM is covered by the [release provenance](getting-started.md#verify-release-provenance) attestation like every other listed file; a draft resumed from a later `main` commit publishes without new attestations. `tools/generate-sbom.sh` runs a pinned Syft over every router binary and the production part of `web/package-lock.json`. Go modules, replacements, and the standard library version come from each binary's embedded build information, so the SBOM reflects the actual build tags and toolchain.

The document uses the commit time as its creation time and a namespace derived from the version, the commit, and a digest of the normalized document, so different inventories never share a namespace. Rebuilding the same payload yields identical bytes, so a release repair can verify an already published SBOM. Releases built before the generator existed have no SBOM, and their repairs keep the original layout. To produce one locally after `make build-router build-router-lite`, run `make sbom`; it writes `dist/keenproxy.spdx.json` and uses `RELEASE_VERSION` when set.

## Memory regression gate

The public local targets `make build`, `make build-router`, and `make build-router-lite` require both the comparison gate and the continuous AWG stress gate before producing application binaries, including under parallel make. A public local entry point does not bypass either gate. The CI-only targets `make build-router-ci` and `make build-router-lite-ci` compile the same full and lite router artifacts and do not run or certify either memory gate. Docker (including permission to run privileged containers), Python 3, Git history, and the Go toolchain from `go.mod` are required to run the gates. The comparison gate needs the fixed baseline commit. Run the gates independently with:

```sh
make memory-regression-unit
make memory-regression
make memory-stress
```

CI compiles the router artifacts without either gate:

```sh
make build-router-ci
make build-router-lite-ci
```

Those targets do not certify memory. Do not use them instead of the public local targets when a binary must have passed both gates.

The gate builds the current source and the fixed accepted main checkpoint `e6a1a1df2730418cf9edc2a71df4cec3e99be255`, using the compiler selected by the current Makefile. The reference retains that checkpoint's full-build tags, including AWG, XHTTP and native TrustTunnel; the candidate takes its current full-build tags from `make memory-build-settings`. Both daemons run the same synthetic two-WireGuard configuration and TCP/UDP workload, without a router, production credentials, or external test destinations. Namespace and firewall changes stay inside uniquely owned disposable Linux containers.

This reference explicitly accepts the current build's memory footprint as the starting point for future regressions. It is a baseline-policy reset, not a memory fix or a cancellation of the retained failures against the parent of PR #25. That reset left thresholds, sample counts and the separate 320 MiB AWG stress contract unchanged; the later absolute-allowance adjustment is documented below. The historical release-recovery boundary remains the independent pre-AWG commit documented below.

This main-branch ancestor has the same application sources and full-feature build inputs as the accepted `37d196c` build; byte-for-byte ARM64 binary equivalence was verified with the gate compiler and flags. Keeping the immutable reference in main history preserves it after squash-merging and deleting the PR branch, without an extra tag or network fetch. Full repository history remains required.

Three paired runs measure idle, loaded, TCP-drained, and repeated-Apply phases. The loaded phase carries concurrent TCP streams and verified UDP exchanges on both tunnels. After TCP closes, the same two UDP sockets keep exchanging payloads during the drained measurements. Zero client/server TCP streams, fresh UDP echoes, and exactly one daemon session per tunnel prove the drain; arbitrary residual tracker entries are not classified as UDP. Apply-cycle sampling includes transient RSS peaks, not only the final settled state. The comparison uses the median RSS, anonymous RSS, and sampled RSS peak for each phase. An increase greater than `max(10% of baseline, 12 MiB)` fails the gate; equality passes. Missing samples, failed transfers, incomplete TCP drain, and failed Apply operations are errors, not skipped checks. No forced GC or scavenging changes the measured process.

The absolute allowance was explicitly raised from 8 to 12 MiB after identical-binary A/A evidence: two of ten native ARM64 comparisons falsely failed on reapplied anonymous RSS, with a maximum positive delta of 9.62 MiB; a separate GitHub AMD64 comparison failed in the same phase/metric at 9.42 MiB. Original reports remain retained. Twelve MiB provides policy headroom above those observations, not a statistically established noise bound. This reduces growth-detection sensitivity by up to 4 MiB; it is not a memory fix or a guarantee against false alarms. Rescoring those same inputs is post-hoc evaluation, not an independent calibration. The 10% relative allowance, three-run medians, reference, workload and separate AWG 320/384 MiB limits remain unchanged.

A separate candidate-only AWG run proves traffic and records its memory. It stays outside the common WireGuard medians even though the accepted reference also supports AWG. This keeps the shared WireGuard workload and AWG smoke scenario separate; it is not the continuous stress gate below.

Reports, raw samples, transfer evidence, logs, and build identities are retained under `.agents-work/memory-regression/`. **Memory regression** uploads that comparison evidence even when the job fails. **AWG stress (320 MiB)** uploads its own `awg-stress-<run>-<attempt>` artifact with the same evidence coverage, including failures. **Router builds** uploads no memory evidence. Review the report before changing a threshold or baseline; do not raise a budget merely to make a regression green. A threshold or baseline change requires a separate rationale and before/after measurements.

If AWG stress fails on an individual stream's progress deadline under load, look for `results/stress/stress.artifacts/live-stall.json` in that attempt's artifact. It contains the rejected traffic publication, stream index, and client port mapping. When the RSS sample is available and below the ceiling, it also includes bounded TCP socket snapshots taken before the test stops the client. The snapshots are sequential and do not by themselves identify the cause of the stall. After the first snapshots, the still-failing run follows the stalled stream for up to 10 seconds and records in `recovery` whether it resumed and how much the other streams moved. If the client publication stops advancing, `recovery.error` says so instead of reporting a stream that stayed flat. It then takes a second set of socket snapshots (`tcp_after_watch`), queries the daemon statistics directly (even if the client has exited), saves the router and WAN `/proc/net/udp` and `/proc/net/udp6` tables with their drop counters (`udp`) and the router and WAN `ip -s link` interface counters (`links`), `ip -details address show` output (`addresses`) and `ip route show table all` output (`routes`), including the `memwg1`/`memwg2` TUN interfaces and their device routes that disappear when `sbserver` exits (the later `failure-topology.json` no longer shows them), records the client state (`client_before_signal`) and the start of intentional shutdown (`diagnostic_shutdown_at`), and only then sends `SIGQUIT` to the measured daemon and the test server so that every goroutine stack is written to `keenproxy.log` and `sbserver.log`. `recovery.ended_by` says why the watch ended: `recovered`, `client_error`, `client_stopped`, `deadline` or `observation_error`. After 5 seconds of blocked I/O, the echo server records the timeout before closing the socket. `echo.timeouts` and `recovery.echo_timeouts_observed` share one cutoff, `echo.until`, the end of the watch; `echo.timeout_count` is the server's total. Compare the event's monotonic `at` with `recovery.errors_published_at` to order the server observation relative to the client's first published error. The artifact does not claim that a closure caused the failure. A goroutine dump counts only when a new `SIGQUIT: quit` header appears in that process's log after the signal; otherwise the process is reported as `exited without a SIGQUIT dump` with its status, because a Go panic also exits with status 2. `diagnostic_signal_at` records the first confirmed dump. When the client then fails to stop cleanly, the result records `diagnostic_signal_at` and `client_last_publication` (`published_at` and `live`, or `error` when unreadable) next to `stop_error`. `live: 0` marks the terminal publication; a positive `live` is a heartbeat left by a killed client or a failed final write. The client stamps its terminal publication after closing its sockets, so neither time shows whether the error came before or after the dump, and the result does not attribute the error to either. This evidence does not change the verdict: the run has already failed. Successful runs record each stream's longest pause between verified echoes in `traffic.per_stream_max_gap_seconds`. A client socket error names its stream and local port, and a client exit is reported as `stress client exited`, not as a daemon exit.

`socket_owners` contains the router and WAN `ss -tunap` snapshots from before `SIGQUIT`. It preserves the processes owning UDP sockets and TCP listeners, which may no longer be present in `failure-topology.json`.

For every failed run, `failure-topology.json` also makes a best-effort attempt to keep each namespace's `/proc/net/netstat`, `/proc/net/snmp` and `/proc/net/sockstat`; a command that fails leaves its error in place of the output. `netstat` and `snmp` hold cumulative counters for the whole namespace, so they outlive the closed sockets but can describe any stream. `sockstat` holds gauges, such as `mem` in pages, at the moment of the snapshot. Treat the counters as clues and correlate them with the socket snapshots and the stalled stream's timing. Large `TCPMemoryPressures`, `TCPRcvQDrop` and `TCPTimeouts` in the WAN namespace, together with loopback sockets showing `lost` and a growing `backoff`, suggest that the kernel dropped segments under TCP memory pressure and the loopback legs waited for retransmission timeouts. `PruneCalled` only counts entries into queue pruning, not drops. A single `TCPTimeouts`, which can also come from an ordinary retransmission or a SYN-ACK timeout, is inconclusive. The kernel TCP memory limit (`tcp_mem`) is shared by the whole Docker host, so a small Docker VM reaches it sooner than a CI runner.

AWG stress records up to 2,048 SYN, FIN or RST headers per namespace for the loaded tunnel's synthetic echo destination, starting before load. `tcp-control-router.log` sees the LAN leg; `tcp-control-wan.log` sees the kernel-side connection to the echo server. The userspace tunnel leg may not appear in either. Compare the interface, direction, TCP tuple, and Unix timestamp. Use `failure_observed_unix_seconds` in `stress.json` to locate the failure. Ignore packets at or after the earliest available cutoff: `client_close_unix_seconds` (the traffic helper is about to close its sockets), `client_stop_unix_seconds` (the runner's first stop attempt), or `diagnostic_shutdown_unix_seconds` in `live-stall.json` (before `SIGQUIT`). Nearby times do not identify the same stream across separate TCP connections. The text logs contain no payload; check their summaries for drops or a full packet budget. Startup failures appear in `tcp_trace_errors` without changing the workload verdict.

The WAN echo server infers `stream_index` from the first payload byte. Trust the inference only in a single isolated 32-stream AWG stress run with uncorrupted payloads: a wrong byte or foreign traffic can match another stream's marker. Without a first byte, the stream is unknown. `peer_port` is the remote port as seen by the echo server. In `live-stall.json`, events under `echo.closures` and `echo.timeouts` get `client_port` from the stalled client's `publication.local_ports` if `stream_index` is a valid index into that list. Unmatched events have no `client_port`. Only for raw `server-active.json` events, look up a valid `stream_index` manually in `local_ports` in `stress.artifacts/stress.json`, not in the parent directory's runner report (`stress.json`). `sent_bytes` counts only bytes from completed `sendall` calls, not partial writes from failed calls. The event timestamps `at` (monotonic) and `unix_seconds` mark observation of an error or EOF, not socket closure; use the TCP control logs above to time a captured RST. The snapshot retains the latest 64 `closures` and the first 64 `timeouts`. `recovery.echo_timeouts_observed` counts only retained timeout events through `echo.until`. When present, `echo.timeouts_omitted` counts timeouts not retained at snapshot time, before cutoff filtering; those timeouts did not necessarily occur before the cutoff. Check `stress.artifacts/echo.log` for handler or state-write errors. A missing closure record does not prove that the connection stayed open.

In the client's per-stream metrics, `last` is the monotonic timestamp sampled before the poll that yielded verified data, used for the freshness check. `last_verified_at` marks when payload verification actually finished, and `last_sent_at` marks when the latest successful socket send returned a nonzero byte count. Both use the same monotonic clock. `sent` counts bytes accepted by the local socket, not bytes delivered to the peer; `verified` counts echoed bytes the client received and verified.

The fixture runs at the Docker server's native Linux architecture. Results are not an ARM64/MIPS hardware certification, a long-duration leak audit, or a DNS-leak/security guarantee. The gates measure the full daemon with production protocol features but without embedded UI assets; router cross-builds still compile the normal UI-enabled binaries. Public local build entry points do not bypass either gate when Docker is unavailable. The CI-only router targets compile without those gates and are not a local substitute for them.

### Runtime and conflicting host measurements

Local build gating is deliberate: the public targets `make build`, `make build-router`, and `make build-router-lite` stay fail-closed, including under parallel make. CI no longer couples those gates to router compilation; the independent jobs are described below, next to the stress gate. Tagged release assets still run both gates before the public router targets. A successful serial run schedules at least 5 minutes 21 seconds of measurements and Apply pauses: seven comparison scenarios at 38 seconds each, plus 55 seconds of stress phases. Baseline/candidate/server compilation, downloads, image builds, startup, drain waits, evidence handoff, frontend compilation, and router cross-builds add time; cold runs take longer. This is a lower bound for serial execution, not a completion-time guarantee. Avoid parallel make and competing CPU/memory workloads when collecting comparable measurements; prefer a controlled Linux build host.

If a local comparison fails while the **Memory regression** job passes:

1. Stop the build and retain that run's `report.json`, raw phase samples, logs, and manifest. The CI pass does not erase or override the local failure.
2. Compare source/binary identities, Go toolchains, protocol tags, Docker architectures and resource limits. Record host CPU/memory pressure and other workloads; different architectures or environments are separate observations, not interchangeable repetitions.
3. Investigate the failed phase and distinguish a reproducible increase from an identified environmental cause. If such a cause is corrected, record a separate measurement and retain the original failure and explanation. Do not retry merely until a run passes, force GC, or change thresholds/baseline to hide the result.
4. If the discrepancy remains unexplained, keep the local build blocked and review the evidence. Do not bypass the local gate with `-o`, `build-router-ci`, `build-router-lite-ci`, direct build commands, or a previously successful CI result. A passing **Router builds** check does not certify memory.

### AWG memory stress

`make memory-stress` (`sh test/memory/run.sh --stress`) is a separate gate. It builds only the current daemon and the test server, copies the fixture, and does not archive, build, or run the comparison reference. The result is not an input to the comparison report.

The container is uniquely owned, uses `--network none`, and is privileged so the fixture can create its own namespaces. Limits are 2 GiB of memory with swap disabled, a 2 CPU quota, and affinity `0-1`. The container parent gets `GOMAXPROCS=2`, `GOGC=100`, and `GOMEMLIMIT=off`. The 320 MiB Go limit applies only to the measured daemon inside the fixture; it is a soft budget, not a production default or an RSS cap. Container memory also includes the synthetic remote peer. If the Docker engine reports fewer than 2 CPUs, the run fails instead of dropping affinity or quota. The runner checks the applied memory, swap, CPU, affinity, network, and parent environment before starting; a mismatch is a failure.

The fixture drives 32 continuously progressing TCP streams through the first AWG tunnel with MTU 1280 and `S4=12`; a second ordinary WG tunnel stays idle. It measures 5 seconds idle, 30 seconds under load, and 20 seconds after both the daemon and server report zero sessions. Verified payload echo must reach at least 50 Mbps over the actual load window, and RSS and lifetime `VmHWM` must stay below 384 MiB. Stalls, low load, threshold breaches, and cleanup errors fail the gate. There is no retry and no forced GC. Evidence stays under `.agents-work/memory-regression/` even when the run fails. Owned containers and images are removed on every exit; if copying in-container temporary files fails, that limit is reported and the container is still removed.

Throughput uses the publication timestamps of the same two counter snapshots; memory and CPU phases retain their own wall-clock duration. Exported evidence keeps private file modes and is handed to the invoking host UID/GID only after the workload is confirmed stopped. A constrained, separately tracked helper mounts only this run's evidence trees; ownership handoff failures fail the gate without preventing cleanup.

Local `make build`, `make build-router`, and `make build-router-lite` run this gate and `make memory-regression`. CI does not repeat that coupling and does not use `make -o`. Three independent jobs on separate runners report the work separately. A failure in one does not cancel or skip the others:

- **Memory regression** runs `make memory-regression` with full Git history and uploads comparison evidence even when the job fails.
- **AWG stress (320 MiB)** runs `make memory-stress`. It does not need Node or the comparison reference history. It uploads a separate `awg-stress-<run>-<attempt>` artifact with the same evidence coverage, including failures.
- **Router builds** runs `make build-router-ci build-router-lite-ci` with Go and Node. It does not run either memory workload, does not upload memory evidence, and does not certify memory.

**Tests and builds** and **Network integration** are unchanged. A green **Router builds** result is not a memory result.

**OpenWrt TPROXY integration** (`make integration-openwrt`) runs the ARM64 daemon with pinned OpenWrt 24.10.5 userspace and real `iptables-nft`. Set `KP_OPENWRT_VERSION=24.10.6` to run the same suite against the second pinned image. The suite checks saved TPROXY startup, switching to REDIRECT and back, and the kernel's entry jump and TPROXY rule. It requires privileged ARM64 Docker with nftables/TPROXY support and uses Docker's Linux kernel, not the OpenWrt firmware kernel.

The OpenWrt suite also uses the image's `fw4` command. It checks that a missing `inet fw4` table blocks migration without disabling iptables, then switches to nftables through the authenticated API. It removes the managed table to test recovery on `fw4 reload`, checks hooks and UDP forwarding across repeated restarts, and rolls back to iptables. These checks do not measure packet loss.

The pinned ARM64 OpenWrt 24.10.5 and 24.10.6 images already include `nftables-json` 1.1.1-r1; they do not need an nftables package replacement. The native backend has separate coverage under `make integration`: the disposable namespace scenario uses a synthetic `inet fw4` table and checks read-only preflight and status, interception and hairpin traffic, failed Apply, and recovery after firewall4 events. It uses Docker's Linux kernel and does not establish compatibility with router firmware.

**Entware update integration** (`make integration-entware`) installs official ARM64 Entware packages in a disposable Debian container and runs the protected bootstrap with the released 0.9.2 baseline and a local candidate. Actual IPv4 and IPv6 probes check that forwarding is blocked before service startup and restored after a successful update or automatic rollback. LAN access to the router stays available. The test uses the stock `S99keenproxy` controller and requires a privileged ARM64 Docker engine with legacy IPv4 and IPv6 Netfilter support. It exercises Docker's Linux kernel rather than Keenetic firmware. Provisioning downloads from the Entware feed, Debian mirrors, and GitHub releases retry transient transfer failures with bounded backoff. Direct downloads via curl fail immediately on a local write error or HTTP 404. `opkg` is rerun only when its sole errors are network download failures (GNU Wget status 4 or 8) and no requested package is missing from the index, so a package script failure, a local Wget error, or an unknown package stops the run at once. A download or package index that stays unavailable, and every check after provisioning, still fails the run.

Set `KP_ENTWARE_ARCH=amd64` to run the DNS regression alone against the official x64 Entware feed on a privileged amd64 Docker engine with legacy Netfilter. Pull requests, manual CI, new releases, and resumed drafts run both OpenWrt versions and both Entware variants on the exact checked revision when that revision contains the platform selectors. The platform selectors entered `main` in `bc30bbf`; a revision at or before `52f7156` (the `main` commit immediately before `bc30bbf`) keeps the reduced matrix, as does repair of an already published release. The release workflow decides from the verified revision's Git history, not from whether the triggering event commit equals the tag, so advancing `main` does not remove the platform gates from a resumed draft.

Both platform targets also send LAN TCP traffic through two nested AmneziaWG tunnels using the platform's firewall tools. They verify that disabling the carrying tunnel does not make the nested tunnel dial directly, even when the carrier has a direct fallback.

The platform DNS regression uses two domains on one IPv4 address. It checks UDP and TCP DNS, completes real TLS 1.3 handshakes, verifies that the domain rule selects its configured outbound while the other domain keeps ECH and goes Direct, and confirms that disabling the rule through Apply restores ECH.

For a new release, the payload build uses the CI-only router targets once, with the release tag and revision embedded. The two memory checks run once on the same commit in parallel, and publication waits for all CI and the retained payload. Repair of an already published AWG tag retains the original tagged-source gates and public router targets: `make -o memory-stress -o memory-regression build-router build-router-lite` is allowed there only after both memory gates succeed in that same job. It is not a local shortcut. A missing gate never selects historical recovery.

Merge requirements are independent of publication. The active `main` ruleset requires **Tests and builds**, **Network integration**, **Memory regression**, **AWG stress (320 MiB)**, and **Router builds**, all from the GitHub Actions integration (`15368`). Workflow YAML does not configure this protection.

Historical release-asset recovery from `main` is explicitly limited by Git ancestry to commits at or before the fixed pre-AWG boundary `9d398fb3754036cbe35df1cf07098164ff62a9d5`, including `v0.8.0`. Current workflow CI is still required, and the tagged version is checked before expensive work. Recovery leaves tagged source unchanged and runs its original Makefile/protocol flags for Go tests, vet, network integration, frontend tests, and full/lite router builds with the requested release identity. A visible notice and uploaded `.agents-work/release-legacy/<run>-<attempt>/` manifest, command log, and exit code record this separate verification contract, including failures; they are not memory measurements or AWG certification, because that source does not support AWG. Commits outside this ancestry must pass both memory gates; missing targets fail rather than selecting recovery. Existing assets must remain byte-identical before missing assets are published. See [RELEASING](https://github.com/ordo-systems/keen-proxy/blob/main/RELEASING.md#github-setup-and-recovery).

## Edit and translate

Maintain matching Markdown filenames under `docs/en/` and `docs/ru/`, including task guides under `docs/{en,ru}/website-preview/`. Navigation groups, technical reference pages, language switching, legacy redirects, and per-locale search indexes are generated by `website/build.py`. Run `website/build.py --check` to verify all local links, assets, SVG diagrams, and `#fragment` targets. Add screenshots under `docs/assets/screenshots/` in both UI languages. Capture only synthetic sessions and update related captions when screens change.

Demo mode replaces imports of the API module with `web/src/demo/api.ts` through a Vite alias. Its `satisfies` contract catches differences from the normal API. Add behavior tests when extending the adapter; do not add backend networking to simulate a feature.

Journal pages and each SSE JSON payload expose an opaque `generation` for the journal instance. SSE also sends it as the event ID, but an EventSource can retain that ID across reconnects, so clients must read the payload field. An instance can reuse entry IDs after a restart; only combine records or reuse a pagination cursor within the same generation. The SSE ID is not a replay cursor.

`GET /api/devices` may return `router_label` separately from `hostname`. Routes pages and SSE messages may include `client_name` alongside `client` for connections and blocked DNS requests. The name belongs to that event only. Never resolve a missing name from the current IP owner; disk history, exports and support bundles omit it. Ownership follows ARP observations, not the DHCP transaction: a reassignment between polls may not be visible until the next check (normally every 30 seconds). Observations expire after two watchdog intervals.

Routes pages also carry `client_names`: source IP to every name seen in the in-memory journal, newest first, regardless of search, filters or paging. It only labels the device filter; do not use it to fill in rows without a name.

At the eight-stream limit, a new journal stream request returns HTTP 503; an EventSource closed by that response needs a new subscription. Fetch the latest journal page after reconnecting to recover retained records. Healthy streams have no maximum lifetime.

On Linux, the panel uses [`TCP_USER_TIMEOUT`](https://man7.org/linux/man-pages/man7/tcp.7.html) (30 seconds) for HTTP and HTTPS connections, including HTTP/2. An idle journal stream sends a heartbeat every 20 seconds. The TCP timeout applies to data the peer does not acknowledge, not to the age of the stream. If the socket option cannot be set, KeenProxy logs a warning and uses the system TCP timeout. Non-Linux builds use the system timeout.
The Linux panel uses regular TCP, not Multipath TCP, and sets the option on each accepted connection before serving HTTP or negotiating TLS.

## GitHub Pages

The **Documentation** workflow builds and checks both outputs on relevant PRs and pushes. It uploads only `site/`, containing generated documentation and the demo. Internal reports, local memories, application source maps, credentials, and Go runtime state are not part of that directory.

Enable GitHub Pages with **GitHub Actions** as its source. Changes to the docs or demo on `main` are published after the **Documentation** build succeeds. To republish on demand, run **Documentation** on `main` with **Deploy to GitHub Pages** enabled. Pull request runs build a preview artifact. The default site URL is `https://ordo-systems.github.io/keen-proxy/`. A private repository requires a supporting GitHub plan; publishing Pages can make the generated site publicly accessible. Do not change repository visibility merely to enable Pages.

The release workflow and Pages deployment are independent. Follow [CONTRIBUTING](https://github.com/ordo-systems/keen-proxy/blob/main/CONTRIBUTING.md) for versioning and [RELEASING](https://github.com/ordo-systems/keen-proxy/blob/main/RELEASING.md) for binary releases.
