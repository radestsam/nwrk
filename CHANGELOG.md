# Changelog

All notable changes to this project are listed here. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project uses [Semantic Versioning](https://semver.org/).

Every release has a hand-written entry. The release workflow publishes the matching section as the GitHub release notes.

## [Unreleased]

## [0.7.0] - 2026-12-15

Leak tests. `nw security leak` shows what your network exposes when you use a VPN or proxy.

### Added

- `nw security leak [ip|dns|webrtc]`. The `ip` test shows your public address for IPv4 and IPv6, with the network and country, and the interface that carries the traffic. The `dns` test shows which DNS servers reach an authoritative server. The `webrtc` test opens a local page in your browser and reports the addresses that WebRTC exposes. With no argument, nw runs `ip` and `dns`.
- Findings for a likely tunnel, a difference between two results, or an address outside `--expect-egress`. Each finding lists when it can be wrong. See `docs/leak-tests.md` and `docs/findings.md`.
- `--expect-egress` (`ip:`, `asn:` or `country:`, any match passes; it checks the egress address only), `--dns-provider ipleak|bashws`, `--stun google|cloudflare`, `--no-open` and `--dry-run`.
- The config key `leak.provider` and the variable `NW_LEAK_PROVIDER`.
- The JSON schema `schema/leak.v1.json` for the leak report.
- Docker make targets `docker-test`, `docker-lint` and `docker-build`.

### Changed

- The leak tests contact third-party services (`ifconfig.co`, `ipleak.net` or `bash.ws`, and a STUN server). nw prints the hosts on standard error before the first request, and `--dry-run` contacts nothing. Results stay on this machine.
- `nw security leak` text output uses plain words and puts the answer first. Rule codes are shown only in `--quiet` output and in the JSON report.
- `install.sh` and the install guide explain how to add the install directory to `PATH`.
- Go 1.26.12 and `golang.org/x/net` 0.64.0 fix known vulnerabilities.

### Fixed

- A failed provider name lookup is reported as unreachable, not as "not routable".
- `EGRESS_OUTSIDE_TUNNEL` does not run when the interface of one address type is unknown.
- A test that could not run is named in the result line of `nw security leak`.
- Windows tunnel detection matches whole words in interface names and ignores IPv6 transition adapters.
- A repeated WebRTC address gives one finding.
- A Windows race in the raw test server.

### Known limits

- The DNS test uses the Go resolver. On macOS and Linux it reads `/etc/resolv.conf`, so it can differ from the resolver your apps use, for example with a VPN client that sets DNS through the system configuration. Then the result is "no resolver seen".
- The WebRTC page has not been tested in every browser.

## [0.7.0-rc.1] - 2026-12-12

Pre-release. Leak tests, ready to try. The WebRTC page has not been tested in every browser yet.

### Added

- `nw security leak [ip|dns]`, which shows the public address for IPv4 and IPv6 and the DNS resolvers that the network exposes, and gives a warning or error finding for a likely tunnel, a difference between two results, or an address outside `--expect-egress`. `--expect-egress` checks the egress address only. It contacts `ifconfig.co` and `ipleak.net` (or `bash.ws`), prints the hosts on standard error first, and keeps results on this machine. `--dry-run` contacts nothing.
- `nw security leak webrtc`, which opens a local page in your browser and reports the WebRTC candidates it exposes, with `--stun` and `--no-open`.
- The config key `leak.provider` and the variable `NW_LEAK_PROVIDER`.
- The JSON schema `schema/leak.v1.json` for the leak report.
- Docker make targets `docker-test`, `docker-lint` and `docker-build`.

### Changed

- `install.sh` and the install guide explain how to add the install directory to `PATH`.

## [0.6.0] - 2026-11-24

The project moved to a new GitHub account. The repository is now `github.com/radestsam/nwrk`.

### Changed

- The Go module path is now `github.com/radestsam/nwrk`. Install with `go install github.com/radestsam/nwrk/cmd/nw@latest`. The old path works only for versions up to 0.5.0.
- Release downloads, the install scripts, the Homebrew tap and signature checks use the new repository. Releases up to 0.5.0 are signed with the old repository identity.
- The timeline contract accepts a date parameter.

### Fixed

- The website favicon shows the letter W.

## [0.5.0] - 2026-11-22

Community measurements. `nw community` shares anonymous reachability results with NWRK Status, only after you agree.

### Added

- `nw community info`, which shows what is measured, sent and stored and sends nothing.
- `nw community contribute`, which measures a fixed list of public services, shows the exact result, and uploads it only if you agree at two prompts. `--dry-run` never contacts the server, and `--payload-file` saves the exact message.
- The public contract for contributions in `contracts/`: message schema, measurement profiles, API, aggregation rules and test fixtures.
- A community page in the docs, and a contribution section in the privacy page.
- A status link in the website header and footer, and a community section on the home page.

### Changed

- The copy button on code blocks stays in place when the block scrolls sideways.
- The website no longer says that nothing is ever uploaded. It says nothing is uploaded unless you choose to share.

## [0.4.0] - 2026-11-18

Developer reachability. The question this release answers: is it a server-side restriction or network interference?

### Added

- `nw reach`, with the built-in `dev` endpoint preset (GitHub, the Go module proxy, npm, PyPI, Docker Hub, crates.io, apt mirrors and Homebrew).
- A classifier that separates a server-side restriction (HTTP 403 or 451) from network interference (resets, timeouts, failed handshakes, private answers for public names).
- An HTTP/3 probe over QUIC, and a separate request per IP family, with findings for the differences.
- Region presets `ru`, `tr` and `cn`.
- User-defined endpoint presets in the config file, in the same format as the built-in preset.

### Changed

- Redesigned the website with a terminal look and clearer homepage copy.

## [0.3.0] - 2026-11-17

### Added

- DNS over TLS and DNS over HTTPS resolvers, and the DNS probes that use them.
- Interference and security rules for the diagnostic engine.
- `nw security` and `nw path`.
- Documentation for interference, path probes and the new commands.

## [0.2.0] - 2026-11-17

### Added

- Platform inspection: interfaces, routes, DNS configuration and proxies.
- Region presets, a config file and layered settings.
- Local checks, `doctor` rules and a layered verdict.
- `nw doctor`, `nw network` and `nw config`.
- Documentation for regions, platform support and privacy.

## [0.1.0] - 2026-11-17

### Added

- Diagnostic rule engine and the first rules.
- `nw diagnose`, with profiles and dependency-aware ordering of measurements.
- Documentation for diagnostics, and issue templates.

### Changed

- The report schema now carries findings and summaries.

## [0.0.2] - 2026-11-17

### Added

- Domain model and report schema version 1, published as a JSON Schema.
- Input parsers for hosts, ports and URLs. They convert international domain names to punycode.
- DNS, TCP, TLS and HTTP measurements, tested against local fixtures.
- `nw test` commands with human and JSON reports.
- Documentation for the measurements and the report schema.
- A short fuzz run in CI for the input parsers.

## [0.0.1] - 2026-11-17

First release. It proves the delivery pipeline. The `nw` command does almost nothing yet.

### Added

- `nw` command-line skeleton with `version` and `completion` commands.
- Global flags `--output`, `--no-color`, `--verbose`, `--quiet` and `--timeout`.
- Exit codes `0`, `1`, `2` and `130`. Ctrl+C cancels running work.
- GitHub Actions CI on Linux, macOS and Windows.
- GoReleaser configuration with SHA-256 checksums and keyless cosign signatures.
- Install scripts for POSIX shell and PowerShell.
- Project specification, roadmap and principles under the MIT license.
- Hugo website for nwrk.ir, deployed with GitHub Pages.
