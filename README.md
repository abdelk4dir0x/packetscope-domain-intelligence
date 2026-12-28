# Packet Dossier · Offline Domain Intelligence

Packet Dossier turns one PCAP or PCAPNG file into an **explainable domain dossier**: which hosts
contacted which domains, with what confidence, what happened in order, and which observations support
every claim. It is offline, deterministic, dependency-free, and produces JSON, CSV, HTML, PDF and a
compact shareable summary.

It is **not** a Wireshark replacement. Wireshark is the microscope for raw packets; Packet Dossier is
the report that explains the domain story and cites the evidence.

## Requirements

- **Node.js 20 or newer**
- No packages to install, no database, no network service, no telemetry
- Optional: Chrome or Edge for browser checks; tshark for independent cross-verification

## Quick start

```powershell
# See all commands
node bin/packetscope.js --help
node bin/packetscope.js --version

# Analyse a capture and write an HTML report
node bin/packetscope.js analyze capture.pcap --out report.html

# Start the local browser interface
npm start
# or: node bin/packetscope.js serve --no-open
```

The web server binds only to `127.0.0.1`, opens your browser by default, and serves every asset
locally. Completed analyses are immutable; settings changes apply only to future imports.

## What you get

- **Domain attribution** with four confidence classes: `Direct_Observation`, `Strong_Correlation`,
  `Weak_Correlation`, `Unverified`. PTR evidence is always Weak.
- **Activity storyline** — a per-source-host narrative. Source hosts are shown as IP addresses;
  destinations are DNS names only, or the explicit placeholder `unresolved external destination`.
- **Evidence refs** — packet numbers, byte offsets and timestamps behind mappings, findings and
  storyline events.
- **Deterministic detections** — blocklist, baseline, allowlist, suppressions and configurable
  thresholds. Every output is an indicator for analyst review, never a confirmed verdict.
- **Exports** — full JSON evidence archive, compact JSON summary, CSV, HTML and styled PDF.
- **Privacy controls** — no credential values, addresses, message bodies or file content are kept;
  file payloads are streamed into SHA-256 hashes and discarded.

### Example storyline

```text
10.30.10.31 — Episode 1 — Video streaming and Social media (7 m 9 s)
  14:02:03  Opened YouTube (youtube.com).
  14:02:11  Played media on YouTube (googlevideo.com); 21.0 MB received over 2 m 2 s.
  14:04:30  Switched to another item on YouTube (googlevideo.com); 17.2 MB received.
  14:09:12  Opened Instagram (instagram.com).
  Evidence: packets 12, 45, 91.
```

Message excerpts are off by default. When enabled they are capped at 80 characters and filtered for
credential-like values and IP literals.

## Capabilities

- PCAP and PCAPNG, multiple interfaces, VLAN/SLL/raw IP/loopback, IPv4/IPv6, fragments and TCP
  stream reassembly with overlap policy, eviction and timeout.
- DNS over UDP/TCP, mDNS, LLMNR, CNAME chains, effective TTL, PTR, NXDOMAIN/SERVFAIL, unanswered and
  unsolicited observations.
- TLS ClientHello SNI/ALPN/ECH/JA3/JA4, QUIC v1 and draft-29 Initial decryption, HTTP/1.1, h2c with
  real HPACK, and HTTP/1.1 response codes.
- Optional offline **TLS 1.3 and TLS 1.2 decryption** from a local NSS key log, feeding decrypted
  HTTP/1.1 and HTTP/2 metadata back into the normal parsers. Keys are never exported.
- FTP/SMTP/IRC control-stream metadata with credential/address/body redaction; incremental SHA-256
  file artifacts and an optional file-hash blocklist.
- Canonical domain normalization with original/Unicode preservation and structured errors.
- Local UI: dashboard, packet explorer, domains, hosts, activity storyline, graph, findings,
  investigation, export, settings and glossary.
- Worker-thread background analysis with progress and cancellation.
- `maxCaptureBytes` safety ceiling (default 256 MiB) rejects oversized captures before parsing.

See [`examples/README.md`](examples/README.md) for practical recipes and a settings template.

## CLI

```text
packetscope serve [--port N] [--no-open] [--max-upload-mb N]
packetscope analyze <capture> [--out report.json|csv|html|pdf]
                             [--format json|csv|html|pdf]
                             [--config settings.json]
                             [--key-log keys.txt]
                             [--summary summary.json]
packetscope --help
packetscope --version
```

Without `--out`, the report is written to stdout. `--summary` writes a second, small JSON file with
metrics, findings, storyline events and file hashes — no packet rows or raw evidence refs.

## Configuration

Copy [`examples/settings-template.json`](examples/settings-template.json) and edit it. Common keys:

| Key | Purpose |
|---|---|
| `internalCIDR` | CIDRs used to identify internal hosts |
| `baseline` / `baselineName` | Expected domains that should not be treated as rare |
| `blocklist` / `allowlist` / `suppressions` | IOC domains/IPs, trusted domains and rule suppressions |
| `fileHashBlocklist` | SHA-256 digests of known-bad files |
| `knownDohResolvers` / `knownDohEndpoints` | DoH detection inputs |
| `keyLogFilePath` | Local NSS key log for TLS decryption (optional) |
| `storylineEnabled` / `storylineMessageExcerpts` | Storyline and excerpt policy |
| `storylineIdleGapMs` / `storylineMaxEventsPerHost` | Episode splitting and event cap |
| `maxCaptureBytes` | Safety ceiling for capture size |

Settings only affect analyses started **after** the change.

## Validate

```powershell
node tools/lint.js
node --test
node --import ./tools/offline-guard.js --test
node --test --experimental-test-coverage
node tools/scenarios.js
node tools/fuzz.js
node tools/mutation.js
node tools/benchmark.js
```

Current public results: **259 tests (257 pass, 2 offline-guard tests skipped)**; offline suite
259/259; syntax/lint pass. All tests use deterministic fixtures generated by this repository or
captures built in-test — no private captures or answer keys are required.

## Project layout

| Path | Purpose |
|---|---|
| `src/` | Analysis modules, detection, storyline, view models, exports, background worker |
| `bin/` | `packetscope` CLI entry point |
| `src/ui-client/`, `src/ui-server/` | Local browser interface and assets |
| `test/` | 33 test files: unit, edge, property, scenario, offline and integration tests |
| `fixtures/` | 72 deterministic scenario captures and projections |
| `tools/` | Lint, fuzz, benchmark, mutation, scenario generator and offline guard |
| `specs/` | Requirements, design and task traceability |
| `examples/` | Settings template and usage recipes |
| `.github/` | CI workflow and issue/PR templates |

## Known limitations

- Memory scales roughly 13x with capture size; the **1 GB / 60 s / 500 MB** target is **not met**.
  Packet bytes and evidence are retained for reproducible claims. Use captures in the tens of MB.
- Validation uses synthetic captures and auto-generated expectations; an independent public-corpus
  benchmark is still needed.
- HTTP/3 QPACK, SMB/Kerberos/LDAP content, live capture, SIEM integration and external threat
  intelligence are out of scope.
- TLS decryption needs a matching NSS key log; without it, encrypted streams are reported explicitly
  as unavailable, never guessed.
- The separate Packet Dossier host application is not in this repository; the bundled local UI is
  fully local and dependency-free.

## Documentation

- [`ARCHITECTURE.md`](ARCHITECTURE.md) — components, pipeline and data model
- [`DECISIONS.md`](DECISIONS.md) — scope and interpretation choices
- [`CHANGELOG.md`](CHANGELOG.md) — release history
- [`SECURITY.md`](SECURITY.md) — reporting and offline security posture
- [`CONTRIBUTING.md`](CONTRIBUTING.md) — development rules
- [`specs/`](specs/) — requirements, design and task traceability

## License

MIT — see [`LICENSE`](LICENSE). Adjust the copyright holder if you publish under a different name.
