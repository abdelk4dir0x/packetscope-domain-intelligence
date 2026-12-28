# Architecture

PacketScope Domain Intelligence is an offline, dependency-free ES module that reads PCAP/PCAPNG
captures, reconstructs transport data, extracts domain evidence, assigns explainable confidence,
runs deterministic detections, and exposes view models and export formats for a PacketScope host.
The source of truth for requirements is `specs/requirements.md`; this document describes the
implementation that exists in `src/`.

## Design constraints

- Offline by default. Core analysis performs no outbound I/O and emits no telemetry.
- Evidence-first. Observations and findings carry packet number, byte offset, timestamp, and layer
  offsets where available. Evidence references are validated against the packet store.
- No domain fabrication. Missing SNI, ECH, opaque QUIC, encrypted HTTP/2 or HTTP/3, and truncated
  messages produce explicit `Absent`, `Encrypted`, `Unavailable`, or `Partial` states, never a
  guessed name.
- Source separation. DNS, TLS SNI, HTTP Host, HTTP/2 authority, HTTP/3 authority, PTR, imported
  intelligence, and analyst mappings remain distinct `evidenceSourceType` values.
- Deterministic. No wall-clock time, randomness, or locale-dependent sorting is used during
  analysis. Canonical JSON is key-sorted and array order is defined by stable identifiers.

## Component diagram

```mermaid
flowchart TD
  A[PCAP / PCAPNG file or bytes] --> B[CaptureReader<br/>capture.js]
  B --> C[Link and IP decode<br/>transport.js, ip.js]
  C --> D[IPv4/IPv6 fragment reassembly<br/>reassembly.js]
  D --> E[TCP stream reassembly<br/>reassembly.js]
  D --> F[DNS extractor<br/>dns.js]
  E --> F
  E --> G[TLS ClientHello<br/>tls.js]
  E --> H[HTTP/1.1 and h2c<br/>http.js, hpack.js]
  D --> I[QUIC Initial<br/>quic.js]
  F --> J[Domain normalization<br/>normalize.js]
  G --> J
  H --> J
  I --> J
  E --> T[FTP / SMTP / IRC metadata<br/>ftp.js, smtp.js, irc.js]
  E --> U[File hashes<br/>files.js]
  K0[Optional NSS key log<br/>keylog.js] --> K1[TLS 1.2/1.3 decryption<br/>tls-decrypt.js]
  E --> K1
  K1 --> H
  J --> K[Correlation and flow attribution<br/>correlation.js]
  T --> K
  U --> K
  K --> L[DomainDB<br/>db.js]
  L --> M[Detection rules<br/>detection.js]
  M --> S[Activity storyline<br/>services.js, storyline.js]
  S --> L
  L --> N[Views and explanations + Activity<br/>ui.js]
  L --> O[Exports<br/>export.js]
  L --> P[PacketScope adapter<br/>integration.js]
  Q[Worker-thread background runner<br/>background.js, background-worker.js] -.-> A
```

## Pipeline

`src/pipeline.js` orchestrates the analysis and is the only end-to-end entry point:

1. `readCapture` or `readCaptureBytes` streams the file (PCAP sequentially; PCAPNG block by block),
   decodes each packet against its interface link type, and retains packet number, timestamp,
   captured/original length, byte offset, and raw bytes.
2. Link-layer decode strips Ethernet VLAN tags, Linux cooked capture (SLL/SLL2), raw IP, and null
   loopback framing. `decodeIp` parses IPv4 or IPv6, including IPv6 Hop-by-Hop, Destination Options,
   Routing, and Fragment extension headers.
3. `FragmentReassembler` completes IPv4 and IPv6 fragments using first-fragment-wins overlap policy.
4. `TcpReassembler` orders segments by sequence number, handles wraparound, deduplicates identical
   retransmissions, records conflicting overlaps, supports first-wins and last-wins policies, and
   evicts the least-recently-updated stream at the configured limit.
5. `FlowTracker` creates deterministic directional flows keyed by endpoint pair and connection
   instance. SYN/FIN/RST and idle timeout drive connection instance changes.
6. Extractors run based on ports and payload signatures:
   - `DnsExtractor` parses DNS, mDNS, LLMNR, and length-prefixed TCP DNS streams.
   - `extractTls` scans TLS records and assembles fragmented ClientHello handshakes.
   - `QuicExtractor` decrypts QUIC v1 and draft-29 Initial packets with RFC 9001 key derivation and
     parses the embedded ClientHello.
   - `extractHttpAll` parses HTTP/1.1 request streams and real HPACK h2c HEADERS blocks;
     `extractHttpResponses` parses HTTP/1.1 status lines (401/403 used by brute-force detection) from
     reverse-direction streams; encrypted
     HTTP/2 and HTTP/3 are recorded as partial observations without a host value.
7. `normalizeDomain` canonicalizes every observed name while retaining the exact original string
   and, where applicable, the decoded Unicode form.
8. `DomainDB.insertMapping` stores unique `(canonical domain, IP, evidence source)` mappings and
   `insertFlowAttribution` stores per-flow confidence. `correlate` creates the attribution and audit
   assignment records.
9. `detect` evaluates the configured rules and emits deterministic indicator findings.
10. Cleartext FTP/SMTP/IRC control streams produce bounded metadata observations; file-transfer
    payloads are streamed into incremental SHA-256 artifacts with no content retention.
11. When a key log is configured, TLS 1.2/1.3 records are decrypted in memory and the plaintext is
    re-fed to the HTTP/1.1 and HPACK HTTP/2 parsers. Absent keys yield explicit partial status.
12. `buildStoryline` extracts deterministic per-source-host events from flows, observations and
    findings, groups them into episodes, consolidates repetition, renders a professional narrative,
    and validates that no destination IP enters the storyline.
13. Packet rows are enriched with domain, confidence, evidence type, unknown reason, flow ID, and
    navigation metadata; `DomainDB.canonicalExport()` provides the deterministic comparison form.

## Components

| Component | Module | Responsibility | Key limits |
|---|---|---|---|
| CaptureReader | `src/capture.js` | PCAP/PCAPNG parsing, link types, timestamp resolution, SPB null timestamps, block resynchronization | `maxPacketAlloc`, `maxCaptureBytes` |
| IP decoding | `src/ip.js` | IPv4/IPv6 literals, CIDR containment, extension headers, sort keys | Header and length checks |
| Transport decoding | `src/transport.js` | TCP and UDP headers, flags, payload bounds | Short/truncated headers become errors |
| Reassembly | `src/reassembly.js` | IPv4/IPv6 fragments, TCP streams, overlap policy, timeout, memory, stream count | `maxFragmentBuffer`, `maxStreamBuffer`, `maxConcurrentStreams`, `streamTimeoutMs` |
| Flow tracking | `src/flows.js` | Directional flows, connection instances, byte counts, evidence refs | `streamTimeoutMs` |
| DNS | `src/dns.js` | DNS/mDNS/LLMNR, TCP DNS, CNAME chains, effective TTL, PTR, budgets | `maxDnsObservationsPerSession`, `maxParsingSteps`, 65,535-byte message |
| TLS | `src/tls.js` | ClientHello, SNI, ALPN, ECH, partial handshakes, JA3/JA4 | `maxPacketAlloc`, `MAX_TLS_RECORD` |
| QUIC | `src/quic.js` | QUIC v1/draft-29 Initial decryption and CRYPTO reassembly, unsupported-version records | Length and frame bounds |
| HPACK | `src/hpack.js`, `src/hpack-huffman.js` | RFC 7541 static/dynamic tables, integer/string coding, Huffman decode | `MAX_HTTP_HEADER` |
| HTTP | `src/http.js` | HTTP/1.1 Host/method/path/content type/body size, optional redacted message excerpt, status codes, h2c `:authority`, partial TLS HTTP/2 and HTTP/3 markers | `MAX_HTTP_HEADER`, 80-character excerpt cap |
| Services | `src/services.js` | Curated suffix catalog, eTLD+1 handling, resource-to-service folding, port services, media keys | Domain names only; no IP service identity |
| Storyline | `src/storyline.js` | Deterministic event extraction, episode grouping, aggregation, narrative rendering, no-IP destination validation | `storylineMaxEventsPerHost`, idle gap, excerpt policy |
| Protocol metadata | `src/ftp.js`, `src/smtp.js`, `src/irc.js` | Bounded control-stream commands, reply codes, filenames, envelope domains and message counts | No credentials, addresses or bodies retained |
| File hashes | `src/files.js` | Incremental SHA-256, size/status/filename metadata, blocklist artifacts | `maxFileHashBytes`, `maxFileHashStreams` |
| Key log | `src/keylog.js` | NSS key-log parsing indexed by ClientHello random; secrets held in memory only | Secrets never exported |
| TLS decryption | `src/tls-decrypt.js` | TLS 1.3 GCM and TLS 1.2 GCM/CBC record decryption, explicit failure states | Unsupported suites remain partial |
| Normalization | `src/normalize.js` | Lowercase, trailing-dot removal, IDNA, Punycode/Unicode preservation, errors | 253-byte name, 63-byte label |
| DomainDB | `src/db.js` | Mapping store, indexes, flow attributions, notes/tags, evidence integrity, export/snapshot restore | `maxDomainRecordsPerSession` |
| Correlation | `src/correlation.js` | Four-class confidence, source separation, per-flow attribution, audit assignments | None beyond input size |
| Detection | `src/detection.js` | All R18/R8 rules, indicator-only findings, deterministic sort | Configurable thresholds |
| Views | `src/ui.js` | Dashboard, packet explorer, communication view, investigation page, graph, explanations, glossary, HTML report | Page size and filters |
| Exports | `src/export.js` | JSON, CSV, HTML, styled vector PDF, export-all | Sanitized strings, deterministic ordering |
| Background | `src/background.js`, `src/background-worker.js` | Worker-thread analysis, progress phases, cancellation, structured errors, DB hydration | Worker availability fallback |
| Integration | `src/integration.js` | Central packet/host/flow/finding overlays, search, pivots, evidence resolution | Host application mounts the adapter |

## Data model

All records are plain serializable objects. Constants live in `src/models.js`.

### EvidenceReference

| Field | Meaning |
|---|---|
| `packetNumber` | 1-based packet number from the capture |
| `byteOffset` | Byte offset of the packet record in the capture file |
| `captureTimestamp` | Capture timestamp in microseconds, or `null` for SPB packets |
| `layerOffset` | Offset of the relevant layer within the packet, when known |
| `layerLength` | Length of the relevant layer, when known |

`DomainDB.checkEvidence` rejects any reference whose packet number is absent or whose byte offset or
timestamp differs from the packet store. `integration.resolveEvidence` provides the same check for
central packet models during navigation and export.

### Domain name record

`{ canonical, original, unicodeForm }`

- `canonical` is lowercase ASCII/IDNA form with the trailing dot removed.
- `original` is the exact observed string and is never discarded.
- `unicodeForm` is the decoded display form when the input or canonical form contains Punycode, or
  the observed Unicode form for an IDN; otherwise `null`.

Invalid names return `{ error: { type: 'NormalizationError', original, reason } }` and are never
stored as canonical domains.

### DomainMappingRecord

Uniqueness key: `(canonicalDomain, ipAddress, evidenceSourceType)`.

Fields: `id`, `domain`, `ipAddress`, `evidenceSourceType`, `observationsUsed`, `internalHosts`,
`ttl`, `effectiveTtl`, `observationWindowStart`, `observationWindowEnd`, `firstSeen`, `lastSeen`,
`evidenceRefs`, `investigationRef`, `isUserCreated`, `notes`, `tags`.

Mapping records intentionally do not carry one confidence class. Confidence is per flow. Exports
derive `confidenceClasses` from the matching `FlowAttribution` records.

### FlowAttribution

Uniqueness tuple: `(domain, IP, evidenceSource, internalHost, flowId)`.

Fields include `id`, `domain`, `ipAddress`, `evidenceSourceType`, `internalHost`, `flowId`,
`confidenceClass`, `confidenceExplanation`, `observationsUsed`, `ttlWindowValid`,
`directHostEvidence`, `evidenceRefs`, `unknownReason`, and `timestamp` where available. An
`Assignment` audit record stores the chosen class, evidence IDs, TTL validity, direct-evidence flag,
and explanation for each attribution.

### Observations

- `DnsObservation`: `id`, `sourceType` (`DNS`, `mDNS`, `LLMNR`), client/server IP, transaction ID,
  query name/type, question list, response code, query/response timestamps, answer/authority/
  additional records, CNAME chain, unanswered/unsolicited flags, raw wire/query/response bytes,
  `queryEvidence`, `responseEvidence`.
- `TlsObservation`: `id`, endpoints, `connectionInstance`, SNI state (`Present`, `Absent`,
  `Encrypted`, `Unavailable`), TLS version, ALPN, ciphers, extensions, JA3 string/hash, JA4 hash,
  capture timestamp, evidence, `parseStatus` (`Complete` or `Partial` with reason). QUIC
  observations add `quicVersion`.
- `HttpObservation`: `id`, version (`HTTP11`, `HTTP2`, `HTTP3`), endpoints, host value, method,
  path, headers, evidence type label, evidence, `parseStatus`.
- `PacketRow`: packet metadata plus IP/transport fields, protocol, length, hostnames, domain,
  confidence, evidence type, unknown reason, internal host, flow ID, fragment/truncation flags, and
  parse error.
- `Flow`: endpoints, protocol, internal host, connection instance, first/last timestamps, packet
  count, byte counts, SYN/preexisting state, packet numbers, and evidence references.
- `Finding`: `id`, `ruleId`, label, severity, description, significance, next steps, affected
  domains/IPs/hosts, evidence refs, `isIndicatorOnly: true`, and timestamp.
- `Note` and `Tag`: stable IDs, target (`domain:`, `ip:`, `host:`, `finding:`), text/value, and
  timestamps where applicable.

## Confidence model

`correlate(flows, { dns, tls, http, dnsMappings, ptrMappings })` processes one flow at a time and
evaluates direct evidence before DNS evidence.

1. **Direct_Observation** — TLS SNI (`sni.kind === 'Present'`) or HTTP Host/authority extracted from
   the identical 5-tuple and connection instance. This includes HTTP/1.1 Host and h2c `:authority`;
   ECH (`Encrypted`) and missing SNI never create direct evidence. A TLS SNI and an HTTP Host that
   differ on one flow produce two direct attributions, not a merged claim.
2. **Strong_Correlation** — a DNS A/AAAA mapping exists for the flow destination; the DNS query came
   from the same internal host that initiated the connection; and the flow timestamp is inside the
   inclusive effective-TTL observation window (`windowStart <= t <= windowStart + effectiveTtl`).
   No additional corroboration is required.
3. **Weak_Correlation** — DNS evidence exists but the same-host condition or the valid TTL window is
   absent. PTR is always Weak, even when host and TTL conditions appear to hold.
4. **Unverified** — no usable direct or DNS evidence. The attribution records an `unknownReason` of
   `no DNS observed`, `encrypted DNS`, `no SNI`, `missing packets`, `shared IP`, or
   `insufficient evidence`.

Candidates are merged only within the same `(domain, source)` pair. DNS, TLS, HTTP, and PTR are
never combined into one claim. Shared IPs can yield multiple strong candidates, but they are never
collapsed into one.

## Detection rules

All findings are indicator-only and deterministic. Configuration comes from `makeConfig`.

| Rule ID | Trigger summary | Key parameters | Negative controls |
|---|---|---|---|
| `dot-likely` | Connection to TCP/UDP port 853 | None | Non-853 ports |
| `doh-likely` | Destination is a configured DoH resolver IP, or flow SNI/Host matches a configured DoH endpoint | `knownDohResolvers`, `knownDohEndpoints` | Empty lists |
| `no-preceding-dns` | Non-internal destination lacks an earlier A/AAAA answer | Full capture window | Prior answer, internal CIDR, mid-session capture, preexisting SYN-ACK, DNS resolver ports |
| `dga-like-domain` | Unresolved DNS names and mappings matching structural indicators; baseline sites and their subdomains, service labels, and length-only matches are excluded | `dgaLength`, `dgaNgramThreshold`, `dgaConsonantVowelRatio`, `dgaDistinctRatio`, `dgaNumericRatio`, `dgaMinimumIndicators`, `dgaUnresolvedMinimumIndicators`, `dgaUnresolvedMinimumLength`, `baseline` | Allowlist, popular/baseline, hash-address allowlist, very short labels, service records |
| `dga-like-domain-resolved-contacted` | Structurally unusual name that resolved and received a connection from the querying host | Same DGA thresholds | Allowlist, no connection to returned address |
| `dns-tunneling-indicator` | At least 2 of long name, >distinct-subdomain threshold, TXT/NULL queries, plus minimum query count | `tunnelNameLength`, `tunnelDistinctSubdomains`, `tunnelMinimumQueries`, `tunnelWindowUs` | DKIM/SPF, ACME, allowlist, too few queries |
| `rare-first-seen-domain` | Domain absent from baseline, or observed once with no baseline; names already covered by DGA/tunnel findings are omitted | `baseline`, `baselineName` | Repeated domain with no baseline, DGA/tunnel coverage |
| `sni-dns-ip-mismatch` | SNI has DNS answers for the same client but none equals the destination IP | None | No DNS answers, matching IP, other client |
| `sni-http-host-mismatch` | SNI and HTTP Host/authority differ on the same connection instance | None | Equal names, different flow |
| `punycode-idn-lookalike` | Punycode/IDN lookalike or edit-distance match to a configured target; evidence includes DNS query, response and TLS flow | `lookalikeTargets`, `lookalikeMaxDistance` | Allowlist, exact target, non-resembling labels |
| `excessive-nxdomain-rate` | NXDOMAIN count reaches threshold inside the configured sliding window | `nxdomainThreshold`, `nxdomainWindowUs` | Below threshold |
| `beaconing-indicator` | Grouped by host, destination IP, port and SNI/Host; minimum observations, median-interval regularity share, CV ceiling, and minimum span. Medium alone, High with another host indicator or IOC match; baseline/allowlisted maintenance endpoints and configured resolvers are suppressed | `beaconMinimum`, `beaconCv`, `beaconRegularity`, `beaconTolerance`, `beaconSpanUs`, `baseline`, `allowlist` | Few observations, short span, irregular gaps, high CV, expected maintenance endpoints |
| `encrypted-client-hello-used` | TLS ClientHello carries the ECH extension (SNI kind `Encrypted`) | None | Plain SNI |
| `possible-doh-sni` | SNI/Host token contains `doh` or `dns` | None | Other names |
| `interactive-remote-session` | Chatty TCP-like session on an explicitly suspicious port (4444, 3333, 6667, 2222, 8443) | `packetCount`, protocol-aware port classification | Known service ports (SMB/RPC/LDAP/RDP/NTP/mDNS), UDP flows, ephemeral ports, few packets |
| `lateral-movement-indicator` | Internal host opens established sessions on SMB/RDP/RPC/LDAP to at least five distinct internal hosts | `internalCIDR`, `packetCount` | One-packet scans, ordinary single-server access, external destinations |
| `brute-force-login-indicator` | Many POSTs to a login/admin path from one source | 50-attempt threshold | Normal interactive logins |
| `web-attack-probe-indicator` | Request paths match traversal, sensitive-path, SQLi, or script-injection patterns | Pattern set | Authorized scanners |
| `network-scan-indicator` | Many small internal flows to distinct hosts and ports | 50 hosts, 3 ports | Management tools, ordinary chatter |
| `llmnr-poisoning-indicator` | One LLMNR name receives answers for multiple addresses | Answer diversity | Legitimate multi-homed responders |
| `fast-flux-indicator` | One name resolves to many addresses with short TTLs | 5 IPs, 60 s TTL | Legitimate load balancing |
| `cleartext-credentials-indicator` | HTTP Basic auth or login POST in cleartext (values are not stored) | Header names/method/path | HTTPS, anonymous endpoints |
| `large-upload-indicator` | Large outbound flow to a domain absent from baseline/allowlist | 1 MB threshold | Baseline cloud storage |
| `icmp-tunnel-indicator` | Many oversized ICMP packets between one host pair | 512-byte length, 20 packets | Diagnostic ping payloads |
| `blocklist-match` | Observed domain or IP matches a configured blocklist entry/wildcard | `blocklist` | Empty list |

Findings are sorted by rule ID and stable identifiers. `isIndicatorOnly` is always true; the label
"Indicator for analyst review" is preserved in JSON export.

## Views and integration

`src/ui.js` returns plain view models; it does not mount a browser UI.

- `dashboard(db, packets, range)` filters packets, DNS, flows, attributions, and findings by the
  selected time range, and returns capture summary, top domains/hosts/IPs, new/rare domains, DNS
  health, unknown-connection reasons, encrypted-DNS notice, findings by severity, protocol stats,
  and navigation descriptors.
- `packetExplorer(packets, options)` supports `ip`, `domain`, and `combined` display modes, all
  required filters, column sorting, free-text search, and pagination.
- `communicationIntelligence(db, packets)` summarizes each internal host with domains, direction,
  protocols, ports, packet/byte counts, and first/last timestamps.
- `investigationPage(db, domain)` returns mappings, per-flow confidence rows, IPs, hosts, DNS/TLS/
  HTTP observations, findings, timeline, byte/packet totals, notes/tags, user-created mappings, and
  navigation descriptors for pivots and note/tag operations.
- `graph(db, options)` returns host/domain/IP nodes and evidence-labeled edges. DNS-derived edges
  require Strong_Correlation, a valid TTL window, and a non-shared IP; direct edges are tied to the
  identical flow. Domain expansion adds association-only edges without confidence claims.
- `explanation(attribution)` and `findingExplanation(finding)` produce plain-English text using only
  stored fields. `glossary`/`tooltips()` define SNI, CNAME, TTL, PTR, ECH, DoH, ALPN, mDNS, LLMNR,
  DGA, JA3/JA4, QUIC, and `Domain unknown`.

`src/integration.js` overlays `domainIntelligence` fields onto central packet, host, flow, and
finding models, exposes `searchModels` for cross-model search, returns navigation descriptors for
domain/host/IP/flow/packet/finding pivots, resolves evidence references, and aliases
`investigateDomain` to the investigation view.

The host application source is not present in this repository, so click handlers and visual
rendering are represented by the returned navigation descriptors and cannot be mounted or
end-to-end verified here. See `README.md` for the honest status of those clauses.

## Background processing

`analyzeInBackground(input, options)` validates the input, creates a worker, emits progress events
through `onProgress`, records view history, supports `AbortSignal` cancellation with a stable
`AbortError`, and resolves with a hydrated `DomainDB` plus capture, errors, flows, and findings.
The worker runs `analyze`/`analyzeBytes`; `fromSnapshot` restores packet rows, name resolution, and
buffers. Progress phases are `packets`, `extract`, `correlate`, `detect`, and `complete`;
`progressIndicator` maps them to deterministic labels and percentages. When a worker cannot be
created, the caller receives a structured error rather than an unhandled exception.

## Security and bounds

- PCAP/PCAPNG files are opened read-only. No source bytes are mutated.
- Capture parsing bounds packet allocation (`maxPacketAlloc`) and reports `OversizedField` instead of
  allocating attacker-controlled lengths.
- DNS stops on compression pointer loops, pointer-hop limits, step budgets, record-count budgets,
  oversized messages, observation caps, and malformed names; errors are structured and processing
  continues.
- TLS rejects oversized records and handshake lengths. QUIC validates version, lengths, CRYPTO
  ranges, and frame bounds. HPACK enforces header and output limits.
- TCP reassembly bounds per-stream buffering, concurrent streams, and timeout; eviction and overlap
  events are recorded.
- String output for HTML uses `escapeHtml`; CSV uses `csvCell` with formula-injection
  neutralization; PDF text is sanitized to printable ASCII.
- `tools/offline-guard.js` blocks outbound network primitives for the offline test command.

## Determinism

Stable IDs are derived from capture/observation order and deterministic keys. Detection sorts inputs
and outputs. Canonical JSON keys are sorted recursively and non-finite numbers become `null`.
`test/pipeline.test.js` analyzes five synthetic captures twice and compares canonical exports;
Property 6 adds 100 repeated comparisons. No `Date`, `Math.random`, or `performance` call exists in
`src/`.

## Known boundaries

- Online PTR lookup (R7.2) is not offered. PTR records observed in the capture are parsed; the
  optional injected `ptrMappings` path is for analyst/imported data.
- DHCP hostname association (R27.2, optional MAY) is not implemented.
- IPv6 privacy-address ambiguity (R27.3) and NAT annotation (R27.4) are not implemented.
- TLS key-log import and HTTP/2-over-TLS or HTTP/3 QPACK decryption are not implemented. Those
  streams are retained as partial observations with explicit reasons.
- IDNA uses the Node.js WHATWG URL implementation (UTS #46 processing), not an independently
  certified RFC 5891 implementation. Invalid inputs return structured errors; the original string is
  preserved.
- The DomainDB index covers IP and domain lookups. Confidence-class and time-range queries are
  filtered scans over the in-memory collections.
- Capture bytes are read sequentially, but the packet session retains packet bytes for evidence
  resolution, so memory grows roughly 13x with capture size. A 1 GB capture therefore projects to
  roughly 13-14 GB, and the 1 GB / 60 s / 500 MB design target is **not met**. `src/limits.js`
  enforces a configurable `maxCaptureBytes` safety ceiling (default 256 MiB) and rejects oversized
  inputs with `CAPTURE_TOO_LARGE` before parsing.
- The PDF export is a deterministic PDF 1.4 writer with vector styling: navy header band, teal
  accent, severity-coloured finding cards, alternating table rows, page numbers, Helvetica
  regular/bold fonts, and sanitized printable-ASCII text. No external library or compression.
- PacketScope host UI mounting and visual click/time-filter behavior are outside this repository.
