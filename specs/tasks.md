# Implementation Plan: PacketScope Domain Intelligence & IP-to-Domain Correlation Engine

## Overview

This plan implements the Domain Intelligence module in eight sequential phases, each building on the last. Phase 1 lays the foundation (data models, test infrastructure, synthetic PCAP generator). Phases 2–5 build the analysis pipeline (ingestion, reassembly, extraction, normalization, correlation, detection). Phase 6 builds the UI layer. Phase 7 hardens the system against adversarial input and validates performance. Phase 8 produces final documentation and the traceability report.

Each phase depends on all prior phases completing successfully. Test sub-tasks are siblings of implementation sub-tasks to catch regressions early.

---

## Tasks

- [ ] 1. Phase 1 — Foundation: Data Models, Test Infrastructure, and Synthetic PCAP Generator
  - [ ] 1.1 Define core data model types
    - Define `RawPacket`, `EvidenceReference`, `DomainString`, and `DnsRR` structs/types as specified in the design data-models section
    - Define `DnsObservation` with `queryTimestamp: Option<Timestamp>`, `queryEvidence: Option<EvidenceReference>`, `responseEvidence: Option<EvidenceReference>` (separate refs for query and response packets; nullable for unsolicited/unanswered)
    - Define `TlsObservation`, `HttpObservation` with all fields including `parseStatus` and `Vec<EvidenceReference>`
    - Define `DomainMappingRecord` with uniqueness key `(canonicalDomain, ipAddress, evidenceSourceType)`; no single `ConfidenceClass` field on this record
    - Define `FlowAttribution` with fields: `id`, `domain`, `ipAddress`, `evidenceSourceType`, `internalHost`, `flowId`, `confidenceClass`, `confidenceExplanation`, `observationsUsed`, `ttlWindowValid`, `directHostEvidence`, `evidenceRefs`
    - Define `ConfidenceAssignment` referencing `FlowAttributionId` (not `MappingId`)
    - Define `ConfidenceClass` enum (`Direct_Observation`, `Strong_Correlation`, `Weak_Correlation`, `Unverified`)
    - Define `Finding`, `AnalystNote`, `Tag`, `ObservationId`, `MappingId`, `FlowAttributionId`, `FindingId` identifier types
    - Define `ParseError` enum with `BudgetExceeded { component, stepsOrBytesUsed, limit }` variant (not `CpuTimeLimitExceeded`)
    - Define `ReassemblyEvent` with `OverlapDetected { streamId, seqRange, policy: OverlapPolicy }` where `OverlapPolicy` is `FirstWins | LastWins`
    - Define `EvidenceSourceType`, `DnsSourceType`, `HttpVersion`, `HttpEvidenceType`, `SniValue`, `ParseStatus`, `OverlapPolicy` enums
    - Define `TestScenario` and expected-results schema (`ExpectedDnsObservation`, `ExpectedTlsObservation`, `ExpectedHttpObservation`, `ExpectedDomainMapping`, `ExpectedFinding`)
    - _Requirements: R1, R4, R4.4a, R4.4b, R5, R6, R10, R11, R11A, R21, R25, R26.3_

  - [ ]* 1.2 Write unit tests for data model construction and serialization
    - Test that all required fields are present on each type
    - Test JSON serialization round-trip for `DomainMappingRecord`, `Finding`, `EvidenceReference`
    - _Requirements: R10.1, R20.3_

  - [ ] 1.3 Set up test harness and fixture loader
    - Create a test harness that reads a `.pcap`/`.pcapng` file and a companion `.expected.json` file and diffs actual pipeline output against expected output
    - Implement expected-results schema validation (fail fast if expected JSON is malformed)
    - Implement structured diff reporting: list each missing field, extra field, and mismatched value with the scenario ID and field path
    - Implement canonical JSON export function for determinism checks (used in R28.7)
    - _Requirements: R22.1, R28.1_

  - [ ] 1.4 Configure property-based testing framework
    - Install and configure the property-based testing library (e.g., `proptest` / `hypothesis` / `fast-check`) for the target language
    - Confirm minimum 100 iterations per property
    - Write a trivial sanity property to verify the framework is wired correctly
    - _Requirements: R21.7, R22.1_

  - [ ] 1.5 Define Internal_Host resolution configuration
    - Define `internalCIDR` configuration type: list of IPv4/IPv6 CIDR ranges
    - Implement `isInternalHost(ip, config)` predicate: returns true if IP falls within any configured CIDR range
    - Define `HostClassification` enum: `Internal | External | UnknownClassification`
    - Implement "unknown classification" fallback when no CIDR is configured; emit Dashboard notice
    - _Requirements: R27.1, R27.5_

  - [ ] 1.6 Build synthetic PCAP generator — core packet writer
    - Implement PCAP global header writer (magic number, byte-order, link type, snaplen)
    - Implement PCAPNG Section Header Block and Interface Description Block writer
    - Implement per-packet record writer for both formats
    - Implement Ethernet/SLL/RawIP frame construction helpers
    - Implement IPv4 and IPv6 header construction with configurable fields (TTL, fragmentation, protocol)
    - Implement UDP and TCP segment construction (sequence numbers, ports, flags)
    - _Requirements: R1, R2, R3_

  - [ ] 1.7 Build synthetic PCAP generator — protocol payload builders
    - Implement DNS message builder: query, response, A/AAAA/CNAME/MX records, NXDOMAIN/SERVFAIL response codes, compression pointers
    - Implement TLS ClientHello builder: SNI present/absent/ECH, ALPN, cipher suites (sufficient for JA3/JA4 input)
    - Implement HTTP/1.1 request builder: method, path, Host header
    - Implement HTTP/2 HEADERS frame builder with HPACK-encoded `:authority` pseudo-header
    - Implement VLAN 802.1Q tag insertion helper
    - Implement IP fragmentation helper (splits any payload across MF-flagged IPv4/IPv6 fragments)
    - Implement TCP segmentation helper (splits any application payload across multiple segments, out-of-order option)
    - _Requirements: R1, R2, R3, R4, R5, R6_

  - [ ] 1.8 Build synthetic PCAP generator — scenario runner and full scenario catalog
    - Implement `TestScenario` → PCAP/PCAPNG file pipeline driven by declarative scenario definitions
    - Implement the full scenario catalog covering ALL of the following (at least 70 scenarios total to provide margin above the R28.1 minimum of 60):
      **F1 DNS (12):** A/AAAA/CNAME chain, NXDOMAIN, SERVFAIL, unanswered, unsolicited, mDNS, LLMNR, compression-loop, truncated message, multi-segment TCP DNS, TTL boundary, effectiveTTL across CNAME chain
      **F2 TCP/IP (7):** IPv4 fragments, IPv6 fragments, out-of-order segments, retransmission, overlapping segments, stream timeout, concurrent stream limit
      **F3 TLS/QUIC/HTTP (9):** SNI present, SNI absent, ECH, multi-segment ClientHello, JA3/JA4 known value, QUIC SNI extraction, HTTP/1.1 Host, HTTP/2 h2c :authority, partial TLS handshake
      **F4 Correlation (12):** Direct_Observation (TLS SNI), Direct_Observation (HTTP Host), Strong_Correlation, Weak_Correlation (host mismatch), Weak_Correlation (TTL expired), Unverified, PTR-only evidence, CDN/shared hosting (many domains → one IP, no wrong attribution), conflicting hostnames same flow, IPv4/IPv6 dual-stack (A+AAAA resolved, connection on one), two internal hosts resolving same domain to different IPs, capture-started-mid-stream
      **F5 Detection (12):** DGA positive, DGA negative (allowlisted CDN), DNS tunneling positive, DNS tunneling negative (DKIM TXT), beaconing positive, beaconing negative (below minimum), excessive NXDOMAIN positive, excessive NXDOMAIN negative (below threshold), no-preceding-DNS positive, no-preceding-DNS negative (prior DNS present), DoT likely, DoH likely
      **F6 Robustness (5):** truncated PCAP, corrupted PCAPNG EPB, zero-byte file, oversized length field, DNS compression pointer loop
      **F7 Application (9):** Dashboard widget values, Packet Explorer filter, three-click journey, analyst note persistence, export JSON schema, export CSV rows, Network Graph no-false-edge, Explanation Layer sentence, encrypted DNS indicator
      **Additional (4+):** SNI vs HTTP Host mismatch, Punycode lookalike, blocklist match, h2c :authority available / TLS :authority not available
    - Write companion `.expected.json` files for each scenario; derive expected values from scenario design, not from program output
    - Verify generator round-trips: generate, read back, assert packet count and structure match
    - _Requirements: R22.1, R28.1_

  - [ ]* 1.9 Write property test for PCAP generator idempotence
    - **Property: for any scenario S, generating its PCAP file twice produces byte-identical output**
    - **Validates: Requirements R22.1**

- [ ] 2. Phase 2 — Capture Ingestion, IP/TCP Reassembly, and DNS Extraction
  - [ ] 2.1 Implement CaptureReader — PCAP format support
    - Read PCAP global header; detect byte order from magic number; validate version fields
    - Stream packets one at a time; populate `RawPacket` fields: `packetNumber` (1-based, monotonically increasing), `captureTimestamp` (from file), `interfaceIndex`, `linkType`, `originalLength`, `capturedLength`, `bytes`
    - On truncated file (partial packet record): emit `ParseError { Truncated, byteOffset }` and stop cleanly
    - _Requirements: R1.1, R1.6, R1.7_

  - [ ] 2.2 Implement CaptureReader — PCAPNG format support
    - Parse Section Header Block (byte-order magic, version, section length)
    - Parse Interface Description Block: record `linkType` per interface index; maintain per-interface link-type table; read `if_tsresol` option and store per-interface timestamp resolution (default microseconds when absent)
    - Parse Enhanced Packet Block: apply per-interface timestamp resolution when converting raw timestamp to canonical `Timestamp`
    - Parse Simple Packet Block (SPB): emit `RawPacket` with `captureTimestamp: null` (SPB has no timestamp field); assign packet number and byte offset normally; DO NOT fabricate a timestamp
    - Parse Name Resolution Block (NRB) records for in-capture PTR enrichment (store but do not auto-apply)
    - On unrecognized block type: emit `ParseError { UnrecognizedBlockType, blockType, byteOffset }`, scan forward to next valid block magic, continue
    - On corrupted block (bad length field or truncated content): emit `ParseError { Malformed, byteOffset }`, scan forward, continue
    - On zero-byte or empty file: emit `ParseError { Truncated }` immediately
    - _Requirements: R1.2, R1.3, R1.5, R1.7, R1.7a, R1.7b_

  - [ ] 2.3 Implement CaptureReader — VLAN 802.1Q stripping and link-layer decoding
    - For Ethernet frames: detect EtherType `0x8100` (VLAN) and `0x88A8` (QinQ); strip tag(s) and re-expose inner EtherType
    - Dispatch decoded payloads to IPv4, IPv6, or non-IP path
    - Implement SLL (Linux cooked capture) link-layer decoder
    - Implement raw IP link-layer decoder
    - _Requirements: R1.3, R1.4_

  - [ ] 2.4 Write property test for CaptureReader robustness (Property 1 — Parser Robustness)
    - **Property 1: for any byte sequence passed to `CaptureReader`, it produces a valid structured output or a structured error, never an unhandled exception or hang**
    - Feed random byte sequences of lengths 0, 1, 4, 8, and random [0–65535] through `CaptureReader`
    - Assert: no unhandled exception; return is either a stream of `RawPacket` or `ParseError` values
    - **Validates: Requirements R21.7**

  - [ ] 2.5 Implement IP Fragmentation Reassembler — IPv4
    - Buffer fragments keyed on `(src_ip, dst_ip, protocol, identification)`
    - Detect fragment boundaries via `MF` flag and `Fragment Offset` field
    - Apply first-fragment-wins on overlapping byte ranges; record `OverlapEvent` with `seqRange` when overlapping content differs
    - Deliver complete datagram when all fragments received (offset 0 through final fragment)
    - Discard on timeout (configurable `streamTimeout`); emit `ReassemblyEvent::Incomplete { reason: "timeout" }`
    - Discard on memory limit exceeded; emit `ReassemblyEvent::Incomplete { reason: "memory limit exceeded" }`
    - _Requirements: R2.1, R2.4, R2.5_

  - [ ] 2.6 Implement IP Fragmentation Reassembler — IPv6 and extension headers
    - Detect Fragment extension header (next header = 44); apply same reassembly logic as IPv4
    - Parse and skip Hop-by-Hop Options (0), Destination Options (60), and Routing (43) extension headers to reach upper-layer payload
    - _Requirements: R2.2, R2.3_

  - [ ] 2.7 Implement TCP Stream Reassembler — core reassembly
    - Key streams on `(srcIp, srcPort, dstIp, dstPort, connectionInstance)`; increment `connectionInstance` on each new SYN observed on same 4-tuple after FIN or RST to handle port reuse
    - Buffer out-of-order segments in a gap-tracking structure using modular 32-bit sequence arithmetic (RFC 1323) to handle wraparound near 0xFFFFFFFF; deliver contiguous data to extractors as gaps are filled
    - Deduplicate retransmissions (identical sequence range, identical content): retain first-seen
    - Apply configurable overlap policy (`first-segment-wins` default, `last-segment-wins` alternative) on overlapping sequence ranges with differing content; record `OverlapEvent { streamId, seqRange, activePolicy: OverlapPolicy, droppedBytes }`
    - _Requirements: R3.1, R3.2, R3.3, R3.8, R3.9, R3.10_

  - [ ] 2.8 Implement TCP Stream Reassembler — limits and deterministic eviction
    - Enforce configurable `maxConcurrentStreams`; when limit reached, evict the stream with the oldest `lastActivityTimestamp` (least-recently-updated — deterministic: same input always evicts same stream); record `IncompleteReassembly { reason: "evicted: concurrent stream limit" }`
    - On stream timeout: mark stream `Incomplete(reason: "timeout")`, record event, deliver buffered data to extractors for best-effort parsing
    - On memory limit: mark stream `Incomplete(reason: "memory limit exceeded")`, record event
    - Report all incomplete/unreconstructable streams with human-readable reason per stream
    - _Requirements: R3.4, R3.5, R3.6, R3.11_

  - [ ] 2.9 Write property test for TCP Stream Reassembler order independence (Property 13 — non-conflicting segments only)
    - **Property 13: for any TCP stream whose segments arrive in any permutation and whose overlapping byte ranges carry identical data, the reassembled byte stream is identical to the in-order stream. This property applies only to non-conflicting segments.**
    - Generate random TCP payloads with no content conflicts; split into N segments with duplicate-but-identical overlapping ranges; permute delivery order; assert output equals original payload
    - Separately verify: for conflicting overlaps, first-wins is applied by packet-number order in capture file, not arrival order to reassembler
    - **Validates: Requirements R3.1, R3.2, R3.7**

  - [ ] 2.10 Implement DNS Extractor — UDP/TCP port 53
    - Detect DNS on UDP port 53; parse DNS header, question section, answer/authority/additional sections
    - Detect DNS on TCP port 53; strip two-byte length prefix; for multi-segment TCP DNS wait for stream reassembly before parsing
    - Extract all fields into `DnsObservation`: `clientIp`, `serverIp`, `transactionId`, `queryName`, `queryType`, `responseCode`, `answerRecords`, `cnameChain`
    - Set `queryTimestamp: Option<Timestamp>` — null for unsolicited responses (no matching query); never fabricate
    - Set `queryEvidence: Option<EvidenceReference>` for the query packet (null for unsolicited responses)
    - Set `responseEvidence: Option<EvidenceReference>` for the response packet (null for unanswered queries)
    - Preserve raw wire-format bytes in `rawWireBytes` field
    - _Requirements: R4.1, R4.2, R4.4, R4.4a, R4.4b, R4.11_

  - [ ] 2.11 Implement DNS Extractor — A/AAAA/CNAME chain extraction with effectiveTTL
    - Extract all A and AAAA records with IP address and TTL; store as `DnsRR { name, rrType, ttl, rdata: IpAddr }`
    - Reconstruct CNAME chain: collect all CNAME records in answer section in order and store in `cnameChain`
    - Compute `effectiveTTL` as the minimum TTL across all records in the chain (from query-name CNAME through all intermediate CNAMEs to the final A/AAAA record); store in `DomainMappingRecord` and use for `Observation_Window` computation
    - For CNAME chains terminating in A/AAAA records, associate final IP with the original query name via the chain
    - _Requirements: R4.3, R4.13_

  - [ ] 2.12 Implement DNS Extractor — response code and flag handling
    - Flag queries with no matching response as `unanswered` in `DnsFlags`
    - Flag responses with no matching query as `unsolicited` in `DnsFlags`
    - Record `NXDOMAIN` response code with queried name preserved
    - Record `SERVFAIL` response code with queried name preserved
    - _Requirements: R4.5, R4.6, R4.7, R4.8_

  - [ ] 2.13 Implement DNS Extractor — mDNS and LLMNR
    - Extract mDNS on UDP port 5353; label `sourceType: mDNS` on resulting `DnsObservation`
    - Extract LLMNR on UDP port 5355; label `sourceType: LLMNR` on resulting `DnsObservation`
    - _Requirements: R4.9, R4.10_

  - [ ] 2.14 Implement DNS Extractor — compression pointer loop detection and malformed input
    - Implement pointer-hop counter; abort label decompression after 128 hops; emit `ParseError::CompressionLoop { messageOffset, hopCount }`
    - On any malformed or truncated DNS message: emit `ParseError::Malformed` or `ParseError::Truncated` with component and byte offset; discard the message; continue processing subsequent messages without crashing
    - _Requirements: R4.12, R21.2_

  - [ ] 2.14b Implement reverse DNS (PTR) handling — offline mode and opt-in online lookup
    - In default offline mode: use only PTR records observed in the capture itself (from NRB blocks or DNS PTR responses); never perform outbound lookup
    - Implement opt-in online PTR lookup: gated behind explicit analyst action; label every result "reverse DNS observation"; never label as "visited website"
    - Verify module functions fully (correlation, detection, all core features) with online lookups disabled
    - _Requirements: R7.1, R7.2, R7.3, R7.4_

  - [ ] 2.15 Write property test for DNS Extraction completeness and no-fabrication (Property 3)
    - **Property 3: for any valid DNS response message `m`, the set of A/AAAA records extracted equals exactly the records present in `m` — no omissions, no additions**
    - Generate random valid DNS responses with 0–20 A/AAAA records; extract; assert count and values match
    - **Validates: Requirements R25.3**

  - [ ] 2.16 Run Phase 2 test scenarios — F1 DNS scenarios
    - Execute test harness against all 12 DNS test scenarios (normal A/AAAA, CNAME chain, NXDOMAIN, SERVFAIL, unanswered, unsolicited, mDNS, LLMNR, compression-loop, truncated message, multi-segment TCP DNS, TTL boundary)
    - Diff actual `DnsObservation` output against each scenario's `.expected.json`
    - All scenarios must pass before Phase 3 begins
    - _Requirements: R4.1–R4.12_

  - [ ] 2.17 Run Phase 2 test scenarios — F2 IP/TCP reconstruction scenarios
    - Execute test harness against all 7 IP/TCP reconstruction scenarios (IPv4 fragments, IPv6 fragments, out-of-order TCP segments, TCP retransmission, overlapping segments, stream timeout, concurrent stream limit)
    - Diff actual reassembled output against each scenario's `.expected.json`
    - _Requirements: R2.1–R2.5, R3.1–R3.6_

  - [ ] 2.18 Run Phase 2 basic robustness tests — F6 subset
    - Run test harness against truncated PCAP file scenario (file ends mid-packet-record)
    - Run test harness against PCAPNG file with a corrupted EPB block
    - Run test harness against zero-byte file
    - Assert: no crash, no hang; structured `ParseError` emitted for each; subsequent readable packets processed normally
    - _Requirements: R21.7_

  - [ ] 2.19 Phase 2 checkpoint
    - Ensure all Phase 2 tests pass, ask the user if questions arise.

- [ ] 3. Phase 3 — TLS/HTTP/QUIC Extraction, Domain Normalization, and Domain_DB
  - [ ] 3.1 Implement TLS Extractor — ClientHello SNI, ALPN, version, cipher extraction
    - Detect TLS record header (`0x16 0x03 xx`) on any TCP port; dispatch to ClientHello parser
    - Extract `SNI` extension value into `SniValue::Present(name)`; `SniValue::Absent` when extension missing
    - Extract `ALPN` extension values as `Vec<String>`
    - Extract `TLS version` (from ClientHello legacy version and supported_versions extension)
    - Extract cipher suite list as `Vec<u16>`
    - Populate `TlsObservation` with `srcIp`, `srcPort`, `dstIp`, `dstPort`, `captureTimestamp`, `evidence: Vec<EvidenceReference>`
    - _Requirements: R5.1, R5.3_

  - [ ] 3.2 Implement TLS Extractor — multi-segment ClientHello via reassembler
    - When a TLS record spans multiple TCP segments, wait for `TcpReassembler` to deliver the full byte range before parsing the ClientHello
    - _Requirements: R5.2_

  - [ ] 3.3 Implement TLS Extractor — ECH, absent SNI, truncated handshake, anomalous length
    - On ECH extension detected: set `sni: SniValue::Encrypted(ECH)`; do not attempt decryption
    - On `SNI` extension absent: set `sni: SniValue::Absent`; do not fabricate or infer domain
    - On truncated or incomplete ClientHello: emit `Partial(reason)`; populate successfully extracted fields; set failed fields to `None`
    - On oversized length field: emit `ParseError::OversizedField`; reject record; record anomaly; continue
    - _Requirements: R5.3, R5.4, R5.5, R5.10_

  - [ ] 3.4 Implement TLS Extractor — JA3 and JA4 hash computation
    - Implement JA3: concatenate TLS version, cipher suites, extensions, elliptic curves, EC point formats in canonical order; MD5 of resulting string
    - Implement JA4: implement JA4 hash per published specification; store in `ja4Hash: Option<String>`
    - Both hashes stored as lowercase hex strings; `None` if ClientHello parsing is incomplete
    - _Requirements: R5.6, R5.7_

  - [ ] 3.5 Implement QUIC Extractor — Initial packet SNI extraction
    - Detect QUIC Initial packets (long header form, packet type `0x00`); identify supported draft and RFC versions (QUIC v1 RFC 9000, drafts 29+)
    - Remove QUIC header protection (AEAD key derivation from QUIC Initial salt per RFC); decrypt Initial packet payload
    - Extract embedded TLS ClientHello CRYPTO frame; pass to TLS ClientHello parser for SNI extraction
    - Record `quicVersion` and any parsing limitations in `parseStatus`
    - _Requirements: R5.8_

  - [ ] 3.6 Implement QUIC Extractor — unsupported version handling
    - For unrecognized QUIC versions: set `sni: SniValue::Unavailable(reason: "unsupported QUIC version")`; do not fabricate domain; record QUIC version observed
    - For Initial packets that cannot be decrypted or parsed: set `sni: SniValue::Unavailable(reason)`; record
    - _Requirements: R5.9_

  - [ ] 3.7 Implement HTTP Extractor — HTTP/1.1 Host header
    - Detect HTTP/1.1 request on TCP stream (request line starts with method token and `HTTP/1.1`)
    - Extract `Host` header value; populate `HttpObservation` with all required fields; set `evidenceType: HTTP11_Host`
    - On malformed or incomplete request: emit `Partial(reason)`; retain extracted fields
    - _Requirements: R6.1, R6.4, R6.5_

  - [ ] 3.8 Implement HTTP Extractor — HTTP/2 h2c cleartext and TLS fallback (R6.2/R6.6)
    - Detect HTTP/2 connection preface (`PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n`) on cleartext (h2c) streams
    - Decompress HEADERS frames using HPACK; extract `:authority`, `:method`, `:path` pseudo-headers
    - Set `evidenceType: HTTP2_Authority`; populate `HttpObservation`
    - When HTTP/2 is observed over TLS without an imported KeyLogFile: record stream as `parseStatus: Partial("HTTP/2 over TLS, :authority not available without key log")`; DO NOT fabricate a host value
    - On malformed HEADERS frame or HPACK decompression failure: emit `Partial(reason)`
    - _Requirements: R6.2, R6.4, R6.5, R6.6_

  - [ ] 3.9 Implement HTTP Extractor — HTTP/3 key-log import (optional enrichment)
    - When a TLS session key log file (NSS key log format) is explicitly imported by the Analyst: attempt to decrypt TLS sessions; extract HTTP/3 `:authority` from QPACK-compressed HEADERS on decrypted QUIC streams; set `evidenceType: HTTP3_Authority`
    - Without an imported KeyLogFile: record HTTP/3 observation as `parseStatus: Partial("unavailable: requires key log")`; DO NOT fabricate a host value
    - Key log import is strictly optional; the module functions fully without it
    - On malformed QPACK or unsupported QUIC stream: emit `Partial(reason)`
    - _Requirements: R6.3, R6.4, R6.5, R6.6_

  - [ ] 3.10 Implement Domain Normalizer
    - Apply transformations in order: lowercase all ASCII labels → remove trailing dot → if `xn--` prefix present: decode Punycode and store both forms → if non-ASCII characters present: IDNA-encode to Punycode using IDNA2008 (RFC 5891) and store both forms
    - Accept and preserve labels containing underscores (e.g. `_dmarc`, `_tcp`) without rejection
    - Accept and preserve `.local`, `.internal`, `in-addr.arpa`, and `ip6.arpa` suffixes without modification
    - When a label is valid under IDNA2003 but invalid under IDNA2008: preserve the original observed form, record a `NormalizationWarning`, do NOT fabricate a canonical form
    - When input cannot be parsed as a valid domain name (empty, contains null bytes, exceeds 253 characters): return a structured `NormalizationError` with reason and original input; do NOT store the malformed string
    - Preserve original observed string in `DomainString.original` for every record
    - Return `DomainString { canonical, original, unicodeForm: Option<String> }`
    - Apply normalizer exactly once per observed domain string in the pipeline
    - _Requirements: R9.1–R9.6, R9.8, R9.9, R9.10, R9.11, R9.12_

  - [ ] 3.10a Write unit test for Domain Normalizer lowercase transformation
    - Test that mixed-case domain names are lowercased: assert `normalize("ExAmPlE.COM").canonical == "example.com"`
    - Test that lowercase is idempotent: assert `normalize("example.com").canonical == "example.com"`
    - _Requirements: R9.1_

  - [ ] 3.10b Implement UI string sanitizer — separate from normalizer
    - Implement a `sanitize(s: String) -> String` function distinct from the normalizer; its sole job is safe display
    - Strip null bytes; HTML-escape all attacker-controlled strings before rendering in any UI component
    - Apply at the UI render boundary (not inside the normalization pipeline)
    - _Requirements: R21.6_

  - [ ] 3.11 Write property test for Domain Normalizer idempotence (Property 2)
    - **Property 2: for any domain name string `s`, `normalize(normalize(s)) == normalize(s)`**
    - Generate random strings including ASCII, Unicode, Punycode labels, trailing dots, mixed case; assert idempotence
    - **Validates: Requirements R9.7**

  - [ ] 3.12 Write property test for Normalizer original preservation (Property 12)
    - **Property 12: for any domain name string `s` passing through the normalizer, the resulting `DomainString.original` field equals `s` exactly**
    - **Validates: Requirements R9.5, R25.2**

  - [ ] 3.13 Write property test for Normalizer round-trip fidelity (Property 4)
    - **Property 4: for any valid RFC 1035 / RFC 5891 domain name string `s`, `canonical_form(s)` followed by `recover_original(s)` yields a value equivalent to `s`**
    - **Validates: Requirements R25.4**

  - [ ] 3.14 Implement Domain_DB — schema creation and indexes
    - Create all tables / collections for `DomainMappingRecord`, `ConfidenceAssignment`, `DnsObservation`, `TlsObservation`, `HttpObservation`, `Finding`, `AnalystNote`, `Tag`
    - Create indexes on: `ip_address`, `canonical_domain`, `first_seen`, `last_seen`, `confidence_class`, `internal_host_id`
    - _Requirements: R10.1, R10.2, R23.2_

  - [ ] 3.15 Implement Domain_DB — insert, update, and query operations
    - Implement `insertMapping(record: DomainMappingRecord)`: insert new record; allow multiple records for same IP from different sources
    - Implement `updateLastSeen(mappingId, timestamp, newEvidenceRef)`: update `lastSeen` and append `EvidenceReference` without overwriting existing records
    - Implement `queryByIp(ip)`, `queryByDomain(canonical)`, `queryByConfidenceClass(class)`, `queryByTimeRange(start, end)`, `queryByHost(hostId)`
    - Implement `searchDomains(text)` free-text search over canonical and original domain fields
    - _Requirements: R10.1–R10.4, R23.2_

  - [ ] 3.15b Implement background processing and progress indicator (R23.4)
    - Run the full parsing and analysis pipeline in a background worker/thread separate from the UI thread
    - Push progress events to the UI: packets read / total estimated, streams open / closed, DNS observations extracted, domain records created
    - Display a progress indicator in the UI during capture processing; UI remains responsive during background work
    - _Requirements: R23.4_

  - [ ] 3.16 Implement Domain_DB — referential integrity enforcement
    - On insert of any `DomainMappingRecord`: verify every `EvidenceReference` in `evidenceRefs` resolves to an existing packet in the packet store (packet number, byte offset, timestamp match)
    - Reject insert if any reference is unresolvable; record the integrity violation
    - _Requirements: R10.5, R10.6_

  - [ ] 3.16b Implement PacketScope core model extensions (R24.1/R24.2)
    - Extend PacketScope's `Packet` model: add `domainEnrichment: Option<DomainEnrichment>` field
    - Extend PacketScope's `Host` model: add `domainAssociations: Vec<DomainMappingId>` field
    - Extend PacketScope's `Flow` model: add `detectedProtocol: Option<AppProtocol>` and `domainAssociations: Vec<DomainMappingId>` fields
    - Register domain observations in PacketScope's global search index with fields: canonical domain, original domain, IP, evidence source type, confidence class label, finding labels
    - Register pivot handlers: `domain → packets`, `domain → host`, `ip → domain`, `finding → packets`
    - _Requirements: R24.1, R24.2, R24.3_

  - [ ] 3.17 Run Phase 3 test scenarios — F3 TLS/QUIC/HTTP scenarios
    - Execute test harness against all 9 TLS/QUIC/HTTP scenarios (SNI present, SNI absent, ECH, multi-segment ClientHello, JA3/JA4 known value, QUIC SNI extraction, HTTP/1.1 Host, HTTP/2 :authority, partial/truncated TLS handshake)
    - Diff actual `TlsObservation` and `HttpObservation` output against `.expected.json`
    - _Requirements: R5.1–R5.10, R6.1–R6.5_

  - [ ] 3.18 Phase 3 checkpoint
    - Ensure all Phase 3 tests pass, ask the user if questions arise.

- [ ] 4. Phase 4 — Correlation Engine and Confidence Model
  - [ ] 4.1 Implement Correlation Engine — flow-based confidence class assignment
    - Implement correlation pass for `Direct_Observation`: for each flow F `(srcIp, srcPort, dstIp, dstPort, protocol, connectionInstance)`, check if a `TlsObservation` with `sni: Present(name)` or `HttpObservation` with non-empty `hostValue` exists on the **identical flow** (all 6 fields must match, not just dstIp); if yes, assign `Direct_Observation`
    - Implement correlation pass for `Strong_Correlation`: check DNS A/AAAA maps `F.dstIp` to domain AND same `internalHost` issued the DNS query AND `F.connectionTimestamp` falls within `[dnsResponseTimestamp, dnsResponseTimestamp + effectiveTTL]`; `effectiveTTL` = minimum TTL across full CNAME chain; if all three conditions met, assign `Strong_Correlation` (no additional corroborating evidence condition required)
    - Implement correlation pass for `Weak_Correlation`: DNS association exists but at least one of host identity or TTL window is absent
    - Implement correlation pass for `Unverified`: no usable DNS, TLS, or HTTP evidence for domain association on this flow
    - _Requirements: R11.1–R11.5, R11A_

  - [ ] 4.2 Implement Correlation Engine — write FlowAttribution records; upsert DomainMappingRecord
    - For each confidence assignment, write a `FlowAttribution` record with all fields: `id`, `domain`, `ipAddress`, `evidenceSourceType`, `internalHost`, `flowId`, `confidenceClass`, `confidenceExplanation`, `observationsUsed`, `ttlWindowValid`, `directHostEvidence`, `evidenceRefs`
    - Upsert `DomainMappingRecord` keyed on `(canonicalDomain, ipAddress, evidenceSourceType)`: update `firstSeen`/`lastSeen` and append `evidenceRefs`; do NOT store a single `ConfidenceClass` on the record
    - Multiple `FlowAttribution` records for the same `(domain, IP)` pair with different classes coexist and are shown side by side
    - _Requirements: R11A.1, R11A.2, R11A.3_

  - [ ] 4.3 Implement Correlation Engine — PTR evidence exclusion and source separation
    - Assert no `FlowAttribution` with `evidenceSourceType: PTR` is assigned `Direct_Observation` or `Strong_Correlation`; if detected, downgrade to `Weak_Correlation` and record override reason
    - Assert no `ConfidenceAssignment` merges observations from different `EvidenceSourceType` values into a single claim
    - _Requirements: R11.7, R11.8_

  - [ ] 4.4 Implement Correlation Engine — ConfidenceAssignment audit trail recording
    - For each assignment, write `ConfidenceAssignment` record containing: `flowAttributionId`, `assignedClass`, `dnsObservationIds`, `directEvidenceIds`, `internalHost`, `dstIp`, `ttlWindowValid`, `directHostEvidence`, `explanation` (human-readable)
    - _Requirements: R11.6_

  - [ ] 4.5 Implement Internal_Host resolution — DHCP, IPv6 privacy, NAT
    - Parse DHCP traffic (when present) to associate hostnames with IPs in configured CIDR ranges; label results "DHCP-derived hostname"
    - Detect IPv6 temporary privacy addresses (RFC 4941): flag as potentially belonging to same host as stable address on same /64; surface ambiguity to analyst, never silently merge
    - Detect NAT indicators (RFC1918 source IPs in outbound flows): record "NAT detected" annotation on affected flows; never merge distinct internal hosts
    - _Requirements: R27.2, R27.3, R27.4_

  - [ ] 4.6 Write property test for Correlation Engine determinism (Property 5)
    - **Property 5: for any flow F and any set of input observations, the Correlation Engine assigns the same `ConfidenceClass` given identical input evidence regardless of invocation order or count**
    - Run correlation engine on identical inputs N times (N ≥ 3); assert all `FlowAttribution` outputs are equal
    - **Validates: Requirements R11.9, R22.1**

  - [ ] 4.7 Write property test for Confidence Class validity (Property 10)
    - **Property 10: for any `FlowAttribution` record, the assigned `ConfidenceClass` is exactly one of `{Direct_Observation, Strong_Correlation, Weak_Correlation, Unverified}` and is consistent with the evidence in the accompanying `ConfidenceAssignment` audit record**
    - **Validates: Requirements R11.1, R11.6, R11A.2**

  - [ ] 4.8 Write property test for PTR evidence exclusion from high confidence (Property 11)
    - **Property 11: for any `FlowAttribution` whose sole evidence source is `PTR`, the assigned `ConfidenceClass` is neither `Direct_Observation` nor `Strong_Correlation`**
    - Generate flow attributions with only PTR evidence; assert confidence class is `Weak_Correlation` or `Unverified`
    - **Validates: Requirements R11.8**

  - [ ] 4.9 Write property test for no domain fabrication (Property 9)
    - **Property 9: for any input capture file, every domain name in any `DomainMappingRecord` with `isUserCreated = false` was directly extracted from a DNS, TLS, or HTTP observation present in that capture; no domain name is invented or inferred**
    - **Validates: Requirements R5.3, R5.4, R5.9, R7.3, R13.2, R20.5**

  - [ ] 4.10 Run Phase 4 test scenarios — F4 correlation and confidence scenarios
    - Execute test harness against correlation/confidence scenarios: `Direct_Observation` from TLS SNI on same flow, `Direct_Observation` from HTTP Host on same flow, `Strong_Correlation` (host + effectiveTTL window both met), `Weak_Correlation` (host mismatch), `Weak_Correlation` (TTL expired), `Unverified` (no DNS/TLS/HTTP), PTR-only evidence (must not reach `Direct_Observation` or `Strong_Correlation`), two hosts resolving same domain to different IPs (FlowAttributions remain distinct), determinism verification (run twice, diff canonical JSON export)
    - _Requirements: R11.1–R11.9, R11A_

  - [ ] 4.11 Phase 4 checkpoint
    - Ensure all Phase 4 tests pass, ask the user if questions arise.

- [ ] 5. Phase 5 — Detection Engine
  - [ ] 5.1 Implement Detection Engine — framework and rule dispatch
    - Implement `DetectionRuleSet` as an ordered list of pure-function rules; each rule takes `(domainDB, packetStore)` and returns `Vec<Finding>`
    - Implement `Finding` emission: set `isIndicatorOnly: true` on all findings; never present findings as confirmed verdicts
    - Implement deterministic rule ordering (fixed, documented order; no hash-map iteration)
    - _Requirements: R18.1, R18.12, R18.13_

  - [ ] 5.2 Implement detection rule — no preceding DNS (R18.2)
    - For each connection to a `dstIp`, check whether any `DnsObservation` with an A/AAAA record matching `dstIp` appears anywhere in the capture before the connection timestamp
    - Must NOT trigger when: the destination IP appears in any prior DNS A/AAAA response in the capture; the IP is in configured internal CIDR ranges; the capture-started-mid-session flag is set; or a prior connection to the same IP was already established (SYN-ACK seen without matching SYN)
    - Emit `Finding { ruleId: "no-preceding-dns", severity: Info, label: "connection with no preceding DNS" }`
    - _Requirements: R18.2_

  - [ ] 5.3 Implement detection rule — DGA-like domain heuristic (R18.3)
    - Require at least three of these five indicators simultaneously: (a) consonant-to-vowel ratio in SLD > 3.5; (b) n-gram frequency deviation from English > configured threshold; (c) distinct-character count in SLD > 70% of its length; (d) SLD label length > configured threshold (default 15); (e) numeric character count > 20% of SLD length
    - Evaluate observed DNS query names as well as IP mappings so unresolved/NXDOMAIN DGA candidates are surfaced; unresolved names with a label of at least 10 characters may trigger at two indicators, while resolved names and shorter labels require three
    - Load configurable CDN/vendor allowlist; must NOT trigger on allowlisted domains, known hash-based content-address subdomains, or Tranco/Alexa top-1M entries when a baseline is loaded
    - Emit `Finding { ruleId: "dga-like-domain", severity: Medium }`
    - _Requirements: R18.3_

  - [ ] 5.4 Implement detection rule — DNS tunneling indicators (R18.4)
    - Require at least two of: (a) query name total length > configured threshold (default 50 chars); (b) distinct subdomain count per SLD within configurable time window > configured threshold (default 50/hr); (c) one or more TXT or NULL record queries
    - Apply configurable minimum query count (default 10) within evaluation window before triggering
    - Must NOT trigger on: DKIM/SPF TXT lookups; ACME DNS-01 challenge subdomains; domains in configurable security-vendor allowlist
    - Emit `Finding { ruleId: "dns-tunneling-indicator", severity: High }`
    - _Requirements: R18.4_

  - [ ] 5.5 Implement detection rule — rare/first-seen domain (R18.5)
    - When analyst-supplied baseline file present: flag domains whose canonical form is absent from the baseline; include filename in finding description
    - When no baseline file: flag domains observed only once in the current capture session
    - Every emitted finding states data source: "first seen in this capture" or "absent from loaded baseline (file: {filename})"
    - Must NOT trigger when no baseline is loaded and domain appears more than once in the capture
    - Emit `Finding { ruleId: "rare-first-seen-domain", severity: Info }`
    - _Requirements: R18.5_

  - [ ] 5.6 Implement detection rule — SNI vs DNS-resolved IP mismatch (R18.6)
    - For each `TlsObservation` with `sni: Present(name)`: collect all DNS A/AAAA records that mapped `name` to any IP within a valid `effectiveTTL` window for the same `internalHost`; if `dstIp` is not in that set, emit mismatch finding
    - Emit `Finding { ruleId: "sni-dns-ip-mismatch", severity: Medium }`
    - _Requirements: R18.6_

  - [ ] 5.7 Implement detection rule — SNI vs HTTP Host mismatch (R18.7)
    - For each connection with both a `TlsObservation` and an `HttpObservation` on the same 5-tuple + connectionInstance: normalize both values before comparison; flag if they differ
    - Emit `Finding { ruleId: "sni-http-host-mismatch", severity: Medium }`
    - _Requirements: R18.7_

  - [ ] 5.8 Implement detection rule — Punycode/IDN lookalike detection (R18.8)
    - For each domain with Punycode labels: decode to Unicode; apply visual homoglyph detection against configurable ASCII target list using configurable similarity threshold
    - Emit `Finding { ruleId: "punycode-idn-lookalike", severity: High }`
    - _Requirements: R18.8_

  - [ ] 5.9 Implement detection rule — excessive NXDOMAIN rate per host (R18.9)
    - Compute NXDOMAIN count per `internalHost` within configurable sliding window (default 5 min); flag when count exceeds configurable threshold (default 20 per window)
    - Must NOT trigger when the NXDOMAIN count inside every sliding window is below the threshold; the burst does not need to span the full window
    - Emit `Finding { ruleId: "excessive-nxdomain-rate", severity: Medium }`
    - _Requirements: R18.9_

  - [ ] 5.10 Implement detection rule — beaconing indicator (R18.10)
    - For each `(internalHost, domain)` pair: require ALL three: (a) ≥ configured minimum distinct connections (default 10); (b) coefficient of variation of inter-connection intervals < configured threshold (default 0.3); (c) observation span (last_seen − first_seen) ≥ configured minimum duration (default 5 minutes)
    - Must NOT trigger when fewer than the minimum configured observations are present or span is below minimum duration
    - Emit `Finding { ruleId: "beaconing-indicator", severity: High }`
    - _Requirements: R18.10_

  - [ ] 5.11 Implement detection rule — blocklist/IOC match (R18.11)
    - Load analyst-supplied blocklist file (domain names and IP addresses); for each `DomainMappingRecord`, check canonical domain and IP against loaded list
    - Emit `Finding { ruleId: "blocklist-match", severity: Critical }`
    - _Requirements: R18.11_

  - [ ] 5.12 Implement detection rules — DoT likely, DoH likely, encrypted DNS (R8.1–R8.3)
    - Flag TCP/UDP port 853 connections as `DoT likely`
    - Maintain configurable list of known DoH resolver IPs; flag TLS connections to those IPs as `DoH likely`
    - When any encrypted DNS indicator detected: emit encrypted-DNS dashboard indicator message
    - _Requirements: R8.1, R8.2, R8.3, R8.4_

  - [ ] 5.13 Write property test for Detection Engine determinism (Property 7)
    - **Property 7: for any input `domainDB` state, the Detection Engine evaluates all rules and produces the same set of findings on every invocation**
    - Run Detection Engine on the same DB state N times (N ≥ 3); assert finding sets are identical (same IDs, same severity, same evidence refs)
    - **Validates: Requirements R18.13**

  - [ ] 5.14 Run Phase 5 test scenarios — F5 detection scenarios (positive and negative)
    - **Positive tests** — each rule fires on crafted matching input:
      - DGA-like domain (3+ indicators present) fires rule; benign popular domain does not
      - DNS tunneling (2+ indicators, ≥10 queries) fires rule; DKIM/SPF TXT lookup does not
      - Beaconing (≥10 connections, CV<0.3, span≥1hr) fires rule
      - Excessive NXDOMAIN (≥20 in 5 min window) fires rule
      - SNI vs DNS-resolved IP mismatch fires rule; correctly matched SNI does not
      - SNI vs HTTP Host mismatch fires rule; matching pair does not
      - Punycode lookalike fires rule; legitimate Punycode domain does not
      - No-preceding-DNS fires rule; connection with prior DNS response does not
      - Blocklist match fires rule; non-listed domain does not
      - Rare/first-seen fires rule; domain seen twice with no baseline does not
      - DoT likely fires on port 853; non-853 TLS does not
      - DoH likely fires on known resolver IP; unknown IP TLS does not
    - **Negative/must-not-trigger tests** — one per rule verifying the "must NOT trigger" condition:
      - DGA rule: allowlisted CDN hostname, Tranco top-1M domain — must not trigger
      - DNS tunneling rule: DKIM TXT lookup, ACME challenge subdomain — must not trigger
      - Beaconing rule: 9 connections (below minimum), observation span < 1 hour — must not trigger
      - Excessive NXDOMAIN rule: 19 NXDOMAINs in window (below threshold) — must not trigger
      - No-preceding-DNS rule: IP appears in prior DNS response in capture — must not trigger
      - No-preceding-DNS rule: capture-started-mid-session flag set — must not trigger
      - Rare/first-seen rule: domain seen twice in capture with no baseline loaded — must not trigger
      - SNI mismatch rule: SNI matches all DNS-resolved IPs for that domain in window — must not trigger
    - Assert each positive scenario produces expected finding; assert each negative scenario produces zero spurious findings
    - _Requirements: R18.1–R18.13_

  - [ ] 5.15 Phase 5 checkpoint
    - Ensure all Phase 5 tests pass, ask the user if questions arise.

- [ ] 6. Phase 6 — UI Layer
  - [ ] 6.1 Implement Overview Dashboard — capture summary and DNS health widgets
    - Render capture summary widget: total duration, total packet count, total unique `internalHosts`, total unique domains, per-protocol parse statistics (DNS count, TLS count, HTTP count, parse error count)
    - Render DNS health widget: total NXDOMAIN count, SERVFAIL count, unanswered query count, unsolicited response count
    - Render findings summary widget: finding count grouped by severity level
    - _Requirements: R12.1, R12.4, R12.7_

  - [ ] 6.2 Implement Overview Dashboard — domain/talker/IP widgets and unknown-domain breakdown
    - Render top-domains-by-connection-count widget; render top-hosts-by-bytes-transmitted widget; render top-destination-IPs-by-packet-count widget
    - Render newly-seen and rare-domain widget (configurable threshold)
    - Render unknown-domain breakdown widget: total connections with no domain, broken down by reason (`no DNS observed`, `encrypted DNS`, `no SNI`, `missing packets`, `shared IP`, `insufficient evidence`)
    - _Requirements: R12.2, R12.3, R12.5_

  - [ ] 6.3 Implement Overview Dashboard — encrypted DNS indicator, time-range selector, click-through navigation
    - When any encrypted DNS indicator detected: display "Encrypted DNS likely, domain mapping may be incomplete" banner
    - Implement time-range selector component; on selection, apply chosen range as a filter across all Dashboard widgets simultaneously
    - Implement click-through navigation from every widget: clicking any metric navigates to the underlying filtered data view
    - _Requirements: R12.6, R12.8, R12.9, R8.3_

  - [ ]* 6.4 Write unit tests for Dashboard widget data binding
    - Test that each widget displays correct counts from a known Domain_DB state
    - Test that time-range selector filters apply to all widgets
    - Test click-through navigation routes for each widget
    - _Requirements: R12.1–R12.9_

  - [ ] 6.5 Implement Packet Explorer — packet list with all columns and view toggle
    - Render packet list with columns: timestamp, source IP, source hostname, destination IP, destination hostname, source port, destination port, protocol, packet length
    - Implement view toggle: "IP only" (suppress hostname columns), "Domain enriched" (show hostnames where available), "Combined" (show both IP and hostname)
    - When destination IP has no domain: display "Domain unknown" with reason from the defined reason set
    - Implement pagination or virtual scrolling (default 500 rows per page); use indexed aggregate for total-count query
    - _Requirements: R14.1, R14.2, R14.3, R23.3_

  - [ ] 6.6 Implement Packet Explorer — filtering, sorting, and free-text search
    - Implement filter panel: by source/destination IP, domain name, source/destination port, protocol, evidence type, `ConfidenceClass`, `internalHost`, time range
    - Implement column-header sort for all displayed columns
    - Implement free-text search across IP addresses, domain names, and protocols in the current view
    - _Requirements: R14.4, R14.5, R14.6_

  - [ ]* 6.7 Write unit tests for Packet Explorer filtering and pagination
    - Test filter combinations produce correct result sets from known data
    - Test pagination returns correct page slices at boundaries
    - Test virtual scrolling renders only visible rows
    - _Requirements: R14.4, R23.3_

  - [ ] 6.8 Implement Communication Intelligence View
    - Render per-host summary table: IP address, all associated domains with evidence sources, communication direction, observed protocols, observed ports, total packet count, bytes sent, bytes received, first-seen, last-seen
    - On domain name click: navigate to `Domain_Investigation_Page` for that domain
    - _Requirements: R15.1, R15.2_

  - [ ] 6.9 Implement Domain Investigation Page — evidence sections, timeline, and per-flow confidence
    - Render all associated IPs; for each IP display all `FlowAttribution` records grouped by `(domain, IP, evidenceSourceType)`, showing each flow's `ConfidenceClass` and `internalHost` side by side — never collapse to a single class per IP
    - When multiple `FlowAttribution` records exist for the same `(domain, IP)` pair with different classes (e.g. Strong for host A, Weak for host B), display both rows explicitly
    - Render all `internalHosts` that communicated with those IPs
    - Render all `DnsObservation` records involving the domain (query/response pairs, timestamps, TTLs, CNAME chains)
    - Render all `HttpObservation` records with this domain as Host or `:authority`
    - Render all `TlsObservation` records with this domain as SNI
    - Render chronological timeline of all observations with timestamps
    - Render total byte count, total packet count, all related findings
    - _Requirements: R16.1, R11A.4, R11A.5_

  - [ ] 6.10 Implement Domain Investigation Page — analyst notes/tags CRUD and user-created mapping display
    - Implement create/edit/delete for free-text `AnalystNote` on the domain; persist to Domain_DB
    - Implement apply/remove for `Tag` on the domain; persist to Domain_DB
    - Display analyst-created domain-to-IP mappings with label "User-created" visually distinct from evidence-derived associations
    - _Requirements: R16.2, R16.4, R19.1, R19.2, R19.3, R19.4_

  - [ ] 6.11 Implement Domain Investigation Page — pivot navigation
    - On IP address click: navigate to filtered host/IP detail view
    - On `internalHost` click: navigate to Communication Intelligence view filtered to that host
    - On finding click: navigate to finding detail view
    - On packet evidence row click: navigate to Packet Explorer with that packet highlighted
    - _Requirements: R16.3, R24.3, R24.4_

  - [ ]* 6.12 Write unit tests for Domain Investigation Page data completeness
    - Verify all evidence sections render expected records for a known domain in test data
    - Verify pivot navigation routes resolve correctly
    - _Requirements: R16.1–R16.4_

  - [ ] 6.13 Implement Network Graph — node/edge rendering and labels
    - Render nodes for `internalHosts`, domain names, and destination IPs
    - Render directed edges for observed connections; label each edge with evidence type and `ConfidenceClass`
    - Allow domain name nodes to be expanded to reveal associated IP addresses
    - _Requirements: R17.1, R17.2, R17.3_

  - [ ] 6.14 Implement Network Graph — filtering, click-through, and no-false-edge enforcement
    - Implement filter controls: by `ConfidenceClass`, protocol, evidence type, time range, `internalHost`
    - On node or edge click: navigate to the filtered packet or record view for that selection
    - Enforce no-false-edge constraint: do not render an edge implying a DNS answer proves connection belongs to a domain when IP is shared with other domains or connection timestamp is outside the valid `Observation_Window`
    - _Requirements: R17.4, R17.5, R17.6_

  - [ ]* 6.15 Write property test for Network Graph no-false-edge (Property 15)
    - **Property 15: for any network graph rendered from a Domain_DB, no edge implies a DNS answer proves a connection belongs to a specific domain when the destination IP is simultaneously associated with more than one domain and no direct evidence (TLS SNI or HTTP Host) disambiguates, or when the connection timestamp falls outside the TTL-bounded `Observation_Window`**
    - **Validates: Requirements R17.6**

  - [ ] 6.16 Implement Explanation Layer — per-connection sentence generation and inference labelling
    - For each connection/flow: generate plain-English summary sentence stating what was observed and the basis for any domain association
    - Use only evidence stored in Domain_DB and packet store; do not invent information
    - When explanation involves an inference (e.g., IP associated via DNS): explicitly label as "inferred from DNS response" and state which observation ID was used
    - _Requirements: R13.1, R13.2, R13.3_

  - [ ] 6.17 Implement Explanation Layer — finding explanations and glossary tooltips
    - For each finding: generate description of what was observed, why it may be significant, what analyst should investigate next
    - Implement inline glossary tooltips on `Domain_Investigation_Page` and `Packet_Explorer` for: SNI, CNAME, TTL, PTR, ECH, DoH, ALPN, mDNS, LLMNR, DGA, JA3/JA4
    - _Requirements: R13.4, R13.5_

  - [ ] 6.18 Implement Export — JSON format
    - Export all `DomainMappingRecord` objects with all fields: domain (canonical + original), IP, `ConfidenceClass`, evidence source type, first/last seen, `EvidenceReference` list (packet number, byte offset, timestamp)
    - Include analyst notes, tags, and user-created mappings with "User-created" label preserved
    - Include all findings with `isIndicatorOnly: true` label
    - Include parse errors and partial observation count
    - Validate output against JSON export schema
    - _Requirements: R20.1–R20.5_

  - [ ] 6.19 Implement Export — CSV, HTML, and PDF formats
    - CSV: one row per `DomainMappingRecord`; all required fields as columns; apply CSV formula injection escaping (prefix cells starting with `=`, `+`, `-`, `@` with a single quote)
    - HTML: render as structured table; apply HTML escaping to all attacker-controlled fields (domain names, notes, host values)
    - PDF: render investigation report with all sections; apply sanitization to all displayed strings
    - _Requirements: R20.1, R20.2, R20.4, R21.6_

  - [ ] 6.20 Write property test for JSON Export round-trip fidelity (Property 14)
    - **Property 14: for any Domain_DB state, exporting to JSON and parsing the resulting structure produces a representation with identical `ConfidenceClass` values, identical evidence source types, and identical `EvidenceReference` fields for every `DomainMappingRecord`**
    - **Validates: Requirements R20.3**

  - [ ] 6.21 Write property test for EvidenceReference validity (Property 8)
    - **Property 8: for any `DomainMappingRecord` stored in the Domain_DB, every `EvidenceReference` it contains resolves to an existing packet in the packet store with matching packet number, byte offset, and timestamp**
    - **Validates: Requirements R10.5, R10.6, R24.5**

  - [ ] 6.22 Run Phase 6 test scenarios — F7 application-level scenarios
    - Execute test harness against all 9 application-level scenarios: Dashboard widget counts match expected, Packet Explorer filter returns correct subset, three-click journey (Dashboard → Domain Investigation Page → raw packets) completes in ≤ 3 clicks, analyst note persists across session reload, export JSON validates against schema, export CSV contains expected rows, Network Graph renders expected edges without false edges, Explanation Layer generates non-empty sentence for each connection, encrypted DNS indicator appears when DoH/DoT detected
    - _Requirements: R12.1–R12.9, R13.1–R13.5, R14.1–R14.6, R15.1–R15.2, R16.1–R16.4, R17.1–R17.6, R20.1–R20.5, R24.4_

  - [ ] 6.23 Phase 6 checkpoint
    - Ensure all Phase 6 tests pass, ask the user if questions arise.

- [ ] 7. Phase 7 — Robustness, Security Hardening, Performance, and Cross-Verification
  - [ ] 7.1 Run full F6 robustness test suite
    - Execute all 5 robustness scenarios from the test catalog: truncated PCAP mid-packet, PCAPNG with corrupted EPB, zero-byte file, PCAP with oversized packet length field (would exceed `maxPacketAlloc`), DNS message with maximum-depth compression pointer loop
    - Assert: no crash, no hang, no unhandled exception; structured error emitted for each; subsequent readable data processed normally
    - _Requirements: R21.1–R21.7_

  - [ ] 7.2 Implement and run fuzz testing — random bytes through all parsers
    - Write fuzz driver for `CaptureReader`: feed random byte sequences of lengths 0–65535; assert only `RawPacket` or `ParseError` returned, no exception
    - Write fuzz driver for `DNS Extractor`: feed random byte sequences as DNS messages; assert robustness
    - Write fuzz driver for `TLS Extractor`: feed random bytes as TLS records; assert robustness
    - Write fuzz driver for `HTTP Extractor`: feed random bytes as HTTP streams; assert robustness
    - Run each fuzzer for a minimum of 10,000 iterations; record all unique error codes found
    - _Requirements: R21.7_

  - [ ] 7.3 Implement and run adversarial input tests
    - Test: DNS message with maximum-depth CNAME chain (512 labels); assert loop-detection fires, no hang
    - Test: DNS compression pointer loop (pointer pointing to itself or creating a cycle); assert detected and aborted at ≤ 128 hops
    - Test: TLS ClientHello with length field set to `0xFFFF` (potential decompression bomb); assert field rejected, anomaly recorded, no memory exhaustion
    - Test: TCP stream with every segment overlapping (all bytes conflict); assert first-wins policy applied consistently, no infinite loop
    - Test: IP fragment with reported total length much larger than any single fragment's payload; assert memory limit enforced, incomplete event emitted
    - _Requirements: R21.1–R21.4_

  - [ ] 7.4 Implement and run operation-budget limit enforcement tests
    - Configure `maxPacketAlloc`, `maxConcurrentStreams`, `maxStreamBuffer`, `maxDnsObservationsPerSession`, `maxDomainRecordsPerSession`, `maxParsingSteps` (or `maxParsingBytes`), `maxStackDepth` at deliberately low values
    - Assert each limit fires correctly when reached; assert the corresponding `BudgetExceeded`, `IncompleteReassembly`, or anomaly event is recorded; assert processing continues on subsequent input
    - Verify budget limits are expressed as step/byte counts (not wall-clock time) so exhaustion is deterministic across machines
    - _Requirements: R21.5, R26.3, R26.4_

  - [ ] 7.5 Implement and run string sanitization tests
    - Test: domain name containing HTML tags (e.g., `<script>alert(1)</script>.evil.com`); assert HTML-escaped in all UI render paths
    - Test: domain name containing CSV formula injection characters (`=`, `+`, `-`, `@` as first character); assert prefixed with single quote in CSV export
    - Test: TLS SNI containing null bytes; assert null bytes stripped before storage
    - Test: `AnalystNote` text containing HTML; assert escaped in HTML export
    - _Requirements: R21.6_

  - [ ] 7.6 Run performance benchmark — 1 GB capture ingestion
    - Process a 1 GB PCAP file (synthetic or real, with no network-identifying data); measure wall-clock time and peak resident memory
    - Assert: processing completes in ≤ 60 seconds on a modern workstation; peak memory ≤ 500 MB
    - Record actual numbers in the Phase 8 final report
    - _Requirements: R23.1, R23.5_

  - [ ] 7.7 Run performance benchmark — Packet Explorer pagination at 1M+ packets
    - Load a Domain_DB and packet store with ≥ 1,000,000 packet records; measure time to render first page and to navigate to page N (last page)
    - Assert: page render completes without UI freeze; total-count query uses indexed aggregate (no full scan)
    - _Requirements: R23.3_

  - [ ] 7.8 Run performance benchmark — Domain_DB search latency at 100K records
    - Load Domain_DB with 100,000 `DomainMappingRecord` entries; execute `searchDomains(text)` for 100 distinct query strings
    - Assert: each search returns in ≤ 100 ms
    - _Requirements: R23.2, R23.5_

  - [ ] 7.9 Run determinism verification suite (R28.7)
    - Run the full analysis pipeline on 5 different capture files, each twice with identical configuration
    - Diff the canonical JSON export from each pair of runs; assert all `DomainMappingRecord` sets, `FlowAttribution` records, findings, and `ConfidenceClass` assignments are identical
    - "Identical" means canonical JSON comparison — not raw SQLite file bytes
    - _Requirements: R22.1, R22.2, R28.7_

  - [ ] 7.10 Write property test for Full-Pipeline Determinism (Property 6)
    - **Property 6: for any PCAP/PCAPNG input file `f`, running the full pipeline twice produces a canonical JSON export with identical Domain_DB contents, identical findings, and identical ConfidenceClass assignments**
    - Run pipeline on a randomly generated scenario PCAP twice; compare canonical JSON exports; assert equal
    - **Validates: Requirements R22.1**

  - [ ] 7.11 Run offline verification test
    - Run the complete test suite (all phases) with network access disabled at the OS/firewall level
    - Assert: all tests pass; no test fails due to attempted outbound connection
    - _Requirements: R26.1, R26.2_

  - [ ] 7.12 Run mutation testing — targeted breaks (R28.4)
    - Mutation 1: invert TTL window boundary check (accept connections outside window as `Strong_Correlation`); assert at least one Phase 4 test catches it
    - Mutation 2: drop one A record from a multi-record DNS response during extraction; assert Property 3 test catches it
    - Mutation 3: skip the lowercase step in the Domain Normalizer; assert Property 2 test catches it
    - Mutation 4: misassign `Direct_Observation` as `Strong_Correlation` in the Correlation Engine; assert at least one Phase 4 test catches it
    - For each mutation where no test fails: document the gap explicitly in the final report
    - _Requirements: R22.1, R28.4_

  - [ ] 7.13 Run tshark/Zeek cross-verification (R28.2)
    - If tshark or Zeek is available in the build environment: process at least one synthetic capture with both the module and the reference tool
    - Compare DNS query/answer extraction, SNI values, and HTTP Host values field by field
    - Document any discrepancies with explanation; if neither tool is available, document the limitation and the compensating controls (synthetic fixtures, property tests, mutation tests)
    - _Requirements: R28.2_

  - [ ] 7.14 Run coverage measurement pass (R28.3)
    - Measure line and branch coverage for: parsers, normalizer, correlation engine, detection rule logic
    - Target ≥ 90% per subsystem; record actual values; identify any uncovered paths if below target
    - _Requirements: R28.3_

  - [ ] 7.15 Run static analysis and linting pass
    - Run the project's configured static analysis tools and linter over all source files
    - Assert: zero errors; warnings reviewed and either fixed or explicitly suppressed with documented justification
    - _Requirements: R21.6_

  - [ ] 7.16 Phase 7 checkpoint
    - Ensure all Phase 7 tests pass, ask the user if questions arise.

- [ ] 8. Phase 8 — Documentation and Final Report
  - [ ] 8.1 Write architecture and component documentation
    - Document each component (CaptureReader, IP/TCP Reassembler, DNS/TLS/HTTP Extractors, Domain Normalizer, Correlation Engine, Detection Engine, Domain_DB, Explanation Layer) with: purpose, inputs, outputs, key design decisions, and known limitations
    - Include the high-level component diagram (Mermaid or equivalent) and pipeline stage descriptions
    - _Requirements: R23.5_

  - [ ] 8.2 Write data model documentation
    - Document every type defined in Phase 1: field names, types, semantics, optionality, and constraints
    - Document `EvidenceReference` resolution semantics and referential integrity rules
    - _Requirements: R10.5, R25.1_

  - [ ] 8.3 Write evidence and confidence model documentation
    - Document the four-class confidence model with examples for each class
    - Document the correlation flow decision tree (matching the design flowchart)
    - Document PTR exclusion rule and source separation rule with justifications
    - _Requirements: R11.1–R11.9_

  - [ ] 8.4 Write detection rule definitions documentation
    - For each of the 12+ detection rules: document rule ID, severity, trigger condition, threshold parameters, known false-positive patterns, and test scenario that validates it
    - Document the encrypted DNS indicator rules (DoT, DoH, encrypted DNS)
    - _Requirements: R18.1–R18.13, R8.1–R8.4_

  - [ ] 8.5 Write known limitations documentation
    - Document: HTTP/3 support scope (if limited), QUIC version support scope, JA4 implementation scope, online reverse DNS constraints, beaconing minimum-count requirement, encrypted SNI (ECH) limitation
    - Document any acceptance criteria marked as "where supported" or "where implemented" that are not fully implemented in this release
    - _Requirements: R5.8, R6.3_

  - [ ] 8.6 Write test reproduction guide
    - Document how to regenerate all synthetic PCAP fixtures using the Phase 1 generator
    - Document how to run the full test suite, property tests, fuzz tests, and performance benchmarks
    - Document expected output format for test harness diff reports
    - _Requirements: R22.1_

  - [ ] 8.7 Write final report — requirement traceability table (R28.5)
    - Create a table with one row per requirement clause (R1.1 through R28.7): requirement text, implementing component(s), test scenario(s) or property that validates it, pass/fail status
    - Honestly state "not implemented" or "partial" for any clause not fully delivered
    - _Requirements: R1–R28 (all), R28.5_

  - [ ] 8.8 Write final report — test results, coverage, and performance numbers
    - Record actual counts: total test scenarios run (≥ 60), total passed, total failed; property test iterations per property; fuzz test iterations per fuzzer; unique error codes found
    - Record actual coverage measurements from Phase 7: line/branch % per subsystem
    - Record actual performance measurements from Phase 7 benchmarks: ingestion throughput (packets/sec), 1 GB processing time, peak memory, Packet Explorer page render time, Domain_DB search latency
    - _Requirements: R23.5, R28.3_

  - [ ] 8.9 Write final report — cross-verification results and open decisions (R28.2)
    - Document tshark/Zeek cross-verification methodology, capture(s) verified, discrepancies found and explanations
    - If cross-verification was not available: document limitation and compensating controls
    - Document all assumptions made during implementation and open decisions deferred to future iterations
    - Document known limitations: HTTP/3 scope, QUIC version scope, JA4 implementation scope, ECH limitation, beaconing minimum-count caveat
    - _Requirements: R28.2, R5.8, R6.3_
    - _Requirements: R23.5_

  - [ ] 8.9 Write final report — cross-verification results and open decisions
    - If tshark/Wireshark was available for cross-verification: document methodology, number of captures verified, any discrepancies found and their resolution
    - If cross-verification was not available: document the limitation and the compensating controls (synthetic fixtures, property tests, mutation tests)
    - Document all assumptions made during implementation and all open decisions deferred to future iterations
    - _Requirements: R22.1_

---

## Notes

- Tasks marked with `*` are optional and can be skipped for a faster MVP, but each maps to a named correctness property from the design; skipping them reduces formal assurance coverage.
- Each task references specific requirements (R-number.sub-number) for full traceability to the requirements document.
- Checkpoints at the end of each phase enforce the phase-serial dependency: Phase N must fully pass before Phase N+1 begins.
- Property tests (1–15 from the design Correctness Properties section) are distributed across phases as close as possible to the implementation they validate.
- Detection rule negative tests (must-not-trigger scenarios) are as important as positive tests; both are included in Phase 5.
- Performance benchmarks in Phase 7 record absolute numbers for the final report; the thresholds are: ≤ 60 s and ≤ 500 MB for 1 GB capture; ≤ 100 ms Domain_DB search at 100K records.

---

## Task Dependency Graph

```json
{
  "waves": [
    { "id": 0, "tasks": ["1.1"] },
    { "id": 1, "tasks": ["1.2", "1.3", "1.4"] },
    { "id": 2, "tasks": ["1.5"] },
    { "id": 3, "tasks": ["1.6"] },
    { "id": 4, "tasks": ["1.7"] },
    { "id": 5, "tasks": ["1.8", "1.9"] },
    { "id": 6, "tasks": ["2.1", "2.2"] },
    { "id": 7, "tasks": ["2.3"] },
    { "id": 8, "tasks": ["2.4", "2.5", "2.6"] },
    { "id": 9, "tasks": ["2.7"] },
    { "id": 10, "tasks": ["2.8", "2.9"] },
    { "id": 11, "tasks": ["2.10"] },
    { "id": 12, "tasks": ["2.11", "2.12", "2.13"] },
    { "id": 13, "tasks": ["2.14"] },
    { "id": 14, "tasks": ["2.14b", "2.15"] },
    { "id": 15, "tasks": ["2.16", "2.17", "2.18"] },
    { "id": 16, "tasks": ["2.19"] },
    { "id": 17, "tasks": ["3.1"] },
    { "id": 18, "tasks": ["3.2", "3.3"] },
    { "id": 19, "tasks": ["3.4", "3.5"] },
    { "id": 20, "tasks": ["3.6", "3.7"] },
    { "id": 21, "tasks": ["3.8", "3.9"] },
    { "id": 22, "tasks": ["3.10", "3.10a", "3.10b"] },
    { "id": 23, "tasks": ["3.11", "3.12", "3.13"] },
    { "id": 24, "tasks": ["3.14"] },
    { "id": 25, "tasks": ["3.15"] },
    { "id": 26, "tasks": ["3.15b"] },
    { "id": 27, "tasks": ["3.16"] },
    { "id": 28, "tasks": ["3.16b"] },
    { "id": 29, "tasks": ["3.17"] },
    { "id": 30, "tasks": ["3.18"] },
    { "id": 31, "tasks": ["4.1"] },
    { "id": 32, "tasks": ["4.2", "4.3"] },
    { "id": 33, "tasks": ["4.4", "4.5"] },
    { "id": 34, "tasks": ["4.6", "4.7", "4.8", "4.9"] },
    { "id": 35, "tasks": ["4.10"] },
    { "id": 36, "tasks": ["4.11"] },
    { "id": 37, "tasks": ["5.1"] },
    { "id": 38, "tasks": ["5.2", "5.3", "5.4", "5.5"] },
    { "id": 39, "tasks": ["5.6", "5.7", "5.8", "5.9", "5.10", "5.11", "5.12"] },
    { "id": 40, "tasks": ["5.13"] },
    { "id": 41, "tasks": ["5.14"] },
    { "id": 42, "tasks": ["5.15"] },
    { "id": 43, "tasks": ["6.1", "6.2"] },
    { "id": 44, "tasks": ["6.3"] },
    { "id": 45, "tasks": ["6.4", "6.5"] },
    { "id": 46, "tasks": ["6.6"] },
    { "id": 47, "tasks": ["6.7", "6.8"] },
    { "id": 48, "tasks": ["6.9"] },
    { "id": 49, "tasks": ["6.10", "6.11"] },
    { "id": 50, "tasks": ["6.12", "6.13"] },
    { "id": 51, "tasks": ["6.14"] },
    { "id": 52, "tasks": ["6.15", "6.16"] },
    { "id": 53, "tasks": ["6.17", "6.18"] },
    { "id": 54, "tasks": ["6.19"] },
    { "id": 55, "tasks": ["6.20", "6.21"] },
    { "id": 56, "tasks": ["6.22"] },
    { "id": 57, "tasks": ["6.23"] },
    { "id": 58, "tasks": ["7.1", "7.2"] },
    { "id": 59, "tasks": ["7.3", "7.4", "7.5"] },
    { "id": 60, "tasks": ["7.6", "7.7", "7.8"] },
    { "id": 61, "tasks": ["7.9"] },
    { "id": 62, "tasks": ["7.10"] },
    { "id": 63, "tasks": ["7.11", "7.12", "7.13", "7.14"] },
    { "id": 64, "tasks": ["7.15"] },
    { "id": 65, "tasks": ["7.16"] },
    { "id": 66, "tasks": ["8.1", "8.2", "8.3", "8.4", "8.5", "8.6"] },
    { "id": 67, "tasks": ["8.7"] },
    { "id": 68, "tasks": ["8.8", "8.9"] }
  ]
}
```
