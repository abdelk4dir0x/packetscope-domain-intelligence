# Design Document: PacketScope Domain Intelligence & IP-to-Domain Correlation Engine

## Overview

The Domain Intelligence module is a forensic-grade analysis layer for PacketScope that correlates raw IP addresses with domain names extracted from DNS, TLS, HTTP, and QUIC traffic. It operates entirely offline, integrates with PacketScope's existing packet, host, flow, timeline, and finding models, and links every domain association back to the exact packet bytes that produced it.

The module's core design contracts are:

- **Evidence-first**: every domain-to-IP association carries an `EvidenceReference` pointing to packet number, byte offset, and timestamp.
- **No fabrication**: the system never invents or infers domain names beyond what the wire data contains.
- **Source separation**: evidence from DNS, TLS SNI, HTTP Host, and PTR records is never merged into a single claim.
- **Deterministic**: identical input always produces identical output with no wall-clock time or randomness.
- **Read-only**: PCAP/PCAPNG files are never modified.
- **Defensive**: malformed, truncated, or adversarial input never crashes, hangs, or corrupts state.

---

## Architecture

### High-Level Component Diagram

```mermaid
flowchart TD
    subgraph Ingestion["Ingestion Layer"]
        A[PCAP / PCAPNG File]
        B[CaptureReader\nStreaming I/O]
    end

    subgraph Reassembly["Reassembly Layer"]
        C[IP Frag Reassembler]
        D[TCP Stream Reassembler]
    end

    subgraph Extraction["Extraction Layer"]
        E[DNS Extractor]
        F[TLS / QUIC Extractor]
        G[HTTP Extractor]
    end

    subgraph Normalization["Normalization Layer"]
        H[Domain Normalizer\nIDNA / Punycode / lowercase]
    end

    subgraph Correlation["Correlation Layer"]
        I[Correlation Engine\n4-class confidence model]
    end

    subgraph Storage["Storage Layer"]
        J[Domain DB\nIndexed mapping records]
        K[PacketScope Core\nPacket / Host / Flow / Finding]
    end

    subgraph Detection["Detection Layer"]
        L[Detection Engine\nDGA, tunneling, beaconing, etc.]
    end

    subgraph UI["UI Layer"]
        M[Overview Dashboard]
        N[Packet Explorer]
        O[Domain Investigation Page]
        P[Communication Intelligence View]
        Q[Network Graph]
        R[Explanation Layer]
    end

    A --> B
    B --> C
    B --> D
    C --> E
    C --> F
    C --> G
    D --> E
    D --> F
    D --> G
    E --> H
    F --> H
    G --> H
    H --> I
    I --> J
    J --> K
    J --> L
    L --> K
    J --> M
    J --> N
    J --> O
    J --> P
    J --> Q
    J --> R
```

### Pipeline Stages

The module processes a capture file through six sequential stages:

1. **Ingestion** – Stream PCAP/PCAPNG blocks; decode link-layer headers; emit raw packets with metadata.
2. **Reassembly** – Reconstruct IP fragments and TCP streams; emit complete datagrams and byte streams.
3. **Extraction** – Decode DNS, TLS/QUIC, and HTTP from reassembled data; emit typed observations.
4. **Normalization** – Canonicalize every domain name; store original alongside canonical form.
5. **Correlation** – Match DNS observations, TTL windows, host identity, and direct evidence; assign Confidence_Class.
6. **Detection** – Evaluate all detection rules over the populated Domain_DB; emit findings.

UI reads from the Domain_DB and the PacketScope core models after all analysis stages complete (or as streaming progress updates during processing).

---

## Components and Interfaces

### CaptureReader

Responsible for streaming packets out of PCAP and PCAPNG files. Reads one block at a time to bound memory.

```
interface CaptureReader {
    open(path: FilePath): Result<CaptureSession, ParseError>
    nextPacket(session: CaptureSession): Result<RawPacket | EndOfCapture, ParseError>
    close(session: CaptureSession): void
}
```

Emits `RawPacket` records containing: packet number, capture timestamp (from file), interface index, link type, original length, captured length, and raw bytes. Never modifies the source file.

On truncation, unrecognized block types, or corrupt magic numbers, it emits a `ParseError` with the byte offset and continues to the next block.

**Classic PCAP truncation**: PCAP has no block framing. On truncation or corruption, emits `ParseError { Truncated, byteOffset }` and halts processing of that file. Already-read packets are retained.

**PCAPNG Simple Packet Blocks (SPB)**: SPBs carry no timestamp field. The parser records `captureTimestamp` as null/absent for SPB-sourced packets and does NOT fabricate a timestamp. The packet still receives a packet number and byte offset.

**PCAPNG timestamp resolution**: reads `if_tsresol` from the Interface Description Block (IDB). Defaults to microsecond resolution when `if_tsresol` is absent, per the PCAPNG specification.

### IP Fragmentation Reassembler

Buffers IPv4 (MF flag / non-zero fragment offset) and IPv6 (Fragment extension header) fragments, keyed by `(src_ip, dst_ip, protocol, identification)`. Delivers complete datagrams downstream. For IPv6 extension headers (Hop-by-Hop, Destination Options, Routing) it parses and skips to the upper-layer payload.

Applies first-fragment-wins on overlap. Records a warning on content-differing overlaps. Discards partial datagrams on timeout or memory limit and records the incomplete event.

### TCP Stream Reassembler

Maintains per-stream state keyed by `(srcIp, srcPort, dstIp, dstPort, connectionInstance)`. Buffers out-of-order segments, deduplicates retransmissions, applies first-segment-wins on overlapping sequence ranges. Enforces a configurable maximum number of concurrent open streams.

**Stream keying**: streams are keyed on `(srcIp, srcPort, dstIp, dstPort, connectionInstance)`. `connectionInstance` is incremented each time a new SYN is observed on the same 4-tuple after a FIN or RST, to handle port reuse correctly.

**Sequence wraparound**: segment ordering uses modular 32-bit arithmetic (consistent with RFC 1323) to correctly handle sequence numbers near 0xFFFFFFFF rollover.

**Configurable overlap policy**: the overlap resolution policy is configurable — `first-segment-wins` (default) or `last-segment-wins`. The active policy is recorded in every `OverlapEvent` for auditability.

**Deterministic eviction**: when `maxConcurrentStreams` is reached, the stream with the oldest `lastActivityTimestamp` is evicted (least-recently-updated). This is deterministic: identical input always evicts the same stream. An `IncompleteReassembly { reason: "evicted: concurrent stream limit" }` event is recorded.

On timeout or memory limit, marks the stream incomplete, records the reason, and delivers buffered data to extractors for best-effort parsing.

### DNS Extractor

Processes UDP/TCP port 53, mDNS (UDP 5353), and LLMNR (UDP 5355). For TCP DNS, strips the two-byte length prefix before parsing. For multi-segment TCP DNS, waits for stream reassembly.

Outputs `DnsObservation` records. Preserves raw wire-format bytes alongside each record. Detects and aborts on compression pointer loops (maximum 128 pointer hops). On malformed input emits a `DnsParseError` and continues.

### TLS/QUIC Extractor

Processes TLS ClientHello records on any port (not just 443), extracting SNI, ALPN, TLS version, cipher suites, and extensions. For ClientHellos spanning multiple TCP segments, waits for reassembly. Computes JA3 and JA4 hashes where implemented.

For QUIC Initial packets, attempts to extract the embedded TLS ClientHello after removing QUIC header protection. Records QUIC version and any limitations.

On ECH: records ECH presence, marks SNI as "encrypted", does not attempt decryption.
On absent SNI: marks absent, does not fabricate.
On oversized/anomalous length fields: rejects, records anomaly, continues.

### HTTP Extractor

For HTTP/1.1: parses request line and headers from TCP stream bytes, extracts Host header.
For HTTP/2 cleartext (h2c): parses HEADERS frames with HPACK decompression, extracts `:authority` pseudo-header. Labels observation `HTTP2_Authority`.
For HTTP/2 over TLS without key log: records stream as "HTTP/2 over TLS, :authority not available without key log". Does NOT fabricate a host value.
For HTTP/3 / TLS sessions with an imported KeyLogFile: attempts QPACK-compressed HEADERS extraction from decrypted QUIC streams, sets `evidenceType: HTTP3_Authority`. Without a key log, records observation as "unavailable: requires key log".
The module functions fully without a key log. Key log import is strictly optional enrichment.

Module configuration includes `keyLogFilePath: Option<FilePath>`.

### Internal_Host Resolution

The module identifies Internal_Hosts through the following steps, applied in order:

1. An IP address is an Internal_Host if it falls within any configured `internalCIDR` range (IPv4 or IPv6).
2. When DHCP traffic is present in the capture, DHCP lease records are parsed to associate hostnames with IPs in configured CIDR ranges; results are labelled "DHCP-derived hostname".
3. IPv6 temporary privacy addresses (RFC 4941) are flagged as potentially belonging to the same Internal_Host as the stable address on the same /64 prefix. This ambiguity is surfaced to the analyst and is never silently resolved.
4. When NAT indicators are detected (RFC1918 source IPs in outbound flows, or multiple internal IPs sharing one observed external IP), a "NAT detected" annotation is recorded on affected flows. Distinct internal hosts are never merged.
5. When no `internalCIDR` is configured, all hosts are classified "unknown classification" and the analyst is informed via a Dashboard notice.

### Domain Normalizer

Applies transformations in this order:
1. Lowercase all ASCII labels.
2. Remove trailing dot.
3. If labels contain `xn--` prefix: store both Punycode form and decoded Unicode form.
4. If labels contain non-ASCII characters: IDNA-encode to Punycode, store both forms.

Preserves the original observed string in every record. The canonical form is the result after all transformations. Idempotent: `normalize(normalize(s)) == normalize(s)` for all valid inputs.

### Correlation Engine

Assigns one of four `ConfidenceClass` values per IP-to-domain mapping:

| Class | Trigger condition |
|---|---|
| `Direct_Observation` | HTTP Host / HTTP2+3 `:authority` / TLS SNI extracted from the **identical flow** (srcIp, srcPort, dstIp, dstPort, protocol, connectionInstance) as the connection being attributed |
| `Strong_Correlation` | DNS A/AAAA mapped the IP to this domain + same Internal_Host issued the query + connection timestamp within TTL window |
| `Weak_Correlation` | DNS association exists but host identity or TTL window is absent |
| `Unverified` | No usable evidence for any domain association |

Never merges evidence from different source types into a single claim. Never assigns `Direct_Observation` or `Strong_Correlation` from PTR evidence alone. Records all inputs used for each assignment.

### Detection Engine

Runs entirely offline. Evaluates all rules deterministically over the finalized Domain_DB. Emits `Finding` records labelled as "indicators for analyst review". Rules:

- No preceding DNS (R18.2)
- DGA-like domain heuristic (R18.3)
- DNS tunneling indicators (R18.4)
- Rare / first-seen domain (R18.5)
- SNI vs DNS-resolved IP mismatch (R18.6)
- SNI vs HTTP Host mismatch (R18.7)
- Punycode/IDN lookalike (R18.8)
- Excessive NXDOMAIN rate per host (R18.9)
- Beaconing indicator (R18.10)
- Blocklist / IOC match (R18.11)
- DoT likely (R8.1), DoH likely (R8.2)
- Encrypted DNS (R8.3)

### Domain DB

Indexed, in-process storage (backed by an embedded key-value store or relational engine). Indexes on: IP address, canonical domain, timestamp, Confidence_Class, Internal_Host. Enforces referential integrity: every `EvidenceReference` must resolve to an existing packet in the packet store.

`FlowAttribution` records are indexed by `(canonicalDomain, ipAddress, evidenceSourceType, internalHost, flowId)`. `DomainMappingRecord` is indexed by `(canonicalDomain, ipAddress, evidenceSourceType)` and stores aggregate metadata (firstSeen, lastSeen, all evidenceRefs) but does not hold a single `ConfidenceClass`.

### Explanation Layer

Generates plain-English sentences from stored `DomainMappingRecord` and `Finding` data. Never accesses network. Derives all text from stored evidence. Labels inferences explicitly.

---

## Data Models

### RawPacket

```
struct RawPacket {
    packetNumber:  u64           // 1-based, matches PCAP/PCAPNG order
    captureTimestamp: Timestamp  // from capture file, never from system clock
    interfaceIndex: u32
    linkType:      LinkType      // Ethernet | SLL | RawIP | ...
    originalLength: u32
    capturedLength: u32
    bytes:         Bytes         // immutable reference to raw captured bytes
}
```

### EvidenceReference

Links any observation or finding back to its source packet bytes.

```
struct EvidenceReference {
    packetNumber:   u64
    byteOffset:     u64      // offset within capture file
    captureTimestamp: Timestamp
    layerOffset:    u16      // offset within packet bytes where the evidence begins
    layerLength:    u16      // byte length of the evidence within the packet
}
```

### DnsObservation

```
struct DnsObservation {
    id:              ObservationId
    sourceType:      DnsSourceType   // DNS | mDNS | LLMNR
    clientIp:        IpAddr
    serverIp:        IpAddr
    transactionId:   u16
    queryName:       DomainString
    queryType:       DnsQType
    responseCode:    DnsResponseCode  // NOERROR | NXDOMAIN | SERVFAIL | ...
    queryTimestamp:   Option<Timestamp>       // null for unsolicited responses (no matching query)
    responseTimestamp: Option<Timestamp>
    answerRecords:   Vec<DnsRR>       // type, value, TTL in order
    cnameChain:      Vec<DnsRR>       // intermediate CNAMEs in order
    flags:           DnsFlags         // unanswered | unsolicited
    rawWireBytes:    Bytes            // original wire-format bytes
    queryEvidence:    Option<EvidenceReference>  // null for unsolicited responses
    responseEvidence: Option<EvidenceReference>  // null for unanswered queries
}
```

### TlsObservation

```
struct TlsObservation {
    id:              ObservationId
    srcIp:           IpAddr
    srcPort:         u16
    dstIp:           IpAddr
    dstPort:         u16
    sni:             SniValue         // Present(name) | Absent | Encrypted(ECH) | Unavailable(reason)
    tlsVersion:      TlsVersion
    alpnValues:      Vec<String>
    ja3Hash:         Option<String>
    ja4Hash:         Option<String>
    captureTimestamp: Timestamp
    evidence:        Vec<EvidenceReference>
    parseStatus:     ParseStatus      // Complete | Partial(reason)
}
```

### HttpObservation

```
struct HttpObservation {
    id:              ObservationId
    version:         HttpVersion      // HTTP11 | HTTP2 | HTTP3
    srcIp:           IpAddr
    srcPort:         u16
    dstIp:           IpAddr
    dstPort:         u16
    hostValue:       String           // raw extracted value
    method:          String
    path:            String
    evidenceType:    HttpEvidenceType // HTTP11_Host | HTTP2_Authority | HTTP3_Authority
    captureTimestamp: Timestamp
    evidence:        Vec<EvidenceReference>
    parseStatus:     ParseStatus
}
```

### DomainString

Carries both forms of a domain name:

```
struct DomainString {
    canonical:   String     // lowercase, no trailing dot, Punycode-encoded if IDN
    original:    String     // exactly as observed on the wire
    unicodeForm: Option<String>   // decoded Unicode if Punycode labels present
}
```

### DomainMappingRecord

The central entity in the Domain_DB:

```
struct DomainMappingRecord {
    id:                MappingId
    domain:            DomainString
    ipAddress:         IpAddr
    // uniqueness key: (canonicalDomain, ipAddress, evidenceSourceType)
    evidenceSourceType: EvidenceSourceType
        // DNS_A | DNS_AAAA | TLS_SNI | HTTP_HOST | HTTP2_AUTHORITY |
        // HTTP3_AUTHORITY | PTR | UserCreated | ImportedIntelligence
    observationsUsed:  Vec<ObservationId>
    internalHosts:     Vec<HostId>
    ttl:               Option<u32>
    observationWindowStart: Option<Timestamp>
    observationWindowEnd:   Option<Timestamp>
    firstSeen:         Timestamp
    lastSeen:          Timestamp
    evidenceRefs:      Vec<EvidenceReference>
    investigationRef:  Option<InvestigationId>
    isUserCreated:     bool
    notes:             Vec<AnalystNote>
    tags:              Vec<Tag>
}
```

### ConfidenceAssignment

Records the full audit trail of how a Confidence_Class was chosen:

```
struct ConfidenceAssignment {
    flowAttributionId:  FlowAttributionId
    assignedClass:      ConfidenceClass
    dnsObservationIds:  Vec<ObservationId>
    directEvidenceIds:  Vec<ObservationId>
    internalHost:       Option<HostId>
    dstIp:              IpAddr
    ttlWindowValid:     bool
    directHostEvidence: bool
    explanation:        String
}
```

### FlowAttribution

Associates a specific flow with a computed ConfidenceClass, stored separately from DomainMappingRecord:

```
struct FlowAttribution {
    id:                  FlowAttributionId
    domain:              DomainString
    ipAddress:           IpAddr
    evidenceSourceType:  EvidenceSourceType
    internalHost:        HostId
    flowId:              FlowId             // 5-tuple + connectionInstance
    confidenceClass:     ConfidenceClass
    confidenceExplanation: String
    observationsUsed:    Vec<ObservationId>
    ttlWindowValid:      bool
    directHostEvidence:  bool
    evidenceRefs:        Vec<EvidenceReference>
}
```

### Finding

```
struct Finding {
    id:              FindingId
    ruleId:          DetectionRuleId
    severity:        Severity      // Info | Low | Medium | High | Critical
    label:           String        // e.g. "DGA-like domain"
    description:     String        // what was observed
    significance:    String        // why it may be significant
    nextSteps:       String        // what analyst should investigate
    affectedDomains: Vec<DomainString>
    affectedIps:     Vec<IpAddr>
    affectedHosts:   Vec<HostId>
    evidenceRefs:    Vec<EvidenceReference>
    isIndicatorOnly: bool          // always true; never a confirmed verdict
    timestamp:       Timestamp
}
```

### AnalystNote / Tag

```
struct AnalystNote {
    id:        NoteId
    targetId:  AnnotationTarget   // domain | ip | host | finding
    text:      String
    createdAt: Timestamp
    updatedAt: Timestamp
}

struct Tag {
    id:       TagId
    targetId: AnnotationTarget
    value:    String
}
```

### DnsRR

```
struct DnsRR {
    name:   DomainString
    rrType: DnsRRType
    ttl:    u32
    rdata:  RData   // IpAddr | DomainString | Bytes (raw for unrecognized types)
}
```

---

## Parsing Pipeline Design

### Stage 1 — Ingestion

```
CaptureFile
  → CaptureReader.stream()
  → Iterator<Result<RawPacket, ParseError>>
```

- Read PCAP global header or PCAPNG Section Header Block to determine byte order and version.
- For PCAPNG: iterate blocks (IDB, EPB, SPB, NRB, etc.); maintain per-interface link-type table.
- Strip VLAN 802.1Q tags and re-expose the inner EtherType.
- On unrecognized block type: emit `ParseError { blockType, byteOffset, reason: "unrecognized block" }`, skip block, continue.
- Assign monotonically increasing `packetNumber` starting at 1 per session.

### Stage 2 — Reassembly

```
RawPacket
  → LinkLayerDecoder           // Ethernet | SLL | RawIP
  → IPv4Decoder / IPv6Decoder
  → [IPFragReassembler]        // only for fragmented datagrams
  → [TcpReassembler]           // only for TCP flows
  → ReassembledDatagram | TcpStreamSegment
```

IP fragment reassembly keyed on `(srcIp, dstIp, protocol, identification)`. Fragments expire after configurable `streamTimeout`. On timeout, discard and emit `IncompleteReassembly` event.

TCP streams keyed on 5-tuple. Buffer out-of-order segments in a gap-tracking structure. Enforce `maxConcurrentStreams`. On first-segment-wins overlap: record `OverlapEvent { streamId, seqRange, droppedBytes }`.

### Stage 3 — Extraction

Each extractor receives `ReassembledDatagram` or `TcpStreamData` and returns `Option<Observation>`:

```
DNS:  port 53 (UDP/TCP), port 5353 (mDNS), port 5355 (LLMNR)
      → DnsObservation

TLS:  detect TLS record header (0x16 0x03 xx), parse ClientHello
      → TlsObservation

HTTP: detect "HTTP/" version prefix on TCP stream, or HTTP/2 preface
      → HttpObservation
```

Each extractor enforces:
- Maximum record size (configurable `maxPacketAlloc`)
- Maximum recursion depth for nested structures
- Operation budget per message (configurable `maxParsingSteps` or `maxParsingBytes` — step/byte count, not wall-clock time); on exhaustion emits `BudgetExceeded` event and continues with next input unit
- Stack depth limit

On any limit exceeded or malformed input: emit typed `ParseError`, mark observation as `Partial(reason)`, continue.

### Stage 4 — Normalization

All domain strings from all extractors pass through the `DomainNormalizer`:

```
raw string → lowercase → strip trailing dot
           → if xn-- present: decode Punycode, store both
           → if non-ASCII: IDNA-encode to Punycode, store both
           → DomainString { canonical, original, unicodeForm }
```

The normalizer is a pure function. It is applied exactly once per observed domain string. Idempotence is enforced: `normalize(normalize(s))` must equal `normalize(s)`.

### Stage 5 — Correlation

The Correlation Engine processes the finalized Domain_DB (or processes incrementally during streaming):

```
for each flow F (srcIp, srcPort, dstIp, dstPort, protocol, connectionInstance):
    1. Collect TlsObservations where flow 5-tuple + connectionInstance match F AND sni is Present
    2. Collect HttpObservations where flow 5-tuple + connectionInstance match F AND hostValue non-empty
    3. Collect DnsObservations where A/AAAA rdata == F.dstIp
                                AND same internalHost issued the query
                                AND F.connectionTimestamp within effectiveTTL window
       (effectiveTTL = minimum TTL across the full CNAME chain)
    4. For each domain evidence found:
       a. TLS SNI or HTTP Host on same flow → Direct_Observation
       b. DNS match + same host + within effectiveTTL window → Strong_Correlation
       c. DNS match exists but host or TTL window absent → Weak_Correlation
       d. No usable evidence → Unverified
    5. Write FlowAttribution record for each (flow, domain, evidenceSource) assignment
    6. Upsert DomainMappingRecord keyed on (canonicalDomain, ipAddress, evidenceSourceType);
       update firstSeen/lastSeen; DO NOT store a single ConfidenceClass on the record
```

The TTL window is computed as: `observationWindowStart = responseTimestamp`, `observationWindowEnd = responseTimestamp + ttl_seconds`.

### Stage 6 — Detection

All rules execute deterministically over the finalized Domain_DB and packet store:

```
for each rule R in DetectionRuleSet:
    matches = R.evaluate(domainDB, packetStore)
    for each match M:
        emit Finding {
            ruleId: R.id,
            isIndicatorOnly: true,
            evidenceRefs: M.evidenceRefs,
            ...
        }
```

Rules are pure functions of the stored data with no randomness or time-dependency.

---

## Correlation Flow for the 4-Class Confidence Model

```mermaid
flowchart TD
    Start([IP Address + Internal Host\n+ Connection Timestamp])
    
    DirectEvidence{TLS SNI or HTTP Host\non same connection?}
    HasDns{DNS A/AAAA maps\nthis IP to a domain?}
    SameHost{DNS query from\nsame Internal_Host?}
    InWindow{Connection within\nTTL Observation_Window?}

    DO([Direct_Observation])
    SC([Strong_Correlation])
    WC([Weak_Correlation])
    UV([Unverified])

    Start --> DirectEvidence
    DirectEvidence -- Yes --> DO
    DirectEvidence -- No --> HasDns
    HasDns -- No --> UV
    HasDns -- Yes --> SameHost
    SameHost -- Yes --> InWindow
    SameHost -- No --> WC
    InWindow -- Yes --> SC
    InWindow -- No --> WC
```

**Constraints enforced at each step:**
- PTR evidence is never the basis for `Direct_Observation` or `Strong_Correlation`.
- Evidence from different source types is never merged into a single claim.
- Every assignment records all observation IDs and the human-readable explanation.
- Same inputs always produce the same class (determinism).
- `Strong_Correlation` requires only: DNS A/AAAA match, same Internal_Host, and connection within TTL window. No additional corroborating evidence condition applies.

---

## Test Infrastructure Design

### Synthetic PCAP Generator

A purpose-built tool (Phase 1 deliverable) that generates PCAP/PCAPNG files from declarative test scenarios. It is used to produce golden test fixtures with known expected outputs.

```
struct TestScenario {
    interfaces:    Vec<InterfaceSpec>
    packets:       Vec<PacketSpec>
    expectedDns:   Vec<ExpectedDnsObservation>
    expectedTls:   Vec<ExpectedTlsObservation>
    expectedHttp:  Vec<ExpectedHttpObservation>
    expectedMappings: Vec<ExpectedDomainMapping>  // domain + ip + expectedClass
    expectedFindings: Vec<ExpectedFinding>
}
```

Scenarios cover:
- Normal DNS A/AAAA with CNAME chains
- DNS with TTL boundaries (connection before/after TTL expiry)
- TLS SNI absent, present, ECH
- HTTP Host header, HTTP/2 `:authority`
- mDNS, LLMNR
- Fragmented IP datagrams
- Out-of-order TCP segments
- Malformed/truncated DNS messages
- Compression pointer loops
- DGA-like domains, beaconing patterns, DNS tunneling
- VLAN-tagged frames, multiple PCAPNG interfaces

### Expected Results Files

Each scenario has a companion `.expected.json` file:

```json
{
  "scenarioId": "dns-cname-chain-ttl",
  "domainMappings": [
    {
      "domain": "cdn.example.com",
      "ip": "1.2.3.4",
      "confidenceClass": "Strong_Correlation",
      "evidenceSourceType": "DNS_A"
    }
  ],
  "findings": [],
  "parseErrors": []
}
```

The test harness runs the pipeline on the generated PCAP and diffs actual output against the expected file. Any deviation is a test failure.

### Property-Based Testing Approach

The module uses a property-based testing library (e.g., `proptest` for Rust, `hypothesis` for Python, `fast-check` for TypeScript) to generate random inputs and verify invariants across many iterations (minimum 100 per property).

Property tests complement the golden PCAP fixtures: golden tests verify specific scenarios, property tests verify universal invariants.

---

## Performance and Scalability Design

### Streaming I/O

The `CaptureReader` processes PCAP/PCAPNG files as a byte stream. At no point is the entire file loaded into memory. The maximum memory footprint is bounded by:
- Reassembly buffer: `maxConcurrentStreams × maxStreamBuffer`
- DNS observation store: `maxDnsObservationsPerSession`
- Domain record store: `maxDomainRecordsPerSession`

All limits are configurable.

### Indexed Storage

The Domain_DB backend uses an embedded database (e.g., SQLite) with indexes on:
- `ip_address` (for correlation lookups)
- `canonical_domain` (for domain investigation pivots)
- `first_seen`, `last_seen` (for time-range filtering)
- `confidence_class` (for filtering by quality)
- `internal_host_id` (for per-host views)

### Pagination and Virtual Scrolling

The Packet_Explorer queries the packet store in pages (default 500 rows per page). The UI renders only visible rows. Total count queries use indexed aggregates rather than full scans.

### Background Processing

Large captures run the full pipeline in a background worker with progress events pushed to the UI. The UI shows a progress bar with:
- Packets read / total estimated
- Streams open / streams closed
- DNS observations extracted
- Domain records created

### Performance Thresholds

The design targets:
- ≥ 50,000 packets/second ingestion on a modern workstation
- ≤ 60 seconds to process a 1 GB capture file (excluding UI render time)
- ≤ 500 MB resident memory for a 1 GB capture file
- Full-text domain search response in ≤ 100 ms on a 100,000-record Domain_DB

These thresholds are documented as the validated performance envelope and are tested in the Phase 7 performance suite.

---

## Security Hardening Design

### Input Validation and Bounds

| Component | Limit | Action on Exceeded |
|---|---|---|
| Packet allocator | Configurable `maxPacketAlloc` | Reject packet, record anomaly |
| DNS compression pointer hops | 128 | Discard message, record "pointer loop" |
| DNS message size | 65,535 bytes (RFC limit) | Reject, record |
| Recursive parsing depth | Configurable `maxRecursionDepth` | Abort recursion, record anomaly |
| TCP stream buffer | Configurable `maxStreamBuffer` per stream | Mark stream incomplete, discard |
| Concurrent open streams | Configurable `maxConcurrentStreams` | Drop oldest or reject new |
| DNS observations per session | Configurable | Reject new, record |
| Domain records per session | Configurable | Reject new, record |
| Operation budget per parse | Configurable `maxParsingSteps` or `maxParsingBytes` (step/byte count, not wall-clock time) | Emit `BudgetExceeded` event, continue with next input unit |
| Stack depth | Configurable `maxStackDepth` | Abort, record |

### String Sanitization

All attacker-controlled strings (domain names, HTTP headers, TLS SNI values, PCAPNG custom options) are sanitized before:
- Storage in the Domain_DB (strip null bytes, enforce UTF-8, length cap)
- Display in any UI component (HTML-escape or use safe text node rendering to prevent XSS)
- Inclusion in export files (format-specific escaping)

The sanitizer runs as the final step in the normalization pipeline and also at the UI render boundary.

### Telemetry and Network

No outbound connections during core analysis. The module has no telemetry, no update checks, no license calls. Online reverse DNS is a strict opt-in gated by an explicit analyst action. All configured DoH resolver IPs are stored locally.

### Determinism Enforcement

All analysis operations exclude:
- System wall-clock time (all timestamps from packet capture data)
- Random number generators
- Hash map iteration order (use sorted or ordered collections where output order matters)
- Thread scheduling non-determinism (the pipeline is single-threaded for deterministic ordering, with parallelism only within bounded worker pools where ordering is re-imposed before output)

> Operation budgets are expressed as byte or step counts, never as wall-clock time, to preserve determinism across machines and load conditions.

---

## Integration Points with PacketScope Core

### Extending Core Models

The module extends PacketScope's existing models rather than duplicating them:

| PacketScope Core Model | Extension |
|---|---|
| `Packet` | Add `domainEnrichment: Option<DomainEnrichment>` field |
| `Host` | Add `domainAssociations: Vec<DomainMappingId>` field |
| `Flow` | Add `detectedProtocol: Option<AppProtocol>` and `domainAssociations: Vec<DomainMappingId>` |
| `Finding` | Reused directly; `Finding` records emitted by Detection Engine are stored in PacketScope's finding model |
| `Timeline` | DNS observations, TLS connections, HTTP requests added as typed timeline events |

### Navigation and Pivoting

The module registers pivot handlers for all core entity types:

```
PacketScope.registerPivot("domain → packets", (domain) → filterPacketsByDomain(domain))
PacketScope.registerPivot("domain → host",    (domain) → hostsForDomain(domain))
PacketScope.registerPivot("ip → domain",      (ip) → mappingsForIp(ip))
PacketScope.registerPivot("finding → packets",(finding) → packetsForFinding(finding))
```

The three-click journey (Dashboard → suspicious domain → raw packets) is enforced by the navigation model: Dashboard widget links directly to Domain_Investigation_Page with pre-applied filter; Domain_Investigation_Page has a "Show packets" action on each evidence row.

### Search and Filter Integration

Domain observations are indexed in PacketScope's global search index with the following fields:
- canonical domain name
- original observed domain name
- IP address
- evidence source type
- confidence class label
- finding labels

---

## Error Handling

### Structured Error Types

All components return typed results, never unhandled exceptions:

```
enum ParseError {
    Truncated { component, byteOffset, reason },
    Malformed { component, byteOffset, reason },
    CompressionLoop { messageOffset, hopCount },
    OversizedField { field, actualSize, maxSize },
    RecursionLimitExceeded { depth, limit },
    BudgetExceeded { component, stepsOrBytesUsed, limit },
    UnrecognizedBlockType { blockType, byteOffset },
    MemoryLimitExceeded { component, bytesRequested, limit },
}

enum ReassemblyEvent {
    Incomplete { reason: "timeout" | "memory limit exceeded" | "evicted: concurrent stream limit", fragmentKey },
    OverlapDetected { streamId, seqRange, policy: OverlapPolicy },  // OverlapPolicy: FirstWins | LastWins
}
```

### Error Propagation Rules

1. A parse error on packet N never affects processing of packet N+1.
2. A parse error is always recorded with enough context to locate the source (component, offset, reason).
3. The UI surfaces error counts in the Dashboard parse statistics widget.
4. Errors are included in all export formats.
5. No error causes an unhandled exception, process crash, or indefinite hang.

### Partial Observations

When an extractor can recover some fields but not all, it emits a `Partial` observation with:
- `parseStatus: Partial(reason)`
- All successfully extracted fields populated
- Failed fields left as `None`

Partial observations are stored and displayed with a "partial parse" indicator. They participate in correlation only where their extracted fields are sufficient.

---

## Testing Strategy

### Unit Tests

Unit tests cover specific examples, error conditions, and edge cases:

- Parser: known-good PCAP/PCAPNG fixtures with verified output
- DNS Extractor: CNAME chain reconstruction, NXDOMAIN, SERVFAIL, mDNS, LLMNR
- TLS Extractor: SNI present, SNI absent, ECH, JA3/JA4 computation
- HTTP Extractor: HTTP/1.1 Host, HTTP/2 :authority header
- Normalizer: lowercase, trailing dot, Punycode round-trip, IDNA encoding
- Correlation Engine: each of the four confidence classes with minimal examples
- Detection Engine: each rule fires on a crafted positive case; no false positive on clean traffic
- Export: JSON output matches expected schema; PDF/HTML/CSV include all required fields

### Property-Based Tests

Property tests verify universal invariants across randomly generated inputs (minimum 100 iterations per property). See Correctness Properties section for the full list.

### Integration Tests

Integration tests use synthetic PCAPs generated by the synthetic PCAP generator:
- Full pipeline from file read through Domain_DB population
- UI pivot paths: Dashboard → Domain Investigation Page → Raw Packets
- Export round-trip: export JSON → re-import structure → verify all fields preserved

### Performance Tests (Phase 7)

- 1 GB capture file processed within threshold
- Memory usage bounded under sustained load
- Packet_Explorer pagination renders ≥ 10,000 rows without UI freeze
- Domain search returns in ≤ 100 ms at 100,000 records

### Adversarial / Fuzzing Tests (Phase 7)

- Feed random bytes as PCAP files; verify no crash or hang
- Feed pathological DNS messages (maximum-depth CNAME chains, compression loops, oversized labels)
- Feed TCP streams with maximum overlap and out-of-order segments
- Verify all fuzzing inputs produce either a valid output or a structured error

---

## Validation and Cross-Verification Design

The module satisfies Requirement 28 through the following validation infrastructure:

**Scenario catalog (R28.1)**: at least 60 synthetic PCAP scenarios with companion `.expected.json` files, covering all F1–F7 test categories. Expected results are derived from scenario design, not copied from program output.

**Reference tool cross-check (R28.2)**: where `tshark` or `Zeek` is available in the build environment, at least one synthetic capture is processed by both the module and the reference tool. DNS query/answer sets, SNI values, and HTTP Host values are compared. Any discrepancy is documented with an explanation.

**Coverage reporting (R28.3)**: line and branch coverage is measured for parsers, normalizer, correlation engine, and detection rule logic after each phase. Target: ≥ 90% per subsystem. Actual values are reported honestly in the Phase 8 final report.

**Mutation testing (R28.4)**: four targeted mutations are applied sequentially — inverted TTL window boundary, dropped DNS A/AAAA record, skipped normalizer lowercase step, Direct_Observation misassigned as Strong_Correlation. Each mutation must cause at least one existing test to fail; failures are documented if none are caught.

**Determinism check (R28.7)**: 5 capture files are each analyzed twice. The canonical JSON export from each pair of runs is diffed. Any divergence is a test failure.

**Offline suite (R28.6)**: the full test suite is run with network access disabled. Online-only features are mocked. All tests must pass.

**Traceability report (R28.5)**: produced in Phase 8 as a table mapping R1.1–R28 to implementing component, validating test/property, and pass/fail status.

---

## Correctness Properties

*A property is a characteristic or behavior that should hold true across all valid executions of a system — essentially, a formal statement about what the system should do. Properties serve as the bridge between human-readable specifications and machine-verifiable correctness guarantees.*

### Property 1: Parser Robustness

*For any* byte sequence passed to any Parser component, the parser SHALL either produce a valid structured output or a structured error record, and SHALL never raise an unhandled exception, hang indefinitely, or consume unbounded memory.

**Validates: Requirements 21.7**

### Property 2: Domain Normalizer Idempotence

*For any* domain name string `s`, applying the normalization function twice produces the same result as applying it once: `normalize(normalize(s)) == normalize(s)`.

**Validates: Requirements 9.7**

### Property 3: DNS Extraction Completeness and No-Fabrication

*For any* valid DNS response message `m`, the set of A/AAAA records extracted by the DNS Extractor contains exactly the records present in `m` — neither omitting any record nor adding records not present in `m`.

**Validates: Requirements 25.3**

### Property 4: Normalizer Round-Trip Fidelity

*For any* domain name string `s` that is valid per RFC 1035 and RFC 5891, applying the normalizer's canonical form function and then recovering the original form yields a value equivalent to `s`.

**Validates: Requirements 25.4**

### Property 5: Correlation Engine Determinism

*For any* IP-to-domain mapping record `m` and any set of input observations, the Correlation Engine assigns the same `ConfidenceClass` given identical input evidence regardless of when or how many times it is invoked.

**Validates: Requirements 11.9, 22.1**

### Property 6: Full-Pipeline Determinism

*For any* PCAP or PCAPNG input file `f`, running the full Domain Intelligence pipeline on `f` twice with the same configuration produces a canonical JSON export with identical Domain_DB contents, identical findings, and identical Confidence_Class assignments. "Identical" is verified by comparing the canonical JSON export, not raw database file bytes.

**Validates: Requirements 22.1**

### Property 7: Detection Engine Determinism

*For any* input Domain_DB state, the Detection Engine evaluates all rules and produces the same set of findings on every invocation.

**Validates: Requirements 18.13**

### Property 8: EvidenceReference Validity

*For any* `DomainMappingRecord` stored in the Domain_DB, every `EvidenceReference` it contains resolves to an existing packet in the packet store with a matching packet number, byte offset, and timestamp.

**Validates: Requirements 10.5, 10.6, 24.5**

### Property 9: No Domain Fabrication

*For any* input capture file, every domain name appearing in any `DomainMappingRecord` with `isUserCreated = false` was directly extracted from a DNS, TLS, or HTTP observation present in that capture; no domain name is invented, inferred, or copied from outside the capture data.

**Validates: Requirements 5.3, 5.4, 5.9, 7.3, 13.2, 20.5**

### Property 10: Confidence Class Validity

*For any* `DomainMappingRecord` m, the assigned `ConfidenceClass` is exactly one of `{Direct_Observation, Strong_Correlation, Weak_Correlation, Unverified}`, and the class is consistent with the evidence recorded in the accompanying `ConfidenceAssignment` audit record.

**Validates: Requirements 11.1, 11.6**

### Property 11: PTR Evidence Exclusion from High Confidence

*For any* `DomainMappingRecord` m whose sole evidence source is `PTR` (reverse DNS), the assigned `ConfidenceClass` is neither `Direct_Observation` nor `Strong_Correlation`.

**Validates: Requirements 11.8**

### Property 12: Normalizer Original Preservation

*For any* domain name string `s` that passes through the normalizer, the resulting `DomainString` record preserves `s` exactly in its `original` field, regardless of what transformations were applied to produce the `canonical` field.

**Validates: Requirements 9.5, 25.2**


### Property 13: TCP Stream Reassembly Order Independence (Non-Conflicting Segments)

*For any* TCP stream whose segments arrive in any permutation and whose **overlapping byte ranges carry identical data**, the reassembled byte stream is identical to the stream produced when segments arrive in-order.

This property does not hold when overlapping segments carry **conflicting data**. In that case, the first-wins (or configured) policy is applied deterministically by packet number order in the capture file, not by delivery order to the reassembler.

**Validates: Requirements R3.1, R3.2, R3.7**

### Property 14: JSON Export Round-Trip Fidelity

*For any* Domain_DB state, exporting the full investigation to JSON and then parsing the resulting JSON structure produces a representation with identical `ConfidenceClass` values, identical evidence source types, and identical `EvidenceReference` fields for every `DomainMappingRecord`.

**Validates: Requirements 20.3**

### Property 15: Network Graph No-False-Edge

*For any* network graph rendered from a Domain_DB, no edge is rendered that implies a DNS answer proves a given connection belongs to a specific domain when the destination IP is simultaneously associated with more than one domain in the Domain_DB and no additional direct evidence (TLS SNI or HTTP Host) disambiguates which domain the connection belongs to, or when the connection timestamp falls outside the TTL-bounded `Observation_Window` of the DNS response.

**Validates: Requirements 17.6**

---

## Delivery Phase Mapping

| Phase | Scope | Key Deliverables |
|---|---|---|
| Phase 1 | Foundation | Data model definitions, test infrastructure, synthetic PCAP generator, expected-results schema, Internal_Host model (R27), validation infrastructure setup (R28.1 scenario catalog framework) |
| Phase 2 | Ingestion + Reassembly + DNS | CaptureReader, IP/TCP Reassembler, DNS Extractor, DNS unit and property tests |
| Phase 3 | TLS/HTTP/QUIC + Normalization + Domain_DB | TLS Extractor, HTTP Extractor, Domain Normalizer, Domain_DB backend with indexes |
| Phase 4 | Correlation | Correlation Engine, 4-class confidence assignment, audit trail, correlation property tests |
| Phase 5 | Detection | Detection Engine with all 12+ rules, beaconing and DGA heuristics, blocklist support |
| Phase 6 | UI | Dashboard, Packet Explorer, Domain Investigation Page, Communication Intelligence View, Network Graph, Explanation Layer, Export (PDF/HTML/CSV/JSON) |
| Phase 7 | Hardening | Adversarial fuzzing, performance benchmarks, security review, memory/CPU limit tuning |
| Phase 8 | Documentation | Performance envelope doc, analyst user guide, developer API docs, final integration report, R28 traceability report, cross-verification results (R28.2), coverage report (R28.3), mutation test results (R28.4) |
