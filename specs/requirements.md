# Requirements Document

## Introduction

PacketScope Domain Intelligence is a forensic-grade network analysis module that correlates raw IP addresses with DNS, TLS, HTTP, QUIC, and local intelligence to reveal domain identities. The module enables analysts to understand what happened at a glance, investigate interactively, and trace every domain association back to its original packet evidence.

The module operates offline-first: all core functionality works without network access, and optional online lookups (such as reverse DNS PTR queries) are disabled by default. It integrates with PacketScope's existing packet, host, flow, timeline, and finding models, and supports both PCAP and PCAPNG capture formats across IPv4 and IPv6.

---

## Glossary

- **PacketScope**: The parent network forensics application into which this module integrates.
- **Domain_Intelligence_Module**: The system described in this specification.
- **Parser**: The component responsible for decoding raw packet bytes into structured protocol records.
- **Reassembler**: The component that reconstructs TCP streams and IP fragments from individual packets.
- **DNS_Extractor**: The sub-component that extracts DNS observations from UDP and TCP packets.
- **TLS_Extractor**: The sub-component that extracts TLS/QUIC handshake observations.
- **HTTP_Extractor**: The sub-component that extracts HTTP/1.1, HTTP/2, and HTTP/3 header observations.
- **Normalizer**: The component that applies canonical domain normalization rules.
- **Correlation_Engine**: The component that assigns confidence classes to IP-to-domain associations.
- **Domain_DB**: The domain intelligence database storing all mapping records.
- **Detection_Engine**: The rule-based, offline component that identifies suspicious patterns.
- **Dashboard**: The overview UI screen for a capture session.
- **Packet_Explorer**: The enriched packet list UI screen.
- **Domain_Investigation_Page**: The per-domain detail UI screen.
- **Network_Graph**: The domain-aware network graph UI screen.
- **Explanation_Layer**: The plain-English narrative component.
- **Analyst**: The human user of PacketScope.
- **PCAP**: Packet capture file format (libpcap).
- **PCAPNG**: Packet capture next-generation file format.
- **SNI**: TLS Server Name Indication extension.
- **ALPN**: TLS Application-Layer Protocol Negotiation extension.
- **ECH**: TLS Encrypted Client Hello.
- **CNAME**: DNS Canonical Name record.
- **TTL**: DNS Time To Live value.
- **NXDOMAIN**: DNS response code indicating a non-existent domain.
- **SERVFAIL**: DNS response code indicating a server failure.
- **mDNS**: Multicast DNS.
- **LLMNR**: Link-Local Multicast Name Resolution.
- **DoH**: DNS over HTTPS.
- **DoT**: DNS over TLS.
- **DGA**: Domain Generation Algorithm.
- **IDN**: Internationalized Domain Name.
- **IDNA**: Internationalized Domain Names in Applications standard.
- **Punycode**: ASCII encoding of Unicode domain labels.
- **JA3**: TLS fingerprint derived from ClientHello fields.
- **JA4**: Updated TLS fingerprint standard.
- **PTR**: DNS reverse lookup record type.
- **IOC**: Indicator of Compromise.
- **CDN**: Content Delivery Network.
- **Flow**: A unidirectional or bidirectional sequence of packets sharing the same 5-tuple.
- **Internal_Host**: A device on the monitored network identified by IP address.
- **Confidence_Class**: One of four explainable evidence-quality levels: Direct_Observation, Strong_Correlation, Weak_Correlation, or Unverified.
- **Evidence_Reference**: A link from an observation or finding to the specific packet number(s), timestamp, and byte offset that produced it.
- **Observation_Window**: The time range during which a DNS-derived IP-to-domain mapping is considered valid, bounded by TTL.
- **FlowAttribution**: A record associating a specific (domain, IP, evidenceSource, internalHost, flowId) tuple with a computed ConfidenceClass, stored separately from DomainMappingRecord.
- **connectionInstance**: A counter incremented each time a new SYN is observed on the same 4-tuple after a FIN or RST, used to distinguish port-reuse connections in TCP stream keying.
- **effectiveTTL**: The minimum TTL value across all records in a DNS CNAME chain, used as the authoritative TTL for the resulting IP-to-domain mapping.
- **BudgetExceeded**: A structured event recorded when a parsing operation exceeds its configured step or byte budget.
- **NormalizationError**: A structured error record returned by the Normalizer when an input string cannot be parsed as a valid domain name, containing the specific reason and the original input.
- **h2c**: HTTP/2 cleartext — HTTP/2 transported without TLS, as defined in RFC 7540.
- **KeyLogFile**: A file in NSS key log format containing TLS session secrets, used to decrypt TLS sessions for HTTP/2 and HTTP/3 header extraction.
- **internalCIDR**: A configured list of IPv4 or IPv6 CIDR ranges that define which IP addresses are treated as Internal_Hosts.

---

## Requirements

### Requirement 1: PCAP and PCAPNG Ingestion

**User Story:** As an analyst, I want PacketScope to ingest PCAP and PCAPNG files, so that I can analyze captures from diverse collection environments.

#### Acceptance Criteria

1. THE Parser SHALL read PCAP files conforming to the libpcap format.
2. THE Parser SHALL read PCAPNG files including captures with multiple interface description blocks and different link-layer types per interface.
3. WHEN a PCAPNG file contains interfaces with link types Ethernet, Linux cooked capture (SLL), and raw IP, THE Parser SHALL decode each packet according to its interface's link type.
4. WHEN a packet carries a VLAN tag (802.1Q), THE Parser SHALL strip the VLAN header and decode the encapsulated payload as the effective link-layer frame.
5. IF a PCAPNG file is truncated, corrupted, or contains an unrecognized block type, THEN THE Parser SHALL report the specific parse error and the byte offset at which it occurred, and SHALL continue processing any remaining readable blocks by scanning forward for the next valid block magic. IF a classic PCAP file is truncated or corrupted, THE Parser SHALL report the parse error at the byte offset where it occurred and SHALL stop processing that file, as PCAP has no block framing to allow resynchronization; any packets already successfully read SHALL be retained.
6. THE Parser SHALL never modify the contents of an imported PCAP or PCAPNG file.
7. THE Parser SHALL retain the original packet number, capture timestamp, and byte offset for every packet extracted from a file.
7a. WHEN a PCAPNG Interface Description Block specifies a timestamp resolution option (if_tsresol), THE Parser SHALL apply that resolution when converting raw timestamp values to canonical timestamps. When no if_tsresol option is present, THE Parser SHALL default to microsecond resolution per the PCAPNG specification.
7b. WHEN a PCAPNG Simple Packet Block is encountered, THE Parser SHALL record the packet with a timestamp of "not available" (null/absent) and SHALL NOT fabricate a timestamp. Such packets SHALL still be assigned a packet number and byte offset.

---

### Requirement 2: IP Fragmentation Reassembly

**User Story:** As an analyst, I want fragmented IP packets reassembled before protocol parsing, so that protocol data spanning multiple fragments is not silently lost.

#### Acceptance Criteria

1. WHEN IPv4 packets with the More Fragments flag set or a non-zero Fragment Offset are received, THE Reassembler SHALL buffer and reassemble the fragments into a complete datagram before passing it to upper-layer parsers.
2. WHEN IPv6 packets carry a Fragment extension header, THE Reassembler SHALL buffer and reassemble the fragments into a complete datagram before passing it to upper-layer parsers.
3. WHEN IPv6 packets carry other extension headers (Hop-by-Hop, Destination Options, Routing), THE Reassembler SHALL parse and skip those headers to reach the upper-layer payload.
4. IF reassembly of a datagram cannot be completed within the configured stream timeout or memory limit, THEN THE Reassembler SHALL discard the partial datagram, record the incomplete reassembly event with the reason "timeout" or "memory limit exceeded", and release the buffered memory.
5. THE Reassembler SHALL deduplicate overlapping or duplicate fragments using the first-fragment-wins policy and SHALL record a warning when overlapping fragments with differing content are detected.

---

### Requirement 3: TCP Stream Reassembly

**User Story:** As an analyst, I want TCP streams reassembled in order, so that application-layer protocols spanning multiple segments are parsed correctly.

#### Acceptance Criteria

1. WHEN TCP segments arrive out of order, THE Reassembler SHALL buffer and reorder them by sequence number before delivering the stream to application-layer parsers.
2. THE Reassembler SHALL deduplicate retransmitted TCP segments, retaining the first-seen content when retransmissions carry identical data.
3. WHEN TCP segments with overlapping sequence ranges carry different payload bytes, THE Reassembler SHALL apply the first-segment-wins policy, record the overlap event with the conflicting sequence range, and continue reassembly.
4. IF a TCP stream cannot be completed within the configured stream timeout or reaches the configured memory limit, THEN THE Reassembler SHALL mark the stream as incomplete, record the reason, and pass any buffered data to the application-layer parser for best-effort extraction.
5. THE Reassembler SHALL report incomplete, truncated, or unreconstructable streams with a human-readable reason for each.
6. THE Reassembler SHALL enforce a configurable maximum number of concurrent open streams to bound memory consumption.
7. THE TCP Stream Reassembler order-independence guarantee applies only to non-conflicting segments: for any TCP stream whose segments arrive in any permutation and whose overlapping byte ranges carry identical data, the reassembled byte stream SHALL be identical to the stream produced when segments arrive in-order. When overlapping segments carry conflicting data, the first-wins policy is applied deterministically based on the sequence of arrival in the capture file (packet number order), not on delivery order to the reassembler.
8. THE TCP Stream Reassembler SHALL key each stream on (srcIp, srcPort, dstIp, dstPort, connectionInstance), where connectionInstance is incremented each time a new SYN is observed on the same 4-tuple after a FIN or RST, to correctly handle port reuse.
9. THE TCP Stream Reassembler SHALL correctly handle TCP sequence number wraparound (32-bit rollover) when buffering and ordering segments near sequence number 0xFFFFFFFF.
10. THE TCP Stream Reassembler overlap policy (first-segment-wins) SHALL be configurable. The default policy is first-segment-wins. An alternative last-segment-wins policy SHALL be available. The configured policy SHALL be recorded in every OverlapEvent for auditability.
11. WHEN the configured maxConcurrentStreams limit is reached, THE TCP Stream Reassembler SHALL evict the stream with the oldest last-activity timestamp (least-recently-updated). This eviction policy is deterministic: given identical input, the same stream is always evicted. THE Reassembler SHALL record an IncompleteReassembly event for the evicted stream with reason "evicted: concurrent stream limit".

---

### Requirement 4: DNS Extraction

**User Story:** As an analyst, I want all DNS traffic extracted into structured records, so that I can correlate domain names with IP addresses and diagnose DNS anomalies.

#### Acceptance Criteria

1. WHEN a DNS query or response is observed over UDP port 53, THE DNS_Extractor SHALL extract it into a DNS observation record.
2. WHEN a DNS query or response is observed over TCP port 53, THE DNS_Extractor SHALL extract it using the two-byte length-prefixed TCP DNS framing and reconstruct multi-segment messages via the Reassembler before extraction.
3. WHEN a DNS response contains A or AAAA records, THE DNS_Extractor SHALL extract each IP address with its associated TTL and record the full CNAME chain leading to it, preserving intermediate CNAME records in order.
4. THE DNS_Extractor SHALL record for each DNS observation: client IP, DNS server IP, query name, query type, response code, all answer records (type, value, TTL), query timestamp, response timestamp, and DNS transaction ID.
4a. For unsolicited DNS responses (no matching query found), THE DNS_Extractor SHALL set queryTimestamp to null/absent and SHALL set the "unsolicited" flag; it SHALL NOT fabricate a query timestamp.
4b. THE DNS_Extractor SHALL store separate EvidenceReferences for the query packet and the response packet within each DnsObservation, using a queryEvidence field and a responseEvidence field respectively. When only a query or only a response is available, the absent field SHALL be null/absent.
5. WHEN a DNS query has no matching response within the capture, THE DNS_Extractor SHALL flag the query as "unanswered" and retain it as a DNS observation.
6. WHEN a DNS response arrives with no matching query in the capture, THE DNS_Extractor SHALL flag the response as "unsolicited" and retain it as a DNS observation.
7. WHEN a DNS response carries response code NXDOMAIN, THE DNS_Extractor SHALL record the observation with response code "NXDOMAIN" and retain the queried name.
8. WHEN a DNS response carries response code SERVFAIL, THE DNS_Extractor SHALL record the observation with response code "SERVFAIL" and retain the queried name.
9. THE DNS_Extractor SHALL extract mDNS traffic on UDP port 5353 and label observations with source type "mDNS".
10. THE DNS_Extractor SHALL extract LLMNR traffic on UDP port 5355 and label observations with source type "LLMNR".
11. THE DNS_Extractor SHALL preserve the original raw DNS wire-format bytes alongside each extracted observation.
12. IF a DNS message is malformed, truncated, or contains a compression pointer loop, THEN THE DNS_Extractor SHALL record the parse error with the specific reason, discard the malformed record, and continue processing subsequent DNS messages without crashing or hanging.
13. WHEN a DNS response includes a CNAME chain terminating in A/AAAA records with different TTLs across the chain, THE DNS_Extractor SHALL use the minimum TTL value across all records in the chain (from the query name CNAME through all intermediate CNAMEs to the final A/AAAA record) as the effective TTL for the resulting IP-to-domain mapping. This effectiveTTL SHALL be stored in the DomainMappingRecord and used to compute the Observation_Window.

---

### Requirement 5: TLS and QUIC Extraction

**User Story:** As an analyst, I want TLS SNI and QUIC connection metadata extracted, so that I can identify encrypted connections by their target domain.

#### Acceptance Criteria

1. WHEN a TLS ClientHello is observed, THE TLS_Extractor SHALL extract the SNI value, destination IP, destination port, TLS version, and ALPN extension values, with the capture timestamp and an Evidence_Reference to the originating packet(s).
2. WHEN a TLS ClientHello spans multiple TCP segments, THE TLS_Extractor SHALL use the Reassembler to reconstruct the full ClientHello before extraction.
3. WHEN a TLS ClientHello contains no SNI extension, THE TLS_Extractor SHALL record the observation with SNI marked as absent and SHALL NOT fabricate or infer a domain name.
4. WHEN a TLS ClientHello contains an Encrypted Client Hello (ECH) extension, THE TLS_Extractor SHALL record the ECH presence, label the SNI as "encrypted", and SHALL NOT attempt to decrypt it.
5. WHEN a TLS handshake is truncated or the ClientHello cannot be fully parsed, THE TLS_Extractor SHALL record a partial observation with the specific reason and SHALL retain any fields that were successfully extracted.
6. WHERE JA3 fingerprinting is implemented, THE TLS_Extractor SHALL compute and store the JA3 hash for each ClientHello.
7. WHERE JA4 fingerprinting is implemented, THE TLS_Extractor SHALL compute and store the JA4 hash for each ClientHello.
8. WHEN a QUIC Initial packet is observed and the QUIC version is a supported draft or RFC version, THE TLS_Extractor SHALL attempt to extract the SNI from the embedded ClientHello and SHALL record the QUIC version and any parsing limitations encountered.
9. WHEN a QUIC Initial packet is observed but the QUIC version is unsupported or the ClientHello cannot be extracted, THE TLS_Extractor SHALL record the QUIC version, label the SNI as unavailable with the reason, and SHALL NOT fabricate a domain name.
10. IF a TLS or QUIC record contains an oversized length field or other structural anomaly that could exhaust memory or processing time, THEN THE TLS_Extractor SHALL reject the record, record the anomaly with the specific reason, and continue processing.

---

### Requirement 6: HTTP Extraction

**User Story:** As an analyst, I want HTTP Host headers and authority pseudo-headers extracted, so that I can identify unencrypted or cleartext web destinations.

#### Acceptance Criteria

1. WHEN an HTTP/1.1 request is observed, THE HTTP_Extractor SHALL extract the Host header value, HTTP method, request path, source IP, source port, destination IP, destination port, and capture timestamp with an Evidence_Reference.
2. WHEN an HTTP/2 cleartext (h2c) request stream is observed (no TLS), THE HTTP_Extractor SHALL extract the :authority pseudo-header value, HTTP method, :path pseudo-header, source IP, source port, destination IP, destination port, and capture timestamp with an Evidence_Reference, and SHALL label the observation HTTP2_Authority. WHEN HTTP/2 is observed over TLS without an imported TLS key log, THE HTTP_Extractor SHALL record the stream as "HTTP/2 over TLS, :authority not available without key log" and SHALL NOT fabricate a host value.
3. WHERE a TLS session key log file (NSS key log format) is explicitly imported by the Analyst, THE HTTP_Extractor MAY attempt to decrypt TLS sessions and extract HTTP/2 :authority and HTTP/3 :authority values from the decrypted streams. Without an imported key log, HTTP/3 :authority SHALL be recorded as "unavailable: requires key log". THE Domain_Intelligence_Module SHALL function fully without a key log; key log import is a strictly optional enrichment.
4. IF an HTTP message is malformed, incomplete, or spans a stream that could not be fully reassembled, THEN THE HTTP_Extractor SHALL record the partial observation with the specific reason and SHALL retain any successfully extracted fields.
5. THE HTTP_Extractor SHALL label each extracted host value with its evidence type: "HTTP/1.1 Host", "HTTP/2 :authority", or "HTTP/3 :authority".
6. THE HTTP_Extractor SHALL never fabricate or infer an :authority value for an encrypted HTTP/2 or HTTP/3 stream when no key log is available.

---

### Requirement 7: Reverse DNS (PTR) Handling

**User Story:** As an analyst, I want PTR reverse DNS results available for enrichment, while ensuring offline analysis is never blocked.

#### Acceptance Criteria

1. WHILE the Domain_Intelligence_Module is operating in offline mode (the default), THE DNS_Extractor SHALL use only PTR records observed in the capture itself and SHALL NOT perform any outbound network lookup.
2. WHERE online reverse DNS lookup is explicitly enabled by the Analyst, THE DNS_Extractor SHALL perform PTR queries for IP addresses not resolved within the capture and SHALL label each result as "reverse DNS observation".
3. THE DNS_Extractor SHALL never label a PTR-derived hostname as a "visited website" or equivalent definitive claim.
4. THE Domain_Intelligence_Module SHALL function fully, including all core correlation and detection features, with online lookups disabled.

---

### Requirement 8: Encrypted DNS Detection

**User Story:** As an analyst, I want encrypted DNS usage flagged, so that I understand when domain mapping may be incomplete.

#### Acceptance Criteria

1. WHEN traffic to TCP or UDP port 853 is observed, THE Detection_Engine SHALL flag the connection as "DoT likely".
2. WHEN TLS traffic to a known DoH resolver IP or endpoint is observed, THE Detection_Engine SHALL flag the connection as "DoH likely".
3. WHEN any encrypted DNS indicator is detected, THE Dashboard SHALL display the message "Encrypted DNS likely, domain mapping may be incomplete."
4. THE Detection_Engine SHALL maintain a configurable list of known DoH resolver IPs and endpoints used for DoH detection.

---

### Requirement 9: Domain Normalization

**User Story:** As an analyst, I want domain names stored in a canonical form, so that comparisons across evidence sources are consistent and reliable.

#### Acceptance Criteria

1. THE Normalizer SHALL convert all domain names to lowercase for canonical storage and comparison.
2. WHEN a domain name has a trailing dot (fully qualified form), THE Normalizer SHALL remove the trailing dot to produce the canonical form.
3. WHEN a domain name contains Punycode-encoded labels (ACE prefix "xn--"), THE Normalizer SHALL store both the original Punycode form and the decoded Unicode form.
4. WHEN a domain name contains non-ASCII characters, THE Normalizer SHALL encode it to its IDNA Punycode form for canonical storage and preserve the original observed Unicode form.
5. THE Normalizer SHALL retain the original observed representation of every domain name alongside the canonical form and SHALL never discard the original.
6. THE Domain_DB SHALL treat two domain names as equivalent during lookups if and only if their canonical forms are identical.
7. FOR ALL domain names d, applying the normalization function twice SHALL produce the same result as applying it once (idempotence property).
8. THE Normalizer SHALL keep the following identity types distinguishable in all stored records and UI displays: DNS query name, DNS response name, TLS SNI, HTTP Host, HTTP/2-3 authority, PTR hostname, imported intelligence, and analyst-created mapping.
9. THE Normalizer SHALL accept and preserve domain labels containing underscores (e.g. _dmarc, _tcp) without rejecting or modifying them, as these are valid in DNS service names and email authentication records.
10. THE Normalizer SHALL accept and preserve .local, .internal, in-addr.arpa, and ip6.arpa domain suffixes without modification.
11. THE Normalizer SHALL implement IDNA2008 (RFC 5891) as its normative IDNA standard. Where a label is valid under IDNA2003 but invalid under IDNA2008, THE Normalizer SHALL preserve the original observed form, record a normalization warning, and SHALL NOT fabricate a canonical form.
12. WHEN the Normalizer receives a string that cannot be parsed as a valid domain name (e.g. contains null bytes, is empty, or exceeds 253 characters total), THE Normalizer SHALL return a structured NormalizationError with the specific reason and the original input, and SHALL NOT store the malformed string as a canonical domain.

---

### Requirement 10: Domain Intelligence Database

**User Story:** As an analyst, I want a structured database of all IP-to-domain associations, so that I can query and pivot across evidence during investigation.

#### Acceptance Criteria

1. THE Domain_DB SHALL store each IP-to-domain mapping record containing: canonical domain, original observed domain, IP address, evidence source type, first-seen timestamp, last-seen timestamp, TTL (where applicable), associated Internal_Host(s), Confidence_Class with explanation, investigation reference, and Evidence_Reference(s) to source packets.
2. THE Domain_DB SHALL support multiple coexisting mapping records for the same IP address when they derive from different evidence sources or different domain names, and SHALL display them side by side.
3. THE Domain_DB SHALL support multiple IP addresses per domain name and multiple domain names per IP address.
4. WHEN a new observation is recorded for an IP-domain pair already in the Domain_DB, THE Domain_DB SHALL update the last-seen timestamp and append the new Evidence_Reference without overwriting existing records.
5. THE Domain_DB SHALL ensure that every stored Evidence_Reference remains valid and resolvable throughout the investigation session and during export.
6. THE Domain_DB SHALL enforce referential integrity: no mapping record may reference a packet Evidence_Reference that does not exist in the packet store.

---

### Requirement 11: Correlation Confidence Model

**User Story:** As an analyst, I want every IP-to-domain correlation labelled with an explainable confidence class, so that I can distinguish strong from speculative associations.

#### Acceptance Criteria

1. THE Correlation_Engine SHALL assign exactly one of four Confidence_Class values to each IP-to-domain mapping: Direct_Observation, Strong_Correlation, Weak_Correlation, or Unverified.
2. THE Correlation_Engine SHALL assign Direct_Observation when the domain name was extracted directly from the same network flow as the connection being attributed: specifically from an HTTP Host header, an HTTP/2 or HTTP/3 :authority pseudo-header, or a TLS SNI extension observed on the identical 5-tuple (srcIp, srcPort, dstIp, dstPort, protocol) and session instance.
3. THE Correlation_Engine SHALL assign Strong_Correlation when ALL of the following are true: (a) a DNS response associated the domain with the destination IP via an A or AAAA record, (b) the connection was initiated by the same Internal_Host that issued the DNS query, and (c) the connection timestamp falls within the TTL-bounded Observation_Window computed from the minimum TTL across the full CNAME chain of the DNS response. No additional "corroborating evidence" condition is required.
4. THE Correlation_Engine SHALL assign Weak_Correlation when a DNS-to-IP association exists but one or more of the following are absent: matching Internal_Host identity, or valid TTL window.
5. THE Correlation_Engine SHALL assign Unverified when no usable evidence supports a domain association for the IP.
6. THE Correlation_Engine SHALL record for each assignment: the observations used, the Internal_Host, the destination IP, the TTL/Observation_Window validity status, whether direct hostname evidence exists, and a human-readable explanation of why the class was assigned.
7. THE Correlation_Engine SHALL never merge observations from different evidence source types into a single claim.
8. THE Correlation_Engine SHALL never assign Direct_Observation or Strong_Correlation to an association based solely on PTR hostname evidence.
9. FOR ALL IP-to-domain mapping records m, THE Correlation_Engine SHALL produce the same Confidence_Class given identical input evidence (determinism property).

---

### Requirement 11A: Per-Flow Confidence Attribution

**User Story:** As an analyst, I want confidence attributed per connection, not just per domain-IP pair, so that I can see exactly which host-connection combination has strong evidence.

#### Acceptance Criteria

1. THE Domain_DB SHALL store a separate FlowAttribution record for each (domain, IP, evidenceSource, internalHost, flowId) tuple, distinct from the DomainMappingRecord.
2. THE Correlation_Engine SHALL compute and store one ConfidenceClass per FlowAttribution record.
3. THE DomainMappingRecord uniqueness key SHALL be (canonicalDomain, ipAddress, evidenceSourceType). It aggregates metadata but does not hold a single ConfidenceClass.
4. THE Domain_Investigation_Page SHALL display per-flow confidence breakdowns, not a single class per domain-IP pair.
5. WHEN multiple FlowAttribution records exist for the same (domain, IP) pair with different ConfidenceClass values, all SHALL be shown side by side with their respective internalHost and flowId.

---

### Requirement 12: Overview Dashboard

**User Story:** As an analyst, I want an overview dashboard for each capture, so that I can quickly understand the scope of the capture and identify areas of interest.

#### Acceptance Criteria

1. THE Dashboard SHALL display a capture summary including: total capture duration, total packet count, total unique Internal_Hosts observed, total unique domains observed, and per-protocol parse statistics.
2. THE Dashboard SHALL display the top domains by connection count, top Internal_Hosts by bytes transmitted, and top destination IPs by packet count and byte count.
3. THE Dashboard SHALL display newly seen domains (first observed in this capture) and rare domains (observed fewer than a configurable threshold number of times).
4. THE Dashboard SHALL display DNS health statistics including: total NXDOMAIN count, total SERVFAIL count, unanswered query count, and unsolicited response count.
5. THE Dashboard SHALL display the total count of connections for which no domain could be determined, with a breakdown by reason (e.g., no DNS observed, encrypted DNS, no SNI, missing packets).
6. WHEN encrypted DNS is detected, THE Dashboard SHALL display the indicator "Encrypted DNS likely, domain mapping may be incomplete."
7. THE Dashboard SHALL display a findings summary grouped by severity level.
8. WHEN an Analyst clicks any metric or widget on the Dashboard, THE Dashboard SHALL navigate to the underlying filtered data view showing only the packets or records contributing to that metric.
9. WHEN an Analyst applies a time-range selector on the Dashboard, THE Dashboard SHALL apply the selected time range as a filter across all widgets simultaneously.

---

### Requirement 13: Plain-English Explanation Layer

**User Story:** As an analyst, I want auto-generated plain-English explanations for connections and findings, so that non-expert analysts can understand what the data means.

#### Acceptance Criteria

1. THE Explanation_Layer SHALL generate a plain-English summary sentence for each connection or flow, stating what was observed and the basis for any domain association.
2. THE Explanation_Layer SHALL generate explanations using only evidence already stored in the Domain_DB and packet store; it SHALL NOT invent or assume information not present in the stored evidence.
3. WHEN an explanation involves an inference (such as an IP associated with a domain via DNS), THE Explanation_Layer SHALL explicitly label it as an inference and state the evidence used.
4. THE Explanation_Layer SHALL generate for each finding: a description of what was observed, why it may be significant, and what the Analyst should investigate next.
5. THE Domain_Investigation_Page and Packet_Explorer SHALL display inline tooltips defining: SNI, CNAME, TTL, PTR, ECH, DoH, ALPN, mDNS, LLMNR, DGA, and JA3/JA4.

---

### Requirement 14: Enriched Packet Explorer

**User Story:** As an analyst, I want a packet list enriched with domain names, so that I can inspect individual packets with full domain context.

#### Acceptance Criteria

1. THE Packet_Explorer SHALL display a list of packets with columns: timestamp, source IP, source hostname (if resolved), destination IP, destination hostname (if resolved), source port, destination port, protocol, and packet length.
2. THE Packet_Explorer SHALL provide a view toggle with three modes: "IP only" (no hostname enrichment), "Domain enriched" (hostnames shown where available), and "Combined" (both IP and hostname shown).
3. WHEN a packet's destination IP has no associated domain name, THE Packet_Explorer SHALL display "Domain unknown" with a reason from the set: no DNS observed, encrypted DNS, no SNI, missing packets, shared IP, or insufficient evidence.
4. THE Packet_Explorer SHALL support filtering by: source or destination IP address, domain name, source or destination port, protocol, evidence type, Confidence_Class, Internal_Host, and time range.
5. THE Packet_Explorer SHALL support sorting by any displayed column.
6. THE Packet_Explorer SHALL support free-text search across IP addresses, domain names, and protocols visible in the current view.

---

### Requirement 15: Communication Intelligence View

**User Story:** As an analyst, I want a per-host communication summary, so that I can understand the network behavior of each device.

#### Acceptance Criteria

1. THE Domain_Intelligence_Module SHALL provide a Communication Intelligence view displaying for each Internal_Host: its IP address, all associated domain names with their evidence sources, communication direction (inbound/outbound), observed protocols, observed ports, total packet count, bytes sent, bytes received, first-seen timestamp, and last-seen timestamp.
2. WHEN an Analyst selects a domain name in the Communication Intelligence view, THE Domain_Intelligence_Module SHALL navigate to the Domain_Investigation_Page for that domain.

---

### Requirement 16: Domain Investigation Page

**User Story:** As an analyst, I want a dedicated page for each domain, so that I can investigate all evidence related to that domain in one place.

#### Acceptance Criteria

1. THE Domain_Investigation_Page SHALL display for the selected domain: all associated IP addresses with Confidence_Class, all Internal_Hosts that communicated with those IPs, all DNS queries and responses involving the domain, all HTTP requests with that domain as Host or authority, all TLS connections with that domain as SNI, a chronological timeline of all observations, total byte count, total packet count, and all related findings.
2. THE Domain_Investigation_Page SHALL allow the Analyst to add, edit, and delete free-text notes and tags for the domain.
3. WHEN an Analyst clicks any IP address, Internal_Host, finding, or packet on the Domain_Investigation_Page, THE Domain_Investigation_Page SHALL navigate to the corresponding detail view (pivot navigation).
4. THE Domain_Investigation_Page SHALL display analyst-created domain-to-IP mappings with the label "User-created" and SHALL keep them visually distinct from evidence-derived associations.

---

### Requirement 17: Domain-Aware Network Graph

**User Story:** As an analyst, I want a visual network graph of host-to-domain connections, so that I can identify patterns and clusters in network activity.

#### Acceptance Criteria

1. THE Network_Graph SHALL display nodes for Internal_Hosts, domain names, and destination IPs, with directed edges representing observed connections.
2. THE Network_Graph SHALL label each edge with the evidence type (DNS, TLS SNI, HTTP Host, etc.) and the Confidence_Class of the association.
3. THE Network_Graph SHALL allow domain name nodes to be expanded to reveal the IP addresses associated with that domain.
4. THE Network_Graph SHALL allow the Analyst to filter displayed nodes and edges by Confidence_Class, protocol, evidence type, time range, and Internal_Host.
5. WHEN an Analyst clicks any node or edge in the Network_Graph, THE Network_Graph SHALL navigate to the filtered packet or record view for that selection.
6. THE Network_Graph SHALL never render an edge implying that a DNS answer proves a connection belongs to a domain when the IP is shared with other domains or the timing does not fall within a valid Observation_Window.

---

### Requirement 18: Detection Rules

**User Story:** As an analyst, I want rule-based detection of suspicious network patterns, so that I can prioritize domains and connections that warrant further investigation.

#### Acceptance Criteria

1. THE Detection_Engine SHALL evaluate all configured detection rules offline, without requiring any outbound network connection.
2. THE Detection_Engine SHALL detect and flag connections to destination IPs that have no preceding DNS query within the capture as "connection with no preceding DNS". Minimum observations: 1. Evaluation window: full capture duration. Must NOT trigger when: the destination IP appears in any prior DNS A/AAAA response in the capture; the IP is in configured internal CIDR ranges; the capture-started-mid-session flag is set; or a prior connection to the same IP was already established before the capture window (detected by seeing SYN-ACK without a matching SYN).
3. THE Detection_Engine SHALL detect and flag domains whose character distribution or structural properties match DGA-like heuristics as "DGA-like domain". Detection requires at least three of the following indicators simultaneously: (a) consonant-to-vowel ratio in the second-level domain exceeds 3.5; (b) n-gram frequency deviation from English exceeds a configured threshold; (c) number of distinct characters in the second-level domain exceeds 70% of its length; (d) second-level domain label length exceeds a configured threshold (default 15 characters); (e) number of numeric characters exceeds 20% of label length. The engine SHALL evaluate observed DNS query names as well as resolved mappings, so unresolved/NXDOMAIN DGA candidates are surfaced; for unresolved names with a label of at least 10 characters, two indicators suffice, while resolved names and shorter labels require three. Must NOT trigger on: entries in the configured CDN/allowlist; domains whose subdomains are known hash-based content addresses (configurable allowlist); popular Alexa/Tranco top-1M domains if a baseline is loaded.
4. THE Detection_Engine SHALL detect and flag DNS query/response patterns consistent with DNS tunneling or data exfiltration (e.g., anomalously long query names, high query rate to a single domain, encoded subdomains) as "DNS tunneling indicator". Detection requires at least two of the following simultaneously: (a) query name total length exceeds a configured threshold (default 50 characters); (b) more than a configured number of distinct subdomains queried per second-level domain within a configured time window (default 50 per hour); (c) one or more TXT or NULL record queries. Minimum query count: configurable (default 10) within the evaluation window. Must NOT trigger on: DKIM/SPF TXT lookups; ACME DNS-01 challenge subdomains; known security vendor domains (configurable allowlist).
5. THE Detection_Engine SHALL detect and flag domains observed for the first time in this capture and absent from the historical baseline as "rare or first-seen domain". When no baseline file is provided, flag domains observed only once in the current capture session. Every emitted finding SHALL state its data source: "first seen in this capture" or "absent from loaded baseline (file: {filename})". Minimum observations: 1. Must NOT trigger when no baseline is loaded and the domain appears more than once in the capture.
6. THE Detection_Engine SHALL detect and flag connections where the TLS SNI does not match any IP address returned by DNS responses for that SNI within a valid Observation_Window as "SNI vs DNS-resolved IP mismatch".
7. THE Detection_Engine SHALL detect and flag connections where the TLS SNI differs from the HTTP Host header on the same connection as "SNI vs HTTP Host mismatch".
8. THE Detection_Engine SHALL detect and flag domain names containing Punycode or IDN labels that visually resemble ASCII domain names as "Punycode/IDN lookalike domain".
9. THE Detection_Engine SHALL detect and flag Internal_Hosts exceeding a configurable NXDOMAIN rate threshold as "excessive NXDOMAIN rate". Minimum observations: the configured count threshold. Evaluation window: configurable sliding window (default 5 minutes). Threshold: configurable (default 20 NXDOMAIN responses per window). Must NOT trigger when the NXDOMAIN count inside every sliding window is below the threshold; the burst does not need to span the full window.
10. THE Detection_Engine SHALL detect and flag connection timing patterns consistent with beaconing (periodic connections at regular intervals) as "beaconing indicator". Detection requires ALL of: (a) minimum of a configured observation count (default 10) distinct connections; (b) coefficient of variation of inter-connection intervals below a configured threshold (default 0.3); (c) total observation span (last_seen minus first_seen) covers at least a configured minimum duration (default 5 minutes). Must NOT trigger when fewer than the minimum configured observations are present or the observation span is below the minimum duration.
11. WHERE an imported blocklist or IOC list is provided, THE Detection_Engine SHALL match observed domains and IPs against the list and flag matches as "blocklist match".
12. THE Detection_Engine SHALL label all detection outputs as indicators for analyst review and SHALL NOT present them as confirmed verdicts or conclusions.
13. THE Detection_Engine SHALL apply all detection rules deterministically: the same input capture SHALL always produce the same set of findings.

---

### Requirement 19: Notes, Tagging, and Manual Mapping

**User Story:** As an analyst, I want to annotate domains and add manual IP-to-domain mappings, so that I can record my findings and supplement automated analysis with contextual knowledge.

#### Acceptance Criteria

1. THE Domain_Intelligence_Module SHALL allow the Analyst to create, edit, and delete free-text notes on any domain, IP address, Internal_Host, or finding.
2. THE Domain_Intelligence_Module SHALL allow the Analyst to apply and remove tags on any domain, IP address, Internal_Host, or finding.
3. THE Domain_Intelligence_Module SHALL allow the Analyst to create manual IP-to-domain mappings, labelled "User-created" in all views.
4. THE Domain_Intelligence_Module SHALL keep User-created mappings visually and semantically distinct from evidence-derived mappings in all views and exports.

---

### Requirement 20: Export

**User Story:** As an analyst, I want to export investigation data with evidence sources and confidence preserved, so that I can share findings or archive them.

#### Acceptance Criteria

1. THE Domain_Intelligence_Module SHALL export investigation data in PDF, HTML, CSV, and JSON formats.
2. WHEN exporting in any format, THE Domain_Intelligence_Module SHALL include for each IP-to-domain mapping: the domain name, IP address, Confidence_Class, evidence source type, first-seen and last-seen timestamps, and Evidence_Reference(s).
3. WHEN exporting in JSON format, THE Domain_Intelligence_Module SHALL produce a machine-readable structure that preserves all Confidence_Class values, evidence source types, and Evidence_References exactly as stored in the Domain_DB.
4. THE Domain_Intelligence_Module SHALL include analyst notes, tags, and User-created mappings in all exports, with the "User-created" label preserved.
5. THE Domain_Intelligence_Module SHALL never include fabricated or inferred domain names as confirmed associations in any export.

---

### Requirement 21: Defensive Parsing and Memory Safety

**User Story:** As an analyst, I want all parsers to handle malformed or adversarial input safely, so that a crafted capture file cannot crash, hang, or corrupt the application.

#### Acceptance Criteria

1. IF any Parser component receives a packet with an oversized length field that would require allocating memory beyond the configured per-packet memory limit, THEN THE Parser SHALL reject the packet, record the anomaly with the specific reason, and continue processing subsequent packets.
2. IF any Parser component encounters a DNS compression pointer loop, THEN THE DNS_Extractor SHALL detect the loop, record the anomaly with the reason "compression pointer loop", discard the affected DNS message, and continue processing.
3. IF any Parser component encounters a decompression bomb or anomalous repetition structure, THEN THE Parser SHALL abort decompression once the configured output size limit is reached, record the anomaly, and continue processing.
4. THE Parser SHALL enforce a configurable maximum recursion depth for all recursive parsing operations and SHALL record an anomaly if the limit is reached.
5. THE Domain_Intelligence_Module SHALL enforce configurable upper bounds on: total concurrent open TCP streams, total buffered reassembly memory, total DNS observations per session, and total domain records per session.
6. THE Parser SHALL sanitize all attacker-controlled string values before storing them in the Domain_DB or displaying them in any UI component, to prevent injection attacks.
7. FOR ALL inputs i to any Parser component, THE Parser SHALL either produce a valid structured output or a structured error record, and SHALL never raise an unhandled exception, hang indefinitely, or consume unbounded memory (robustness property).

---

### Requirement 22: Determinism and Reproducibility

**User Story:** As an analyst, I want analysis results to be fully reproducible, so that re-running analysis on the same capture always yields the same findings.

#### Acceptance Criteria

1. FOR ALL PCAP or PCAPNG input files f, running the Domain_Intelligence_Module on f twice with the same configuration SHALL produce a canonical export (JSON) with identical DomainDB contents, identical findings, and identical Confidence_Class assignments. "Identical" is verified by comparing a deterministic canonical export, not by comparing raw SQLite file bytes (determinism property).
2. THE Domain_Intelligence_Module SHALL NOT use wall-clock time, random number generation, or any non-deterministic external input during analysis of a capture file.
3. THE Domain_Intelligence_Module SHALL record all timestamps from packet capture data rather than from the analysis system clock.

---

### Requirement 23: Performance and Scalability

**User Story:** As an analyst, I want large captures processed efficiently, so that analysis of real-world captures completes in a reasonable time without exhausting system resources.

#### Acceptance Criteria

1. THE Parser SHALL process capture files using streaming I/O, reading packets sequentially rather than loading the entire file into memory.
2. THE Domain_DB SHALL use indexed storage supporting efficient lookup by IP address, domain name, timestamp, and Confidence_Class.
3. THE Packet_Explorer SHALL use pagination or virtual scrolling to display large packet lists without loading all records into the UI simultaneously.
4. WHEN a large capture file is being processed, THE Domain_Intelligence_Module SHALL perform parsing and analysis in a background process and SHALL display a progress indicator to the Analyst.
5. THE Domain_Intelligence_Module SHALL document its performance thresholds, including the maximum tested capture file size and the expected processing time per gigabyte of capture data.

---

### Requirement 24: PacketScope Core Integration

**User Story:** As an analyst, I want domain intelligence data fully integrated into PacketScope's existing views, so that I can pivot between domains, hosts, flows, and packets without switching tools.

#### Acceptance Criteria

1. THE Domain_Intelligence_Module SHALL store domain observations using PacketScope's central packet, host, flow, and finding models, extending them rather than duplicating them.
2. THE Domain_Intelligence_Module SHALL make domain observations searchable and filterable from all PacketScope screens that support search or filter operations.
3. WHEN an Analyst is viewing any host, IP address, domain, or finding in PacketScope, THE Domain_Intelligence_Module SHALL provide a navigation action to reach all related records (consistent pivoting).
4. WHEN an Analyst navigates from the Dashboard to a suspicious domain and then to the underlying raw packets, that journey SHALL be completable in three or fewer clicks.
5. THE Domain_Intelligence_Module SHALL ensure that Evidence_References to packets remain valid and resolvable during export and throughout the full investigation lifecycle.

---

### Requirement 25: Parser Round-Trip Fidelity

**User Story:** As a developer, I want parsers to produce output that faithfully represents the wire data, so that no information is silently lost or altered during extraction.

#### Acceptance Criteria

1. THE DNS_Extractor SHALL preserve a copy of the original raw DNS wire-format bytes for every extracted DNS observation, so that the extracted record can be verified against the original wire data at any time.
2. THE Normalizer SHALL preserve the original observed domain name string alongside the canonical form for every domain record, so that the original can always be recovered from the canonical form.
3. FOR ALL valid DNS response messages m, the set of A/AAAA records extracted by THE DNS_Extractor SHALL contain exactly the records present in m, neither omitting nor adding records (completeness and no-fabrication property).
4. FOR ALL domain name strings s that are valid per RFC 1035 and RFC 5891, applying THE Normalizer's canonical form function and then recovering the original form SHALL yield a value equivalent to s (round-trip fidelity property).

---

### Requirement 26: Security and Telemetry Constraints

**User Story:** As a security-conscious organization, I want PacketScope to make no outbound connections by default and to impose no telemetry, so that sensitive capture data never leaves the analysis environment.

#### Acceptance Criteria

1. THE Domain_Intelligence_Module SHALL make no outbound network connections during core analysis unless online reverse DNS lookup is explicitly enabled by the Analyst.
2. THE Domain_Intelligence_Module SHALL transmit no telemetry, usage data, or capture metadata to any external service.
3. THE Domain_Intelligence_Module SHALL enforce a configurable operation-budget limit per parsing operation, expressed as a maximum number of parsing steps or bytes processed (not wall-clock time), so that budget exhaustion is deterministic regardless of machine speed or system load. When a budget is exceeded, the parser SHALL record a structured BudgetExceeded event and continue with the next input unit.
4. THE Domain_Intelligence_Module SHALL enforce a configurable maximum stack depth for all recursive operations.

---

### Requirement 27: Internal Host Identification

**User Story:** As an analyst, I want the system to reliably distinguish internal from external hosts, so that correlation and detection rules produce meaningful results.

#### Acceptance Criteria

1. THE Domain_Intelligence_Module SHALL accept a configurable list of internal CIDR ranges (IPv4 and IPv6) that define which IP addresses are treated as Internal_Hosts.
2. WHEN DHCP traffic is present in the capture, THE Domain_Intelligence_Module MAY associate hostnames with IP addresses observed in the configured CIDR ranges using DHCP lease records, labelling such results "DHCP-derived hostname".
3. THE Domain_Intelligence_Module SHALL treat IPv6 privacy extension addresses (RFC 4941 temporary addresses) as potentially belonging to the same Internal_Host as the stable address on the same /64 prefix, and SHALL surface this ambiguity to the Analyst rather than silently merging or splitting them.
4. WHEN NAT is detected (RFC1918 source IPs in outbound flows, or multiple internal IPs sharing one external IP), THE Domain_Intelligence_Module SHALL record a "NAT detected" annotation on affected flows and SHALL NOT incorrectly merge distinct internal hosts.
5. THE Domain_Intelligence_Module SHALL function without CIDR configuration; when no internal ranges are configured, all hosts SHALL be classified as "unknown classification" and the Analyst SHALL be informed.

---

### Requirement 28: Validation, Cross-Verification, and Traceability

**User Story:** As a developer, I want all validation activities formally specified as requirements, so that they produce implementation tasks and cannot be omitted.

#### Acceptance Criteria

1. THE project SHALL include a test scenario catalog of at least 60 scenarios covering DNS extraction, TCP/IP reconstruction, TLS/QUIC/HTTP extraction, correlation and confidence, detection rules, robustness and scale, and application-level behavior (categories F1–F7). Each scenario SHALL have a companion .expected.json file derived from scenario design, not from program output.
2. WHERE tshark or Zeek is available in the build environment, THE project SHALL cross-check DNS query/answer extraction, SNI values, and HTTP Host values from at least one synthetic capture against the reference tool output, and SHALL document any discrepancies with an explanation.
3. THE project SHALL report line and branch coverage for parsers, normalization, correlation engine, and detection rule logic, targeting at least 90% on each. If coverage is below target, the report SHALL state the actual value and identify uncovered paths.
4. THE project SHALL execute mutation tests on at least: TTL window boundary check (inverted), DNS A/AAAA record extraction (drop one record), domain normalizer lowercase step (skipped), Confidence_Class assignment boundary (Direct_Observation misassigned as Strong_Correlation). For each mutation, at least one existing test SHALL fail; if none fail, the gap SHALL be documented.
5. THE project SHALL produce a final traceability report mapping each requirement clause (R1.1 through R28) to: implementing component, test scenario or property that validates it, and pass/fail status. The report SHALL honestly state "not implemented" or "partial" where applicable.
6. THE project SHALL run the complete test suite with network access disabled and confirm all tests pass. Online-only features SHALL be skipped or mocked.
7. THE project SHALL execute a full pipeline determinism check: run analysis on 5 different capture files, each twice, and diff the canonical JSON exports. Any divergence is a test failure.
