# Changelog

All notable changes to Packet Dossier are documented here. The format follows
Keep a Changelog; versions follow Semantic Versioning where practical.

## [0.1.0] - 2026-12-15

### Added

- Full offline PCAP/PCAPNG analysis: link-layer decoding, IPv4/IPv6, fragments,
  TCP reassembly, DNS/mDNS/LLMNR, TLS ClientHello (SNI/ECH/JA3/JA4), QUIC
  Initial, HTTP/1.1, h2c HPACK, and HTTP/1.1 responses.
- Four-class domain attribution with per-flow evidence, confidence explanations,
  notes, tags, manual mappings and browser investigation views.
- Deterministic rule-based detection suite with blocklist, baseline, allowlist,
  suppression and configurable thresholds. All findings are indicators for
  analyst review.
- **Activity storyline:** per-source-host narrative with DNS-name-only
  destinations, service grouping, media switches, message metadata, findings,
  evidence links and a plain-narrative view.
- FTP/SMTP/IRC metadata parsers with credential/address/body redaction.
- Incremental SHA-256 file artifacts with a hash blocklist; no content retained.
- Optional offline TLS 1.3 and TLS 1.2 decryption from an NSS key log, feeding
  HTTP/1.1 and HTTP/2 parsers. Keys are never exported.
- JSON, CSV, HTML, styled PDF and compact summary exports; local browser UI;
  worker-thread background analysis; CLI and settings API.
- Security guards: local-only binding, Host/Origin/CSRF checks, traversal and
  upload validation, and a configurable capture-size ceiling.
- 259 automated tests, offline guard, fuzz/property/mutation tools, and
  deterministic scenario fixtures.

### Changed

- Rare first-seen domains are emitted after specific rules and deduplicated.
- Wildcard blocklist IOCs are grouped by matched pattern and base domain.
- `no-preceding-dns` is grouped per source host instead of per flow.
- TLS 1.2 CBC/PRF handling corrected for SHA-1/SHA-256/SHA-384 suites.

### Known limitations

- Memory scales roughly 13x with capture size; the 1 GB / 60 s / 500 MB target
  is not met.
- HTTP/3 QPACK, SMB/Kerberos/LDAP content, live capture and external threat
  intelligence are out of scope.
- Validation uses deterministic synthetic captures; an independent real-world
  corpus benchmark is still needed.
