# Implementation decisions

This log records the choices that materially affect behavior, validation, or scope. The
authoritative requirements remain `specs/requirements.md`; where a requirement is ambiguous, the
interpretation used by the implementation and tests is stated here.

## Stack and dependencies

| Area | Choice | Reason |
|---|---|---|
| Language/runtime | JavaScript ESM on Node.js 24 | Available locally; built-in test runner, crypto, worker threads, URL/IDNA, and file APIs; no install step or network access. |
| Dependencies | None | Keeps the module offline, auditable, and portable. The test, fuzz, mutation, scenario, and benchmark tools are local scripts. |
| Packet parsing | Purpose-built bounded binary parsers | Makes byte offsets, budgets, and error codes explicit and testable. |
| Storage | In-process `DomainDB` with `Map` indexes | Deterministic, serializable, and sufficient for one capture session; no database service or native module. |
| Tests | `node:test` + `node:assert/strict` | Built into the runtime and works with `--experimental-test-coverage`. |
| Property/fuzz data | Seeded local generators | Reproducible offline runs; 100 iterations per property and 10,000 iterations per fuzzer. |
| UI | Dependency-free view models plus safe HTML renderer | A host can mount views without importing a framework; evidence text is escaped at render/export. |
| PDF | Minimal deterministic PDF 1.4 writer | Avoids a third-party dependency while producing a valid text report. |
| Background | Node worker thread | Meets the background-analysis requirement without a server; degrades to structured errors when workers are unavailable. |

## Protocol decisions

- **Protocol modules are split** into `capture.js`, `ip.js`, `transport.js`, `reassembly.js`,
  `dns.js`, `tls.js`, `quic.js`, `hpack.js`, `hpack-huffman.js`, `http.js`, and `extractors.js`.
  `extractors.js` re-exports the TLS, QUIC, and HTTP entry points for compatibility.
- **QUIC Initial decryption is real**, not a mock. It implements RFC 9001 v1 and draft-29 Initial
  key derivation, header protection removal, packet-number decoding, CRYPTO frame reassembly, and
  ClientHello parsing. Unsupported versions produce `Unavailable` observations with the version
  retained. TLS key-log import and HTTP/3 QPACK decryption are out of scope and are represented as
  partial observations, not fabricated host values.
- **HPACK is real** (RFC 7541): static table, dynamic table with eviction, integer/string coding, and
  Huffman decoding. h2c fixtures are encoded with the local HPACK encoder, so the tests exercise the
  decoder rather than a synthetic shortcut.
- **HTTP/1.1 request-line scanning searches the stream**, not only byte 0, because reassembled
  streams may contain leading data or multiple requests. `pipeline.looksLikeHttp` uses the same
  helper to avoid disagreement between dispatch and extraction.
- **Zero-header HTTP/1.1 requests** are accepted by recognizing an immediate `\r\n` after the
  request line, instead of incorrectly reporting incomplete headers.
- **TCP DNS** uses the two-byte length prefix and the TCP reassembler. DNS resolver flows (ports
  53, 5353, 5355, and 853) are excluded from the `no-preceding-dns` rule.
- **QUIC ports** are treated as UDP 443 for extraction. QUIC on non-standard ports without a
  signature is not discovered.
- **TLS SNI vs HTTP Host** mismatch is evaluated only for observations on the same 5-tuple and
  connection instance. SNI vs DNS mismatch is evaluated only when DNS answers for that SNI exist and
  the answer is associated with the same client where the client is known.

## Normalization decisions

- The canonical form is lowercase ASCII/IDNA, labels joined by `.`, with one trailing dot removed.
  Original strings are always preserved exactly; invalid input returns a `NormalizationError`.
- Node's `node:url` `domainToASCII`/`domainToUnicode` provide IDNA processing. This is UTS #46
  processing rather than a separately certified RFC 5891 library. Tests cover Unicode, Punycode,
  underscore labels, trailing dots, case handling, idempotence, and invalid input. A label that is
  valid under IDNA2003 but invalid under a strict RFC 5891 profile receives a structured error; the
  implementation does not claim to classify every such edge case as a warning.
- Only ASCII labels are lowercased individually; the canonical string is assembled from those
  labels. This keeps the normalizer's lowercase step observable for the required mutation.
- The normalizer does not rewrite `.local`, `.internal`, `in-addr.arpa`, or `ip6.arpa` suffixes.

## Evidence and confidence decisions

- `DomainMappingRecord` aggregates by `(canonical domain, IP, evidence source)` and intentionally
  does not hold a single confidence class. `FlowAttribution` holds per-flow confidence, satisfying
  R11A while avoiding a contradictory single class on a multi-flow mapping.
- Direct evidence must be on the identical 5-tuple and connection instance. HTTP/1.1 Host and h2c
  `:authority` are direct; ECH, absent SNI, and opaque encrypted HTTP are not.
- Strong requires the same internal host and an inclusive effective-TTL window. The effective TTL is
  the minimum TTL across the DNS chain, computed during DNS mapping extraction. A connection exactly
  at the window end remains Strong.
- Weak covers DNS evidence missing the same-host or TTL condition. PTR is always Weak, even when a
  TTL and host happen to line up. PTR never creates a Direct or Strong graph edge.
- Shared IPs do not create inferred graph edges for DNS-only evidence; the graph shows per-flow
  direct edges and explicit expansion edges without a confidence claim.
- DNS observations retain raw query/response wire bytes. Query-only and unsolicited-response
  observations use the corresponding evidence field and never invent the missing timestamp.
- Evidence references are validated against the packet store at insertion. `DomainDB.fromExport`
  restores analyst state and mappings; `fromSnapshot` additionally restores packet rows, name
  resolution, and buffers for worker results.

## Detection interpretations

- `no-preceding-dns` requires a prior DNS A/AAAA answer for the destination, not merely a prior
  query. It is suppressed for internal destinations, mid-session captures, preexisting SYN-ACK
  flows, and resolver traffic. An answer with no A/AAAA records does not suppress the rule.
- DGA requires at least three of five indicators and evaluates the registrable label (including
  common multi-part suffixes). Allowlist/popular/baseline/hash-address inputs suppress it.
- DNS tunneling requires at least two signals and the minimum query count within the configured
  window. DKIM/SPF and ACME names are excluded; configured allowlists apply to the base domain.
- Rare/first-seen findings use "first seen in this capture" when no baseline is loaded and only
  when the domain occurs once. With a baseline, the description names the baseline file.
- NXDOMAIN requires both the count threshold and a full configured window span; all timestamps and
  identifiers are deduplicated before sorting so equal timestamps cannot create phantom gaps.
- Beaconing requires at least the configured number of observations, a coefficient of variation
  below threshold, and a span at least the configured minimum. Two observations produce one gap and
  cannot satisfy a minimum of three.
- Blocklist matching is exact for domains/IPs with wildcard support; a match is emitted once per
  mapping tuple even when a domain and an IP both match.
- All findings set `isIndicatorOnly` and carry "not a confirmed verdict" language; deterministic
  sorting uses rule ID and stable keys rather than input order.

## UI, export, and integration decisions

- The UI layer returns view models and navigation descriptors; it does not ship a browser bundle.
  The PacketScope host source is absent, so actual clicks and visual mounting are not verified here.
  This is reported as partial in the final traceability table where the clause is interactive.
- HTML and CSV outputs escape/sanitize attacker-controlled strings. CSV prefixes cells beginning
  with `=`, `+`, `-`, `@`, tab, or carriage return with a single quote. JSON preserves stored values
  but still uses canonical ordering. PDF reduces text to printable ASCII.
- `packetScopeModels` overlays domain fields onto central models instead of duplicating packet,
  host, flow, or finding stores. `searchModels` searches domains, hosts, flows, packets, and
  findings. `resolveEvidence` revalidates references.
- Exports include confidence classes derived from flow attributions, source types, first/last
  timestamps, evidence references, notes, tags, and the `User-created` label. PDF is intentionally
  a minimal text report, not a styled facsimile of the HTML report.

## Activity storyline decisions

- **Rule-based, not generative.** The storyline is produced by deterministic offline correlation of
  existing DNS/TLS/HTTP/QUIC/flow/finding records. No language model, cloud lookup, or packet re-read
  is used, so the same capture always yields the same narrative.
- **Source IP / destination DNS rule.** The source host is the only IP anchor. Destinations come from
  same-flow SNI or HTTP Host, then TTL-bounded DNS answers from the same host, then weaker DNS
  association explicitly labelled as unconfirmed. If no DNS name exists the text is
  `unresolved external destination`. A validator rejects any storyline containing an unexpected IP
  literal, and the UI/export surfaces only validated destination fields.
- **Services, not raw hosts.** A curated suffix catalog with eTLD+1 handling groups CDN/resource
  hosts under the first-party service (`googlevideo.com` → YouTube) so the narrative matches what an
  analyst recognizes. Unknown destinations remain generic web/connection events.
- **Aggregation is evidence-preserving.** Repeated identical activities are consolidated into one
  occurrence-counted line with all evidence refs merged. Media playback is the exception: distinct
  media keys remain separate to preserve "started a video" versus "switched video".
- **Message excerpts are opt-in.** They are capped at 80 characters, filtered for credential-like
  fields, opaque tokens and IP literals, and disabled in every default configuration. Metadata such
  as counts and sizes is always retained.
- **DNS resolver flows are not narrated as services.** Name resolution is described from DNS
  observations, which carry the queried name and response code; re-describing the resolver flow
  would add noise and an IP-shaped placeholder.
- **Settings affect future analyses only.** Storyline enablement, idle gap, event cap and excerpt
  policy are analysis settings stored in the immutable `analysis.config` snapshot.

## Protocol metadata and decryption decisions

- **Metadata over content.** FTP/SMTP/IRC parsers retain command names, reply codes, safe filenames,
  envelope domains and counts. USER/PASS/AUTH arguments, addresses, subjects and message bodies are
  never stored. Optional chat excerpts follow the storyline's capped redaction policy.
- **File hashes are metadata.** SHA-256 is incremental and bounded (64 MiB per stream, 512 streams).
  A hash is exported only when the stream is complete and within the cap; truncated streams are
  labelled and have no hash. No payload bytes are retained.
- **Hash blocklist is deterministic.** A configured SHA-256 match produces the
  `known-bad-file-hash` indicator with evidence references. It is an analyst lead, not a verdict.
- **Key-log secrets never leave memory.** NSS key-log entries are indexed by ClientHello random and
  used only for decryption. Exports contain a summary (availability and counts), never key material.
- **Explicit decryption status.** Missing keys, unsupported suites, wrong keys and truncated records
  yield `Unavailable`, `Unsupported` or `Partial` states with no invented plaintext. Without a key
  log the existing "HTTP/2 over TLS, authority unavailable" note remains.
- **Decryption reuses existing parsers.** Decrypted client streams are parsed by the same HTTP/1.1
  and HPACK code paths; `assumeH2` only skips a preface that decryption cannot expose. Authority is
  never inferred from SNI — the TLS observation supplies that attribution separately.
- **Settings remain future-only.** Key-log path, file-hash limits and the hash blocklist are analysis
  settings captured in the immutable per-analysis config snapshot.

## Memory decisions

- **Aggregate before allocating.** Generic connection/encrypted, DNS and repeating events are grouped
  before full event records are created. This cut pre-aggregation events from 7,269 to 1,581 without
  changing the surviving narrative or its evidence.
- **Defer evidence expansion.** Events hold observation references until after aggregation; packet
  references are materialised only for survivors, so discarded events never allocate evidence arrays.
- **Validate in place.** Destination redaction and detail sanitization mutate surviving events rather
  than cloning them again, and the no-IP check skips lines without IP-shaped tokens.
- **Honest residual gap.** Pre-aggregation and deferred evidence expansion reduced peak RSS by
  roughly 28 MB on a representative synthetic capture. Reliably crossing the 500 MB budget for
  large captures needs the P0 streaming/disk-backed evidence-store redesign, not a flag or a forced GC.

## Fresh-input validation decisions

- 26 acceptance-style tests generate their own PCAPs instead of reusing the committed fixture catalog,
  so accuracy is measured on new inputs. They cover browsing, multi-host isolation, message privacy,
  DNS failures/tunnelling, beaconing, DoT/DoH, blocklists, IPv6, out-of-order TCP, mDNS, QUIC,
  key-log decryption, file hashes, control-stream metadata, determinism, malformed frames, settings
  immutability and exports.
- Three defects found by these tests were fixed with regressions: DNS `queryName` objects were
  rejected by the storyline, single evidence objects broke `.flat()`, and HTTP download hashes
  included response headers. These were silent accuracy bugs, not cosmetic issues.
- Known enhancement candidates from the scenarios: correlate multicast mDNS responses to queries
  from a different source address, include short request paths in decrypted media events, widen the
  service catalog, and complete the P0 evidence-store redesign for the memory budget.

## Conservative holdout decisions

- Only evidence-backed, low-risk corrections were applied after the holdout review: reject IP-literal
  SNI, group wildcard IOCs by pattern/base domain, aggregate beacons by destination domain across
  ports/addresses, aggregate distributed login attempts by target, and add a volume-gated word-list DGA
  rule. Ten tests cover both the detections and the benign traps.
- Per-(host, IP, port) beacon findings are retained alongside the new domain-level finding: they
  describe different evidence and removing them would break existing answer-key expectations.
- The remaining holdout shapes are deferred, not silently ignored: several are explicitly described by
  the answer key as accepted gaps, and adding naive rules would fire on the N07/N11/N12 benign traps.

## Summary, grouping and TLS decisions

- The compact summary export intentionally drops packet rows, evidence references and observation
  arrays. It is a shareable view, not a second evidence archive; the full JSON remains authoritative.
- `no-preceding-dns` is grouped per source host, not per destination address. A fan-out host must
  produce one lead with a distinct-destination count, otherwise the Info list stays as noisy as the
  raw flow list. All flow evidence and timestamps are retained.
- TLS 1.2 decryption selects the PRF hash from the cipher suite: MD5+SHA1 for older suites, SHA-256
  or SHA-384 for suites ending in those names. CBC strips the MAC before AES-CBC and then strips only
  PKCS#7 padding. Wrong keys and unsupported suites remain explicit status values.
- Key-log material is never written to any export; stress tests assert this for both TLS versions.

## Validation decisions

- Scenario expectations are declarative projections derived from the scenario design. The writer
  never runs the analyzer to produce expectations. Committed captures are regenerated byte-for-byte
  from the catalog, and the test suite verifies both the projection and the bytes.
- The mutation harness copies the tree to a temporary directory, mutates one site, runs the full
  suite there, and reports a mutation as caught only when a test fails.
- The offline guard preload blocks network primitives; the offline suite runs all tests, including
  the guard's own test, under that preload. The normal suite skips the guard test because it would
  otherwise have to disable network access for the runner itself.
- Coverage uses Node's built-in V8 coverage. The R28.3 subsystems are reported separately from
  supporting modules; supporting-module coverage is reported honestly but is not used to claim the
  parser/normalizer/correlation/detection target.
- Benchmark numbers are machine-specific and are recorded from the completed benchmark run. The
  1 GB/500 MB design target is not claimed: the packet session retains packet bytes, so a 1 GB
  capture projects to ~13-14 GB resident. A configurable `maxCaptureBytes` guard (default 256 MiB)
  rejects inputs that would exceed a safe ceiling.
- `tshark` 4.6.10 is available and the 9-check cross-verification passes. Zeek is not installed.
  The compensating controls remain the declarative scenario catalog, property tests, fuzzing,
  mutation testing, and fixture byte checks.

## Ambiguities resolved conservatively

- "Confidence_Class" on a mapping is represented by associated per-flow attributions rather than a
  single stored field because R11A.3 explicitly says the mapping does not hold one class.
- "Within a valid Observation_Window" for SNI/DNS mismatch is implemented as DNS answers for the
  same client existing for that name; the current rule does not additionally expire the answer at
  the TLS timestamp. This is documented as a partial clause in the final report.
- "Online reverse DNS" is not offered in the shipped module. PTR records present in the capture are
  parsed, and analyst/imported PTR mappings can enter correlation, but no resolver function is
  invoked by default.
- DHCP hostname association remains optional per R27.2 and is not implemented.
- IPv6 privacy-address ambiguity and NAT annotation (R27.3/R27.4) are not implemented; they are not
  silently approximated.
