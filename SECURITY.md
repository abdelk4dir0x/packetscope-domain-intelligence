# Security policy

## Supported versions

Only the latest published version receives fixes. The project is pre-1.0;
breaking changes may occur between minor releases.

## Reporting a vulnerability

Please use GitHub's **private vulnerability reporting** on this repository's
Security tab. Do not open a public issue for a security problem.

Include:

- affected version and platform
- reproduction steps or a minimal capture
- impact and suggested mitigation

You should receive an acknowledgement within a few days. Fixes are released
with a CHANGELOG entry and a regression test.

## Security posture of the tool

- Analysis is offline and makes no outbound network calls.
- The local web UI binds only to `127.0.0.1`, validates Host/Origin and CSRF
  tokens, and rejects traversal, hidden files and oversized uploads.
- Completed analyses are immutable; settings changes affect future analyses only.
- NSS key-log secrets are held in memory for decryption and are never written
  to exports, UI responses or error messages.
- FTP/SMTP/IRC credentials, addresses and message bodies are not retained;
  file payloads are hashed and discarded.
- `maxCaptureBytes` (default 256 MiB) is a safety ceiling, not a performance
  target. It rejects oversized captures before parsing.

Please never commit real key logs, live captures with personal data, or
credential material to this repository.
