# Examples

## Analyse a capture and write HTML

```powershell
node bin/packetscope.js analyze capture.pcap --out report.html
```

Replace `report.html` with `.json`, `.csv` or `.pdf` to change format.

## Analyse with an allowlist and a local key log

1. Copy `settings-template.json` and edit it.
2. Add trusted domains to `allowlist` or `baseline`.
3. Set `keyLogFilePath` to your local NSS key log if you have one.
4. Run:

```powershell
node bin/packetscope.js analyze capture.pcapng --config my-settings.json --out report.json
```

Key-log secrets are used in memory only and never appear in reports.

## Write a compact shareable summary

```powershell
node bin/packetscope.js analyze capture.pcap --out report.json --summary summary.json
```

The summary contains metrics, findings, storyline events and file hashes, but
no packet rows or raw evidence references.

## Start the local browser UI

```powershell
npm start
# or: node bin/packetscope.js serve --no-open
```

The server binds to `127.0.0.1` only and serves all assets locally.

## Notes

- Use synthetic or redacted captures in examples and bug reports.
- Never commit key logs, credentials or personal data.
- Settings apply only to analyses started after the change.
