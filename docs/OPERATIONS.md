# Operations and troubleshooting
## Startup
Run migrations before creating accounts or starting native services. Compose migrates the database in the API container and starts the worker after the API health check passes. A new installation needs a local administrator. No initial password ships with the project.

## Reset an existing administrator password

Use an elevated, interactive local PowerShell, a trusted installation and the same data directory and database configuration as the API. Check that the project, virtual environment and configuration are under trusted control before executing elevated code. For the default Windows installation, open the project root and run:

```powershell
Set-Location 'C:\Users\ST\Desktop\projects\NetSentry'
$env:PYTHONPATH = 'backend'
.\.venv\Scripts\python.exe -m netsentry.cli reset-password admin
```

Type the new password twice at the hidden prompts. The CLI requires 12–256 characters and an existing administrator username. It uses the configured DATABASE_URL or the native SQLite default under NETSENTRY_DATA (var by default). A confirmed reset keeps the user ID and its investigation history, changes the Argon2id hash, revokes every session for that account, and records account.recover in one commit. Other users keep their sessions. Restarting the service is unnecessary for a reset. Sign in with the new password. An older local saved-password helper will still hold the previous password.

An unknown account, insufficient OS privileges, a noninteractive terminal or a confirmation mismatch exits with an error and leaves the password intact. reset-admin is a compatible alias. The create-user command bootstraps a fresh database before opening registration to users.

## Imports
The client posts raw bytes with an independently bounded stream. A queue capacity of 16, two simultaneous uploads, a 16 MiB file limit and a 100,000-frame budget protect a small lab installation. Each analysis also has a 20,000-entry limit for devices, flows and source-minute pairs. The reader checks a four-minute deadline every 128 frames. A queue at capacity returns 429. A processing failure records a reason and rolls back derived data. Re-upload a failed file to retry. The same SHA-256 after successful processing returns the existing import.

A persistent queue and private shared spool allow worker restart. A single worker owns an OS-backed file lock. The pending rows are requeued on acquisition. A capture with a fatal container error has no committed flows or alerts. Non-IP frames, malformed individual decodes and snapshot truncation have separate counters. The first two are excluded from detection, while a snapshot-truncated frame with valid visible headers may still contribute.

## Health
Use the processing panel or GET /api/health. An unavailable worker leaves imports queued. Check that API and worker see the same database and absolute data directory. Start exactly one API process and one worker on one trusted machine. For Compose use `docker compose logs --tail 50 api worker db`. Rebuild the frontend after changing native React source. If login is rejected on plain loopback HTTP, check COOKIE_SECURE. Set it to true when using HTTPS.

## Data lifecycle
Capture age for retention is measured from upload time. Run `python -m netsentry.cli retention` for a preview. Only an operator supplying `--confirm` deletes eligible finalized captures, their per-capture observations, alerts and analyst actions. Incidents, user accounts and audit events persist. The confirmed run also removes older reputation cache entries. Audit logs and incident titles can identify people and need a separate deployment-specific retention decision. A worker restart cleans abandoned spool files older than one hour. Spool removal is ordinary filesystem deletion. Raw data may still exist in backup media or storage snapshots.

Use filesystem permissions and disk encryption appropriate for your lab, especially for temporary capture data. Restrict the database to local application access. Preserve the database and pending spool together in a protected backup. Restore into a private clone and test before switching the lab over.

## Common problems
- **Unsupported format**. Use classic PCAP 2.4 with Ethernet or raw IP. Export PCAPNG to classic PCAP in a local analyzer. The application reports unsupported link types, oversized or incomplete records.
- **Report has unexpected dates**. Detection times come from packet timestamps. Upload, review and export times come from the server clock. All displayed timestamps use UTC.
- **Empty inventory**. Import must finish and contain decodable IP traffic. Offline device observations do not prove current reachability.
- **Unexpected alert**. Check the numerator, direction, threshold and UTC minute against a service schedule. Tune the rule for future imports. Existing evidence preserves its original threshold.
- **No external enrichment**. Local results work without keys. A public address, an enabled provider and explicit per-request consent are required before disclosure. A provider error returns a labeled fallback.
- **Port conflict**. Native Vite development proxies to 8765. For Compose set NETSENTRY_PORT to a free loopback port. The managed Windows sensor expects its native API on 127.0.0.1:8765. A separate Compose stack uses its own database. For address checks and phone troubleshooting, see [deployment networking](NETWORK_ACCESS.md).
- **Low build space**. Multi-stage builds and PostgreSQL use additional space, particularly with Docker's VFS storage driver. Provision sufficient Docker storage for the stack.
- **Enterprise CA**. The Dockerfile accepts an optional BuildKit secret named proxy_ca containing a locally trusted CA bundle for dependency installation. Keep TLS verification enabled.

## Live sensor operations

The [live monitoring guide](LIVE_MONITORING.md) covers DPAPI enrollment, task installation, health, bounded storage, credential rotation and Tailscale Serve.
