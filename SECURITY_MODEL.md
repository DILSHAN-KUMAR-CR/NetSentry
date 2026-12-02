# Security model
Each workspace has its own membership and data. Analysts can read captures and reports for their workspace, submit approved captures and record investigations. Administrators also manage accounts, rules and retention policy. The local operator controls service startup, initial account setup, secrets and confirmed retention. Physical or operating-system access to the deployment is privileged.

## Boundaries
- Public registration creates an identity with no workspace memberships. Anyone who can reach the service can register. Registration attempts use a separate hashed origin budget and retain failed and successful attempts for throttling. Account creation and its audit entry commit together. A local elevated operator can reset an existing administrator and revoke all their sessions in one transaction.
- The parser reads finite local files and opens no capture sockets. Device discovery is passive. Live counters come from read-only OS statistics.
- Passwords use Argon2id. Server-side sessions use random 256-bit tokens with SHA-256 digests at rest and an absolute eight-hour expiry. Logout revokes the row. Sign-in responses use a generic error. Invalid attempts are rate-limited by direct client IP over five minutes.
- The session cookie is HttpOnly with SameSite Strict. Set COOKIE_SECURE with HTTPS. State-changing routes require a custom same-origin header. Cross-site browser requests are rejected and CORS is disabled. Loopback is the intended bind address. Do not expose an unencrypted lab service to a LAN.
- Pydantic validates mutation inputs. SQLAlchemy binds values. Validation responses omit submitted password values. React renders evidence as text. CSV exports neutralize spreadsheet formula prefixes. PDF text is escaped before paragraph layout.
- Capture names are display metadata. Server-generated names address private temporary files. Raw content is never served by the API. IP and MAC identifiers, flow metadata, hashes and action notes are sensitive. MAC addresses represent adjacent Ethernet observations. An IP-to-MAC observation is meaningful only in the correct capture topology.
- Raw DNS names, URLs, cookies, HTTP bodies and credentials are excluded from persistence. Optional model requests send only rule ID, observed count and threshold. The endpoint must be configured by a trusted operator using HTTPS. Optional reputation lookups send one approved public IP to AbuseIPDB. Rate limiting, bounded response size, timeout and caching limit exposure.
- Audit entries are written in the same transaction as state changes. The database operator can modify stored audit history. Operators requiring tamper-evidence must use an externally protected audit system.
- Workspace queries verify membership on each request. MFA, SSO, per-case permissions, automatic key rotation and distributed rate limiting fall outside this release. Reverse proxies require independent configuration and trusted TLS handling.

## Risk validation
See TEST_PLAN.md and DEVELOPMENT_STATUS.md for observed tests, dependency audit scope and local deployment results. Security and detection evaluation on representative privately authorized traffic remains outstanding.

## Live capture boundary

Session control requires sensors.manage. Session reads require workspace membership. Export requires reports.export. The API verifies the browser Origin, expiring session cookie and workspace membership throughout a WebSocket subscription. One-use enrollment codes expire after ten minutes. Agent credential hashes, per-sensor authorization, outbound polling and session sequence checkpoints protect ingestion. No raw payloads enter storage or the analyst. See [live monitoring](docs/LIVE_MONITORING.md).
