# API reference
The compiled UI calls the same-origin /api service. Workspace operations authenticate with an HTTP-only cookie. Sensor heartbeat and telemetry endpoints authenticate with an enrolled bearer token. Mutations require X-NetSentry-Request with value 1. Send JSON with Content-Type application/json. The capture endpoint accepts raw application/octet-stream bytes. Timestamps are Unix seconds in UTC. The generated OpenAPI description is in openapi.json.

| Method and path under /api | Purpose |
|---|---|
| GET /workspaces, POST /workspaces | List your memberships or create a workspace as its administrator. Creation takes a name. |
| POST /workspace/members | Workspace administrator grants an existing username membership with a defined workspace role. |
| GET /captures/{id} | Inspect one capture in the selected workspace. |
| GET /health | API, database and worker status |
| POST /register | Create an analyst from username and password. Returns 201, issues no session cookie and rejects extra fields. Duplicate names return 409, invalid fields return 422, and the sixth attempt within five minutes from one direct client address returns 429. |
| POST /login, POST /logout, GET /me | Start, revoke or inspect a session |
| POST /captures?name=example.pcap | Queue or deduplicate a bounded classic PCAP. HTTP 202 means queued and HTTP 200 returns an existing import. |
| GET /captures | Processing state, SHA-256, timestamps, counters and errors |
| GET /captures/{id}/packets | First 256 decoded header observations in original frame order, total decoded count and sample availability |
| POST /incidents/{id}/alerts | Link an unassigned alert using alert_id. Conflicts return HTTP 409. |
| GET /overview | Metrics from up to 30 completed captures, recent signals, trends and queue state |
| GET /devices?q=, GET /flows | Address observations and directional capture-scoped conversations |
| GET /host | Live cumulative byte and packet counters on the API host |
| GET /alerts?q=&severity=&status= | Filter by text, priority and disposition |
| GET /alerts/{id}, PATCH /alerts/{id} | Evidence and chronological analyst history. Update takes expected, status and optional note. |
| POST /incidents, GET /incidents, GET /incidents/{id} | Open an investigation using title and alert_id, list incidents or inspect the timeline |
| GET /rules, PUT /rules/{key} | Rule definitions and administrator changes to threshold and enabled |
| POST /alerts/{id}/explain | Locally generated findings and hypothesis, with an external option |
| POST /intelligence/{ip} | Offline classification or explicitly authorized reputation lookup |
| GET /reports/{id}.csv, GET /reports/{id}.pdf | Download the alert investigation and its audit context |
| GET /settings, PUT /settings/retention, POST /users | Administrator audit view, policy and account creation |

List routes for captures, flows, devices, alerts and incidents accept a zero-based offset and return up to 50 rows. Known validation errors return a detail message. A 401 indicates an expired or missing session, 403 indicates a role or same-origin check, 409 indicates a concurrent change, 413 indicates oversize input, 415 indicates a wrong upload media type and 429 indicates throttling or a full queue. An accepted upload may later fail structural validation in the worker. Poll captures until status is complete or failed.

```json
{"expected":"open","status":"acknowledged","note":"Compared the observed ports with the approved service list."}
```

Both optional service routes accept `{"external":false}` by default. An administrator configures fixed provider credentials in the environment. Per-request explicit consent is required for outbound requests. Capture files, raw DNS questions, URLs and analyst notes stay outside provider requests.

## Implementation references
The project checked FastAPI upload semantics against the official source documentation, Scapy's reader implementation against its official repository, SQLAlchemy 2.0 session semantics, the Alembic tutorial and Vite's current guide. The bounded raw-body format and classic-PCAP reader are deliberate local implementations. Executed integration tests verify the installed package combination.

- [FastAPI request files](https://github.com/fastapi/fastapi/blob/master/docs/en/docs/tutorial/request-files.md)
- [Scapy reader implementation](https://github.com/secdev/scapy/blob/master/scapy/utils.py)
- [SQLAlchemy session basics](https://docs.sqlalchemy.org/en/20/orm/session_basics.html)
- [Alembic tutorial](https://alembic.sqlalchemy.org/en/latest/tutorial.html)
- [Vite guide](https://vite.dev/guide/)

Data endpoints take the workspace_id query parameter and check membership on every request. Omitting it selects the only membership for older single-workspace clients. Zero or multiple memberships without a selection return 403. A foreign resource ID in an authorized workspace returns 404.

Platform operations and provider examples are in [Platform operations](PLATFORM.md).

## Live sensor API

User routes use the normal session cookie and workspace_id. GET /api/live/sensors lists discovered interfaces. PUT /api/live/sensors/{id}/enabled controls admission. GET and POST /api/live/sessions list and request captures. GET /api/live/sessions/{id} returns bounded telemetry. POST /api/live/sessions/{id}/{pause,resume,stop,export} controls or exports that session. WS /api/live/stream/{id}?workspace_id=N requires a matching browser Origin and a valid workspace session. POST /api/sensor/exchange consumes a ten-minute code via bearer authentication and returns the credential only to a non-browser agent. POST /api/sensor/live/poll publishes inventory and retrieves the current lease. POST /api/sensor/live/{id}/report ingests sequential metadata batches. All mutations require the existing X-NetSentry-Request header.
