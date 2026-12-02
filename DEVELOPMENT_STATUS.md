# NetSentry development status

## Console redesign, 29 November 2026

The Windows installation in C:\Users\ST\Desktop\projects\NetSentry is running the redesigned console on http://127.0.0.1:8765 with its separate worker online. The working tree remains uncommitted on main.

Home, login, the favicon and the loading state share an original faceted-glass sphere identity. The global workspace menu reloads authorization and data on switches. The user panel opens the current account profile. Analyst Console opens the existing permission-checked analyst tools. Network Architecture shows observed endpoint pairs and sensor associations, supports keyboard and pointer layout controls, and exports current authorized evidence.

The API adds GET/PUT /api/me/profile, GET /api/architecture, GET /api/architecture/scopes, PUT /api/architecture/scopes/{id}, POST /api/architecture/analyze and POST /api/architecture/export. These use the existing session, workspace membership, capability, inventory, audit, sensor, PCAP and telemetry modules. The optional user_profiles table stores self-managed name and contact email. Scope approvals and registered device classifications use existing workspace settings.

| Verification | Result |
|---|---|
| Windows SQLite, Linux SQLite, Linux PostgreSQL | All 90 backend tests passed on each engine/host combination. |
| Frontend | 20 tests passed on Windows and Linux. TypeScript and Vite production builds passed on both. |
| Windows and Linux browser | Sign-in and onboarding, workspace switching, restricted knowledge, profile editing, analyst navigation, scoped analysis, keyboard and pointer topology interaction, fullscreen, export, mobile width and sign-out passed. |
| Existing PCAP workflow | Linux browser exercised the bundled capture, six detections, evidence inspection, disposition, incident, PDF download and mobile sign-out against disposable API and worker processes. |
| Installed database | Rehearsed on a private SQLite copy and applied offline. Compared original columns across 26 tables, checked integrity and foreign keys. Alembic reported no drift at ae412cb8d609. |
| Backups and screenshots | Private Windows backup and test logs are in var/backups/redesign-1795955576400. Desktop and mobile screenshots are in docs/screenshots/redesign. They show synthetic evidence processed in a disposable workspace. |

Operational instructions, scope limits and exact startup and verification commands are in docs/CONSOLE.md. The topology is a bounded evidence view. Private targets require an approved scope for targeted analysis. Actual physical links, unreported hostnames and device liveness generally require additional evidence. Production deployment and live provider verification remain as documented in the preceding platform milestone.

### Files added by the redesign

- backend/migrations/versions/ae412cb8d609_profile.py
- backend/netsentry/architecture.py
- docs/CONSOLE.md
- docs/screenshots/redesign/architecture-mobile.png
- docs/screenshots/redesign/architecture.png
- docs/screenshots/redesign/home-mobile.png
- docs/screenshots/redesign/home.png
- frontend/src/Architecture.test.tsx
- frontend/src/Architecture.tsx
- frontend/src/Home.tsx
- frontend/src/Profile.tsx
- frontend/src/WorkspaceMenu.tsx
- frontend/src/art/mark.svg
- frontend/src/art/prism.svg
- frontend/src/console.css
- frontend/src/vite-env.d.ts
- scripts/design_browser.py
- tests/test_architecture.py

### Existing files updated by the redesign

- DEVELOPMENT_STATUS.md
- README.md
- backend/netsentry/accounts.py
- backend/netsentry/main.py
- backend/netsentry/models.py
- backend/netsentry/permissions.py
- docs/openapi.json
- frontend/index.html
- frontend/src/Login.tsx
- frontend/src/Permissions.tsx
- frontend/src/Workspaces.test.tsx
- frontend/src/Workspaces.tsx
- frontend/src/main.tsx
- frontend/src/ui.tsx
- frontend/vite.config.ts
- scripts/browser_check.py
- scripts/verify_platform_migration.py
- scripts/workspace_browser_check.py


## Windows release verification, 29 November 2026

The installed project is on main at 1e92f7f with the implementation in the working tree. The Windows API served the built console on loopback port 8765, and its separate native worker reported online. The existing runner metadata points to the launched local processes. No sensor interface was enabled during verification.

| Check | Result |
|---|---|
| Windows SQLite | 78 backend tests passed using disposable databases. |
| Linux SQLite and PostgreSQL | 78 backend tests passed on each database engine. |
| React and TypeScript | 18 frontend tests and the production build passed on Windows and Linux. |
| Browser and native sensor | Both operating systems passed enrollment and a loopback heartbeat, workspace switching, denied deep links, asset registration, document upload and restricted search. |
| Installed migration | Rehearsed on a copy and applied offline. All original values across 18 application tables matched. Integrity, foreign keys and Alembic schema checks passed at cf13c441bcf4. |
| Populated PostgreSQL migration | The disposable rehearsal preserved all original table rows and reached the same head without drift. |
| Performance | One Linux SQLite API and worker run processed all 100,000 synthetic frames in 16.26 seconds. Across 146 overview polls, p95 latency was 9.47 ms. |
| Container | Compose configuration validated. Current backend source loaded 60 OpenAPI paths and passed migration checks in an isolated copy of the previous container filesystem. The development Docker daemon exhausted disk space before a fresh stack could launch. |

The private Windows backup and verification logs are in var/backups/roadmap-1795939898060. The pre-upgrade SQLite snapshot is before.sqlite and the working-source archive is source.zip. The migration command output is in installed-migration.log. The module acceptance checklist, provider permissions, configuration examples and rollback steps are in docs/PLATFORM.md.

The next deployment check is to build the final container on a host with enough Docker storage, start its API, worker and PostgreSQL, and run the workspace browser workflow. Then verify the AWS, Azure and GCP adapters against authorized read-only accounts with one known inventory item and one known flow per account. Physical-interface capture, external reputation and model services and sustained multi-tenant load require separate field verification. Production readiness remains unassessed.

## Workspace and scope
The software was built in the private cloud development workspace. The intended Windows destination is C:\Users\ST\Desktop\projects\NetSentry. Remote Desktop Commander delivered the verified local bundle to that Windows folder. Native Windows installation passed using project-local Python 3.12.16, SQLite and Node.js 24.22.3. Kali host installation remains unverified. The GitHub connector could read the owner's empty private repository. The owner manages remote uploads.

## Milestones
| Milestone | Implemented work and verification |
|---|---|
| 1. Environment | Local Git history, Python 3.12, npm, Docker, PostgreSQL and Chromium verified. |
| 2. Product and design | PRD, architecture diagram, security boundaries and acceptance plan in the repository. |
| 3. Database | SQLAlchemy models, Alembic migrations, explicit constraints, relational foreign keys and indexes. SQLite and PostgreSQL integration tests. |
| 4. Capture analysis | Bounded streaming intake, digest deduplication, private spool, classic PCAP decoding and sampled packet inspector. Endianness, nanosecond/microsecond clocks, raw IPv6, VLANs, malformed containers and privacy fields tested. |
| 5. Traffic | Capture timestamps, directional flows, devices, live host counters, exclusive protocol counts and historical trends. Fixture and browser counts verified. |
| 6. Detection | Seven editable rules. Tests check enabled/disabled behavior, thresholds, a benign control, historical evidence and rule/source/minute labels. |
| 7. Casework | Alert search and dispositions, linked multi-alert incidents, conflict checks, investigation timelines and audit events. |
| 8. Frontend | Twelve analyst/admin sections, header inspector, responsive navigation, data-backed charts and evidence views. |
| 9. Intelligence | Offline IP scope and consent-based AbuseIPDB adapter, cached results, bounded response, cooldown and rate-limit fallback. External responses tested with isolated substitutes. |
| 10. AI | Local findings with protocol context, hypothesis and defensive follow-up. Optional HTTPS model adapter with explicit, minimal disclosure. Live provider credentials were not used. |
| 11. Auth and reporting | Argon2id, opaque expiring sessions, RBAC, CSRF guard, export audit, printable PDF and formula-safe CSV tested. |
| 12. QA | 42 backend tests on each database, eight frontend tests, type check, browser journey, dependency checks and static analysis. |
| 13. Deployment | Multi-stage image, private loopback binding, PostgreSQL health checks and non-root API/worker. GitHub Actions workflow included for future use by the owner. |
| 14. Delivery | Source, sample PCAP, local history, operating notes, screenshots and per-criterion results packaged for review. |

## Phase 2 workspace isolation

Workspace membership now scopes captures, header samples, inventory, alerts, incidents, reports, rules, settings, enrichment, audits and queued analysis. Legacy lab preserves existing users and observations. Public registrants start without membership. Workspace selection uses a per-tab URL and the server checks it on each request. The migration and private backup procedure are in docs/WORKSPACES.md.

Windows and cloud verification passed with 59 SQLite backend tests, 16 Vitest tests, TypeScript and the production build. The two-workspace tests covered independent capture deduplication and rule evaluation, denied foreign IDs, settings, exports and explanations. A browser on Windows and Linux verified an unauthorized deep link, an explicit membership grant and switching between analyst and administrator views.

The Windows SQLite migration was rehearsed on a private copy and applied offline to var/netsentry.db at revision c82d39ba2104. Before and after migration, verification compared every original column across 15 application tables, checked legacy roles and rule backfill, and validated SQLite integrity and foreign keys. Alembic reported no schema drift. The private pre-migration database and working source backup are under var/backups/phase2-1795889428147/. Verify with scripts/verify_workspace_migration.py and reproduce the UI check with scripts/workspace_browser_check.py.

Next task: test the populated migration and isolation suite on PostgreSQL before a PostgreSQL rollout, then extend membership administration for Phase 3.

## Phase 1 authentication

Phase 1 adds public analyst registration, a separate sign-in, an independent five-attempt registration budget per direct client address per five minutes, and local administrator password recovery with session revocation. The schema and stored data format are unchanged. The Windows SQLite regression run passed 56 backend tests and 14 frontend tests. TypeScript and the Vite production build passed. A browser using a disposable database exercised registration, separate sign-in, analyst access, denied administrator settings and sign-out. Pytest used a fresh temporary root because Windows denied cleanup of an older pytest-current link. See README.md for regression commands and docs/OPERATIONS.md for the reset CLI.

## Acceptance evidence
| Criterion | Result in the cloud lab |
|---|---|
| Backend and frontend start | Real requests to compiled UI and FastAPI. Browser flow from sign-in through sign-out. |
| Schema initializes | Alembic upgrade runs on fresh SQLite and PostgreSQL. Schema drift checks run against the migrated database. |
| Authentication and authorization | Session expiry, logout, CSRF, wrong credentials, rate limits and forbidden administrator changes exercised in automated tests. |
| Capture validation and inspection | The labeled file has 252 decoded frames, 72 directional flow groups and five IP endpoints. Header inspection records all 252 of this fixture's frames, including 12 DNS questions. A two-copy input demonstrates the 256-header limit. |
| Detection reproducibility | The fixture generates exactly six signals across two UTC minute windows. Each has a matching source, observed value, threshold and rule. Other rules have independent threshold tests. |
| Alerts and incidents persist | Real database reads verify disposition history, audit events, conflict responses, incident membership and related-alert links. |
| Dashboard uses backend data | Browser assertions check the 252 total and six detections after a real upload; screenshots are in docs/screenshots. |
| Reports | CSV was parsed and compared with alert, incident and history values. PDF structure and a real browser PDF download were verified. |
| AI fallback and enrichment | Local explanation works with no model key. Adapter tests verify rate limits, cached data and exactly what is sent with consent. Paid/external APIs were not called. |
| Test execution and build | See docs/verification and TEST_PLAN.md. Each backend run produced one upstream Starlette TestClient deprecation warning. |
| Dependency and application security checks | pip-audit and npm audit reports are in docs/verification. Security tests cover roles, secret-safe validation behavior, same-origin mutation guards and safe export rendering. No independent penetration assessment has been performed. |
| Docker integration | PostgreSQL, API and worker started with Compose. A complete investigation was exercised on that stack. Cloud dependency installation used the executor's trusted CA as an ephemeral BuildKit secret. |
| Documentation and repeatability | README, PRD, architecture, API reference and generated OpenAPI schema, threat model, test plan, demonstration, local lab setup, performance results and commit guide are included. |
| Remote delivery | Windows placement and local startup verified. The user retains control of GitHub uploads. |

## Remaining limits
Classic PCAP only. The packet inspector retains at most 256 decoded headers per capture. Device discovery is passive. Live host statistics are cumulative counters, while PCAP analysis operates on authorized recordings. The application does not start a live packet collector. Raw frames, DNS names and HTTP URLs are discarded. High-volume, multi-tenant production operation, detection precision/recall on real labeled traffic, hosted CI execution, live external-provider results and native Kali verification remain outstanding. See docs/MODULES.md for per-module limits and docs/PERFORMANCE.md for measured capacity.

## Windows verification
The native Windows run passed 42 backend tests and eight frontend tests. Alembic reported no schema drift. Vite built the production UI. The Chrome workflow passed sign-in, PCAP import, DNS header filtering, six detections, incident creation, PDF download, mobile navigation and sign-out. Screenshots are in test-results/windows-browser. This run used SQLite and the labeled offline fixture.

## Current platform implementation

The roadmap checklist and live verification procedures are in docs/PLATFORM.md. New implementation includes workspace RBAC, asset inventory, sensors, normalized telemetry, log import, signal correlation, IOC feeds, cloud adapters, document retrieval and analyst reports. Changed areas include platform models and three migrations, FastAPI routers, React environment and investigation pages, sensor and migration utilities, and integration and browser tests.

Development verification passed 78 backend tests on each of SQLite and PostgreSQL, 18 frontend tests and the production build. The populated PostgreSQL rehearsal compared all 18 original tables and Alembic found no drift. Chromium exercised workspace switching, asset registration and restricted-document retrieval. Resume field verification from docs/PLATFORM.md. Cloud accounts, authorized physical interfaces and model services require operator configuration. Earlier milestones below preserve the verification history.

## 2026-12-02 | Browser-controlled local sensor

The Windows API, frontend, worker, and Npcap sensor use workspace-scoped identities and live capture sessions. The host-authorized installation enrolls Legacy lab, lab, and space; newly created workspaces get distinct sensors. New self-registrations get their own lab. Capture requires a workspace administrator and an explicit start. A machine-local lock prevents simultaneous use of the same adapter across enrolled identities in the host user session.

SQLite migration b102c82de710 was backed up and rehearsed. All 27 original application tables compared equal before and after migration; integrity and foreign-key checks passed. Windows evidence is under var/backups/live-20261201-192834. The Edge hardware check replayed the existing private PCAP locally, then captured 18 packets on the Intel Wi-Fi 6 AX201, with 11 displayed flows and 13 observed endpoints. It exercised the live socket, pause, resume, mobile-sized stop, export and history in a disposable database. Windows frontend tests passed (22), and the production build passed. The Windows backend regression run passed 96 tests (two library warnings) using an isolated pytest temp directory. The backend tests cover isolated signup, separate credentials, revocation, capture locking, and existing workspace behavior.

Phone access over a tailnet and Windows reboot recovery still need an end-to-end check. Live views summarize sampled observations; physical Wi-Fi coverage, upstream drops, and throughput estimates have the limitations documented in docs/LIVE_MONITORING.md.
