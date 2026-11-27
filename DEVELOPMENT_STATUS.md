# NetSentry development status
## Workspace and scope
The software was built in the private cloud development workspace. The intended Windows destination is C:\Users\ST\Desktop\projects\NetSentry. Remote Desktop Commander reported zero connected devices at verification. Windows and Kali host installation remain unverified. The GitHub connector could read the owner's empty private repository. The owner manages remote uploads.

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
| Remote delivery | Windows placement depends on a connected device. The user retains control of GitHub uploads. |

## Remaining limits
Classic PCAP only. The packet inspector retains at most 256 decoded headers per capture. Device discovery is passive. Live host statistics are cumulative counters, while PCAP analysis operates on authorized recordings. The application does not start a live packet collector. Raw frames, DNS names and HTTP URLs are discarded. High-volume, multi-tenant production operation, detection precision/recall on real labeled traffic, hosted CI execution, live external-provider results and native Windows/Kali verification remain outstanding. See docs/MODULES.md for per-module limits and docs/PERFORMANCE.md for measured capacity.
