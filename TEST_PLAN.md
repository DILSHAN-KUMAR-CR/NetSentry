# Verification plan
Run from the project root. Integration tests initialize a private temporary SQLite store. PostgreSQL tests require a **disposable database named netsentry_test**. The suite clears that database's application tables between cases.

```sh
python -m pip install -r tests/requirements.txt
python -m pytest -q
ruff check .
ruff format --check backend capture scripts tests
npm --prefix frontend ci
npm --prefix frontend test
npm --prefix frontend run build
npm --prefix frontend audit
pip-audit --disable-pip --no-deps -r backend/requirements.txt
```

For PostgreSQL, set NETSENTRY_TEST_DATABASE to a dedicated postgresql+psycopg URL ending in /netsentry_test, then rerun pytest. A fresh migration precedes the tests. Verify schema drift separately with `alembic check`. Use sample credentials solely in isolated test workspaces. The database credentials must differ from those in a deployed lab.

## Acceptance layers
- **Parser and rule units** cover classic-PCAP byte order, timestamps, VLAN and raw IPv6, DNS label minimization, plaintext HTTP evidence, malformed input, inclusive thresholds, disabled rules and normal traffic.
- **Workflow integration** covers durable import, SHA-256 deduplication under concurrent submission, retry and restart recovery, unchanged historical thresholds, atomic failure, filters, incident history, PDF/CSV content, retention, admin roles, session expiry, logout and CSRF. The fixture's exact rules, sources and minute buckets are checked.
- **Optional adapter tests** substitute isolated HTTP responses to evaluate minimization, cache hits, rate limits and fallback. No paid or external service calls are required by the suite.
- **Frontend units** check UTC formatting, number and rule display, guarded JSON mutation, API errors, empty-state rendering, count-derived protocol shares, alert escaping and accessible error feedback. TypeScript strict checking and Vite production builds are separate gates.
- **Browser integration** uses a real backend and worker plus a disposable analyst workspace. Install Chromium with `python -m playwright install chromium` or set CHROMIUM_EXECUTABLE to a compatible installed browser. Start the compiled app against an empty disposable DB and create a test administrator. Set NETSENTRY_TEST_USER and NETSENTRY_TEST_PASSWORD, then run `python scripts/browser_check.py`. The script imports the fixture, polls completion, checks chart counts, changes an alert, downloads a PDF and verifies mobile navigation. Screenshots default to test-results/screenshots. Its expected 252-packet total assumes the fixture is the only completed import.
- **Deployment** needs a clean database volume, compiled frontend, unprivileged API and worker, and a healthy API response. Repeat the browser workflow against Compose. Test clean install and restart on each target OS.
- **Performance** uses progressively larger real files generated from the labeled packet mix, plus an end-to-end measurement during an active import. See docs/PERFORMANCE.md. Measure both throughput and memory. Investigate changes in counts before comparing timing.

## Outstanding validation
Measure precision, recall, per-rule false positives and false negatives using held-out, operator-approved traffic with independently adjudicated labels. Stratify by host role, capture truncation, retransmissions and window boundaries. Test disk exhaustion, arbitrary worker termination during commit, large long-lived databases and repeated concurrent users before a broader deployment. Run target-specific Windows and Kali acceptance tests on those actual systems.
