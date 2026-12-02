# NetSentry console and network architecture

Home uses the original NetSentry glass sphere as an animated link to Network Architecture. The sidebar mark returns to Home, the header opens the workspace menu, and Analyst Console opens the existing AI tools when permitted. Switching workspaces reloads the application, resolves membership and permissions again, and preserves list-level routes. Object-specific routes reset to Home. New accounts first create or select a workspace. The clickable identity panel opens Profile. Sign out is a separate action there.

## Analysis scope and evidence

A workspace administrator registers an asset under Network assets and then explicitly enables passive analysis under Home → Manage authorized scopes. An analyst or administrator can enter a single IP, aligned CIDR or inclusive same-family range inside that approved asset. The API reads existing evidence. It opens no network connections to the target. Analysis is limited to 12 attempts per user and workspace per five minutes. Accepted requests and validation/scope denials are audited. A loopback client can receive local API-host address suggestions inside approved local networks in the designated host workspace (NETSENTRY_LOCAL_WORKSPACE, default 1).

The architecture view reads workspace-owned PCAP devices and flows, normalized telemetry, registered metadata and sensor heartbeats. An observed edge represents a pair of endpoints with at least one recorded flow. The dashed edge identifies its reporting sensor. A registered asset is displayed as an observed endpoint only when evidence exists. Registered names and device types are operator labels. Unclassified devices remain Other. A stale heartbeat moves to Warning after 75 seconds and Offline after 120 seconds. Historical endpoints have Unknown health. Nodes represent network addresses and enrolled sensors. Hostnames, physical links and true device identity may be unavailable. A sensor belongs to its enrollment subnet and may appear as a context node in a narrower address query.

The map samples the latest 1,000 entries from each source by insertion ID, up to 72 nodes, 36 sensor nodes, 140 links and 500 asset scopes. Processing loops share a three-second budget. The counts describe that view. Repeated source records collapse into endpoint pairs. Scoped telemetry uses the bound asset ID, and local approved scopes additionally filter workspace PCAP endpoints by target address. Separate cloud assets may observe overlapping address space. Unattributed records or overlapping local capture segments can limit deduplication accuracy.

Drag nodes or the background. Arrow keys move a focused node or pan the focused canvas. Use the device list or keyboard to select a node, then inspect evidence and last-seen time. Zoom, fit, fullscreen and JSON export are available in the map toolbar. The export endpoint rechecks current permissions and approved scope and rebuilds the current evidence view. Drag positions are local to the displayed map.

## APIs and schema

| Route | Access |
|---|---|
| GET /api/me/profile and PUT /api/me/profile | Signed-in user. Only name and contact email are editable. Email is an unverified contact field. Creation time is shown only where a matching registration/bootstrap audit exists. |
| GET /api/architecture and GET /api/architecture/scopes | Authorized workspace membership. |
| PUT /api/architecture/scopes/{id} | Workspace administrator. Records scoped approval and optional single-address device classification. |
| POST /api/architecture/analyze | network.analyze plus explicit scope approval. |
| POST /api/architecture/export | reports.export. A targeted export additionally requires network.analyze and valid approval. |

The profile migration ae412cb8d609 adds an optional user_profiles table. Existing user rows, session tokens, roles and memberships remain in their original tables. Asset authorization reuses workspace-scoped settings. Prior to upgrade, stop the local services, preserve a consistent database and working source backup, then rehearse on a copy. Run the supplied verifier with --before-revision cf13c441bcf4 --after-revision ae412cb8d609. Restore into a separate private copy if rollback is needed. Keep the upgraded database for recovery of newer records.

## Windows startup and verification

After the one-time Windows setup in README.md, run these in the NetSentry repository using two PowerShell terminals. An already running service can be opened at http://127.0.0.1:8765.

    .\.venv\Scripts\python.exe -m uvicorn netsentry.main:app --host 127.0.0.1 --port 8765 --no-access-log

In the second terminal run the worker.

    .\.venv\Scripts\python.exe -m netsentry.worker

Run the regressions and generate the desktop and mobile screenshots in a disposable browser lab.

    .\.venv\Scripts\python.exe -m pytest tests -v --tb=short
    npm.cmd --prefix frontend run test
    npm.cmd --prefix frontend run build
    $env:CHROMIUM_EXECUTABLE = "${env:ProgramFiles(x86)}\Microsoft\Edge\Application\msedge.exe"
    $env:NETSENTRY_SCREENSHOTS = "docs/screenshots/redesign"
    .\.venv\Scripts\python.exe scripts/workspace_browser_check.py

The screenshot workflow registers labeled assets and submits synthetic header observations to a separate temporary database. The six displayed devices and their connections belong to that fixture workspace. It never captures a live interface.
