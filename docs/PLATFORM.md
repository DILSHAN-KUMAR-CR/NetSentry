# Platform operations and acceptance checklist

Start the existing API and worker using README.md. Choose a workspace. The server resolves membership on every workspace operation, including downloads.

| Module | Acceptance check | Limits |
|---|---|---|
| Permissions | Grant an existing account viewer, change it to analyst, revoke it and inspect the audit. | Five fixed workspace roles. A second administrator must change an administrator's own membership. |
| Assets | Register a CIDR and contained host, compare topology and recent observations in two workspaces. | IPv4/IPv6 containment within a provider. History shows the 50 latest mapped observations. |
| Sensors | Enroll an asset, send a heartbeat, rotate the token and verify rejection of the old credential. | One credential per installation. A heartbeat older than 120 seconds appears disconnected. There is no offline queue. |
| Telemetry | Import Zeek conn.log JSON or Suricata EVE JSON Lines twice. Compare accepted and duplicate counts. | 40 events per batch. Zeek needs UID, time, endpoints and protocol. EVE supports flow, DNS and alert records. Selected metadata is persisted. Choose PCAP in Telemetry for capture-derived flows. |
| Detection | Import two matching events from one stream with the same peers, rule and UTC minute. Review evidence, mark false positive or open an incident. | A rejection reports a firewall decision. Volume, long labels and vendor alerts need context. Missing source fields remain unknown. Existing PCAP rules retain their configurable thresholds. |
| Intelligence | Import JSON records with kind, value, source, confidence from 0 to 100 and future Unix expiry. Inspect provenance and enrichment consent. | Existing indicators survive duplicate imports. Active IP indicators match flow endpoints. Domain and SHA-256 enrichment uses supplied indicators. |
| Cloud | Compare a known resource and time-bounded flow against the provider console. Repeat sync, observe cursor and compare another workspace. | Operator-triggered pages. Binding, permissions and telemetry delivery must be verified on each live deployment. |
| Knowledge | Upload a restricted runbook, search as two members, explicitly grant a role, cite a passage and revoke access. Repeat history and export. | 512 KiB per file, 160,000 extracted characters. PDF uses the bundled Python reader in a time- and memory-monitored child process. Upload unencrypted text PDFs of at most 30 pages. OCR is unavailable. DOCX uses main-body text. Public/internal stay within the workspace. Restricted/confidential use explicit grants. |
| Analyst | Select an alert or incident and inspect observations, rule findings, document citations, suggestions and model interpretation. Export an authorized investigation. | History belongs to its author. Changed document versions invalidate earlier history. Lexical feature-hash vectors use exact cosine ranking over authorized chunks. Retrieval cost grows with corpus size. |
| Reporting | Export workspace, alert and investigation CSV or PDF. Compare counts in a second workspace and inspect the audit. | Counts describe stored records. Coverage depends on input sources. |

## Sensor deployment

On an authorized Windows or Linux machine install the project Python dependencies. Set NETSENTRY_SENSOR_TOKEN privately to the enrollment credential. Verify a heartbeat first.

    python scripts/sensor_agent.py --url https://soc.example.org --once

To collect live headers, enable the registered interface in Sensors and explicitly supply the same interface with --interface on the agent. Windows live collection requires a compatible Npcap installation. The agent filters scope before sending. Keep TLS verification enabled. Terminate remote HTTPS on a trusted ingress and restrict proxy headers to that ingress. Disable collection or revoke a credential from Sensors.

## Cloud bindings

Install the selected provider SDKs from backend/requirements-cloud.in on the API host. Set NETSENTRY_CLOUD_BINDINGS to a private read-only JSON file keyed by workspace ID. Example identifiers follow.

    {
      "17": {
        "aws": {"role_arn":"arn:aws:iam::000000000000:role/NetSentryRead","region":"us-east-1","log_group":"net-flow"},
        "azure": {"subscription":"subscription-id","log_workspace":"workspace-guid"},
        "gcp": {"project":"project-id"}
      }
    }

AWS uses the SDK credential chain and STS AssumeRole. Optional profile and external_id fields are supported. Restrict the trust policy to the service identity. Grant only the needed EC2 Describe actions, CloudWatch Logs FilterLogEvents on the chosen group, and CloudTrail LookupEvents if used. Existing VPC flow logs must use standard v2. Traffic mirroring support reads existing session inventory.

Azure uses DefaultAzureCredential with Reader scoped to the resources and Log Analytics query access to the configured workspace. Traffic Analytics records must reach NTANetAnalytics. GCP uses Application Default Credentials with read-only Compute inventory and Logs Viewer permissions on the selected project. VPC Flow Logs must already reach Cloud Logging.

Each sync reads one page in a bounded time window. Continued pages reuse that window. Completion advances the checkpoint with a five-minute overlap. Very late observations may be missed. A changed binding starts a new stream. Malformed, missing and empty telemetry and provider failures have separate counts or statuses. Check a provider timestamp and identifier against its console before treating an integration as verified.

## Enrichment and models

ABUSEIPDB_KEY enables consent-based public IP lookup. VIRUSTOTAL_API_KEY enables domain and SHA-256 lookup with explicit disclosure consent. A hash lookup sends the digest only. Review provider quotas and disclosure permissions. Offline context works without credentials.

NETSENTRY_OLLAMA_MODEL enables the local model at loopback port 11434 on the API host. The default analyst is deterministic. LLM_ENDPOINT, LLM_MODEL and LLM_API_KEY enable the separate consent-based cloud alert explanation with aggregate rule values. Document text stays on the local investigation path.

## Migration and recovery

From c82d39ba2104 the three upgrades are d3b21fe981a2, e41ac76d2bf0 and cf13c441bcf4. The first broadens the membership role constraint. Later revisions add platform tables. For SQLite stop writers, back up the database with sqlite3.Connection.backup, preserve the matching source and private spool, rehearse the upgrade on a copy and run scripts/verify_platform_migration.py BEFORE AFTER. It checks original values and identifiers, integrity and foreign keys. To roll back, restore the matching source, database and spool into a separate directory, verify and switch stopped services to that copy. Retain the upgraded database for recovery of newer records.

For PostgreSQL take a pg_dump -Fc and spool copy with writes suspended. Restore to a separate database with pg_restore --exit-on-error, check ownership and counts, and exercise a representative capture. scripts/postgres_migration_check.py requires an empty disposable database named netsentry_migration_test supplied via NETSENTRY_MIGRATION_TEST_DATABASE. The regression suite accepts a separate disposable netsentry_test database via NETSENTRY_TEST_DATABASE.

## Deployment verification

Run pytest tests -v --tb=short, npm --prefix frontend run test, npm --prefix frontend run build and python scripts/workspace_browser_check.py. The browser check starts its own temporary database and loopback server. Set CHROMIUM_EXECUTABLE to an installed Chromium browser if needed. Performance results and the increasing-size PCAP plan are in docs/PERFORMANCE.md.

Remaining field checks include all three provider accounts, physical Windows/Linux sensor interfaces, reputation services, model quality, long-term evidence retention and concurrent load at target scale. A cloud host can run the existing Compose API, worker and PostgreSQL independently of a personal computer. Configure TLS ingress, private persistent storage and tested restores before admitting users.

## Container configuration

The default image includes offline analysis, document indexing and the worker. Build the optional provider-enabled image with docker compose build --build-arg INSTALL_CLOUD_SDKS=true. Mount the private bindings file read-only into the API container through a Compose override and set NETSENTRY_CLOUD_BINDINGS to its container path. Supply workload identity through the host or orchestrator. Keep SDKs and provider access scoped to the API service. Start the built stack using docker compose up -d --no-build. The local model endpoint refers to the API container's loopback namespace and requires a model service in that namespace for container deployment.

The sensor retries transport errors, throttling and selected transient server failures with exponential backoff up to 60 seconds. A pending in-memory batch retains its event IDs. A stopped process loses that batch. Authentication and configuration errors stop delivery. Use --once for a single check with a visible failure exit.

## Access by role

Viewer reads workspace data. Junior adds alert dispositions, enrichment lookup and investigation. Analyst additionally imports captures/logs, manages incidents, writes indicators and owned documents, and exports reports. Auditor reads workspace data and audit events and can export operational reports. Administrator adds membership, assets, sensors, settings and integrations. Private analyst history requires both investigation permission and authorship. A workspace administrator still needs a document grant or ownership to read restricted documents.

## Session-controlled sensor

The browser controls an outbound agent through workspace-authorized session commands. Reports use the shared telemetry evaluator and incident workflow. See [agent protocol and operation](LIVE_MONITORING.md).
