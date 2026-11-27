# Architecture
```mermaid
flowchart LR
 browser[React console] --> api[Authenticated FastAPI]
 api --> db[(PostgreSQL)]
 api --> spool[Private capture spool]
 spool --> worker[Background worker]
 worker --> parser[Bounded PCAP reader and Scapy]
 parser --> rules[Windowed evidence rules]
 rules --> db
 api --> reports[CSV and PDF]
 api --> adapters[Optional consent-based enrichment]
```
A single origin serves the compiled UI and API. A persistent queue decouples upload acceptance from CPU-bound parsing. A separate process polls the queue and owns the spool lock. Data and job completion commit together. The content digest makes duplicate submissions idempotent. Raw capture files are temporary. Store only the metadata needed for investigation. PostgreSQL is the deployment database. SQLite supports portable single-host installations and tests. Both services must use the same database and spool. The worker and API run as ordinary users.

![NetSentry components and data boundaries](docs/architecture.png)
