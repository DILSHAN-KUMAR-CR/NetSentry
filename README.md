# NetSentry

Intelligent Network Security Monitoring and Threat Detection Platform

NetSentry turns authorized, offline PCAPs into a searchable endpoint inventory, traffic trends, explainable alerts and investigation reports. The React console and FastAPI service share a private origin. A separate worker analyzes captures and commits the results to PostgreSQL or SQLite. The app opens with an empty workspace.

![Security overview captured from the running application after importing the bundled PCAP](docs/screenshots/overview.png)

## Run locally with Docker Compose

Requires Docker Engine or Docker Desktop with the Compose plugin. On Windows, use Linux containers. Open a terminal in the repository root.

1. Copy `.env.example` to `.env` (`Copy-Item .env.example .env` in PowerShell or `cp .env.example .env` in Bash).
2. Set `POSTGRES_PASSWORD` to a unique URL-safe password. One way to generate a value locally is `python -c "import secrets; print(secrets.token_urlsafe(32))"`.
3. Start the database, API and worker. The server builds the UI and applies Alembic migrations during startup.

```sh
docker compose up --build -d
docker compose ps
docker compose exec api python -m netsentry.cli create-user admin
```

Enter a new password at the prompt. Open **http://127.0.0.1:8765** on the machine running Docker, sign in, and import `datasets/observatory.pcap`. To stop the stack while preserving its volumes, run `docker compose stop`. Configure the optional integrations only when needed. See [the demonstration](docs/DEMO.md) and [operations guide](docs/OPERATIONS.md).

## Native installation

Use Python 3.12 and Node.js 22.12+ with npm. Commands below run from the repository root. SQLite is the native default. To use PostgreSQL, point DATABASE_URL in .env to a dedicated database using the postgresql+psycopg driver before migrating. Secrets entered in an interactive password prompt stay out of shell history.

**Windows 11, PowerShell**
```powershell
py -3.12 -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r backend/requirements.txt
npm --prefix frontend ci
npm --prefix frontend run build
$env:PYTHONPATH = "backend"
.\.venv\Scripts\python.exe -m alembic upgrade head
.\.venv\Scripts\python.exe -m netsentry.cli create-user admin
.\.venv\Scripts\python.exe -m uvicorn netsentry.main:app --host 127.0.0.1 --port 8765 --no-access-log
```

In a second PowerShell window, from the same project directory, start the worker.

```powershell
$env:PYTHONPATH = "backend"
.\.venv\Scripts\python.exe -m netsentry.worker
```

**Linux, including a local Kali VM**
```sh
python3.12 -m venv .venv
. .venv/bin/activate
python -m pip install -r backend/requirements.txt
npm --prefix frontend ci
npm --prefix frontend run build
export PYTHONPATH=backend
python -m alembic upgrade head
python -m netsentry.cli create-user admin
python -m uvicorn netsentry.main:app --host 127.0.0.1 --port 8765 --no-access-log
```

In a second terminal, run `PYTHONPATH=backend .venv/bin/python -m netsentry.worker`. Use the same local URL as Compose. The development frontend can also run via `npm --prefix frontend run dev` and proxies API requests to port 8765. Offline parsing does not require elevated privileges or network capture drivers.

## Project guide

- [Product requirements](PRD.md), [architecture](ARCHITECTURE.md), [development milestones](IMPLEMENTATION_PLAN.md)
- [Verification and outstanding work](DEVELOPMENT_STATUS.md), [test plan](TEST_PLAN.md), [performance measurements](docs/PERFORMANCE.md)
- [Detection rule semantics](docs/DETECTION.md), [module acceptance criteria](docs/MODULES.md), [API reference](docs/API.md)
- [Security model](SECURITY_MODEL.md), [retention and troubleshooting](docs/OPERATIONS.md), [contributing](CONTRIBUTING.md)
- [Desktop investigation screenshot](docs/screenshots/investigation.png), [mobile screenshot](docs/screenshots/mobile.png)

This release targets a single-tenant security lab. Its reproducible fixture, load tests and dependency scans are documented in the verification record. Windows and Kali host-specific checks are tracked separately.

- [Windows, Kali and packet inspection workflows](docs/LOCAL_LAB.md)

- [Local commit sequence and bundle](docs/COMMITS.md), [packet inspection screenshot](docs/screenshots/packets.png)
