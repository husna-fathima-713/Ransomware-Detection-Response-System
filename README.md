# Ransomware Detection and Response System (RDRS)

A defensive endpoint monitoring system that detects ransomware-like file activity through filesystem behaviour and process monitoring. It uses configurable threat detection, weighted risk scoring, persistent event storage, alert generation, and non-destructive quarantine.

## Features

- **Filesystem monitoring:** Monitors configured directories for file creation, modification, and rename activity.
- **Behaviour-based detection:** Identifies rapid file modifications, mass renaming, suspicious extension changes, high file entropy, and CPU spikes.
- **Threat scoring:** Combines detection signals using configurable weights and severity levels.
- **Process monitoring:** Collects process statistics to identify suspicious resource usage.
- **Alert and incident management:** Stores detected activity and generated alerts in a SQLite database.
- **Safe quarantine:** Copies suspicious files into a quarantine directory without deleting or encrypting the original file contents.
- **REST API:** Exposes monitoring status, events, alerts, processes, incidents, and reports.
- **Dashboard:** Provides a browser-based monitoring interface.
- **Report generation:** Supports JSON and CSV reports, including spreadsheet formula-injection protection.
- **Docker deployment:** Runs as a non-root user with restricted container privileges.

## Technology Stack

| Component | Technology |
|---|---|
| Language | Python |
| API | FastAPI |
| Server | Uvicorn |
| Filesystem monitoring | Watchdog |
| Process monitoring | psutil |
| Database | SQLite, SQLAlchemy |
| Configuration | YAML |
| Logging | Loguru |
| Containerization | Docker, Docker Compose |
| Testing | pytest |

## Architecture

The system follows this processing pipeline:

1. **Monitoring:** Watches configured directories for filesystem activity and collects process statistics.
2. **Event processing:** Records and analyses observed file operations.
3. **Threat detection:** Evaluates activity against configured behavioural indicators.
4. **Risk scoring:** Calculates a threat score using weighted detection signals.
5. **Alert generation:** Classifies suspicious activity according to configured severity levels.
6. **Response:** Copies affected files into quarantine in simulation mode.
7. **Persistence:** Stores events, alerts, and incidents in the database.
8. **Reporting:** Exposes monitoring information through REST endpoints and JSON/CSV reports.

## Detection Configuration

The default configuration is maintained in `config.yaml`.

### Monitoring

| Setting | Default |
|---|---:|
| Scan interval | 5 seconds |
| Sliding detection window | 60 seconds |
| Watched directory | `data/sandbox` |

### Detection thresholds

| Indicator | Default threshold |
|---|---:|
| File modifications per minute | 20 |
| Rename count | 10 |
| Extension changes | 5 |
| Average file entropy | 7.2 |
| CPU spike | 80% |

### Threat scoring weights

| Detection signal | Weight |
|---|---:|
| Rapid encryption-like activity | 40 |
| Mass renaming | 30 |
| High entropy | 25 |
| CPU spike | 15 |
| Unknown program | 10 |

### Severity levels

| Level | Configured threshold |
|---|---:|
| Normal | 40 |
| Warning | 70 |
| Critical | 90 |

These values are configurable and should be calibrated against representative workloads before operational deployment.

## Project Structure

```text
Ransomware-Detection-Response-System/
│
├── app/
│   ├── api/             # REST API routes
│   ├── core/            # Configuration, logging and core logic
│   ├── dashboard/       # Web dashboard
│   ├── database/        # Database models and repository
│   ├── detectors/       # Filesystem and process monitoring
│   ├── reports/         # JSON and CSV report generation
│   └── main.py          # Application entry point
│
├── config.yaml          # Monitoring and detection configuration
├── data/
│   ├── sandbox/         # Directory monitored by RDRS
│   └── quarantine/      # Quarantined file copies
│
├── logs/                # Application logs
├── reports/             # Generated reports
├── tests/               # Unit, integration and security tests
│   └── e2e_simulation.py
│
├── Dockerfile
├── docker-compose.yml
├── requirements.txt
├── requirements-dev.txt
└── README.md
```

## Installation and Local Setup

### Prerequisites

- Python 3.11 or later
- Git
- Windows, Linux, or macOS

### 1. Clone the repository

```bash
git clone https://github.com/husna-fathima-713/Ransomware-Detection-Response-System.git
cd Ransomware-Detection-Response-System
```

### 2. Create a virtual environment

Windows PowerShell:

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
```

Linux/macOS:

```bash
python3 -m venv .venv
source .venv/bin/activate
```

### 3. Install dependencies

Install runtime and development dependencies:

```bash
pip install -r requirements-dev.txt
```

### 4. Create runtime directories

```bash
python -c "from pathlib import Path; [Path(p).mkdir(parents=True, exist_ok=True) for p in ['data/sandbox', 'data/quarantine', 'logs', 'reports']]"
```

### 5. Start the application

```bash
python -m uvicorn app.main:app --host 127.0.0.1 --port 8000
```

The application starts filesystem monitoring and process monitoring during startup.

## Docker Deployment

Docker Compose is the recommended deployment method for the containerized version.

### 1. Build and start

```bash
docker compose up -d --build
```

### 2. Check container status

```bash
docker compose ps
```

### 3. Verify the container user

```bash
docker compose exec rdrs id
```

The container runs under the dedicated non-root `rdrs` user.

### 4. Check application health

```bash
curl http://127.0.0.1:8000/health
```

Expected response:

```json
{
  "status": "healthy",
  "service": "RDRS"
}
```

### 5. Stop the application

```bash
docker compose down
```

Runtime data, logs, and reports are stored through host-mounted directories.

## API Endpoints

The application exposes the following endpoints:

| Method | Endpoint | Description |
|---|---|---|
| GET | `/health` | Application health check |
| GET | `/status` | Monitoring and database counts |
| GET | `/events` | Recent filesystem events |
| GET | `/alerts` | Recent detection alerts |
| GET | `/processes` | Recent process statistics |
| GET | `/incidents` | Recent security incidents |
| POST | `/reports/json` | Generate JSON report |
| POST | `/reports/csv` | Generate CSV report |
| GET | `/dashboard` | Open monitoring dashboard |

List endpoints support a configurable `limit` query parameter.

Interactive API documentation is available at:

```text
http://127.0.0.1:8000/docs
```

Dashboard:

```text
http://127.0.0.1:8000/dashboard
```

## Testing

Run the automated test suite:

```bash
python -m pytest -q
```

Run the end-to-end simulation while the application is running:

```bash
python tests/e2e_simulation.py
```

The simulation:

1. Creates 12 harmless random test files.
2. Performs 22 rapid modifications to a test file.
3. Renames 10 files using the `.locked` extension.
4. Allows the filesystem monitor to process the resulting events.

The simulation uses the `data/sandbox/e2e_test` directory. It generates synthetic test activity and does not execute ransomware.

Verify the results through the API:

```text
http://127.0.0.1:8000/status
http://127.0.0.1:8000/alerts
http://127.0.0.1:8000/incidents
```

Check the quarantine directory:

```text
data/quarantine/
```

## Safety and Security

RDRS is designed as a defensive monitoring and response prototype.

- Simulation mode is enabled by default in `config.yaml`.
- Quarantine operations preserve original file contents by copying files rather than encrypting or deleting them.
- Quarantine filenames are reserved uniquely to avoid accidental overwrites.
- File handling includes validation and protection against unsafe filesystem paths.
- Report generation includes protection against spreadsheet formula injection.
- API record limits are bounded.
- Docker runs as a non-root user.
- Docker drops Linux capabilities and enables `no-new-privileges`.
- Docker Compose binds the service to `127.0.0.1` by default.

**Deployment limitation:** The API does not currently provide authentication or TLS. Keep the service on a trusted local environment. Do not expose it directly to the public internet. Additional access control, transport security, and production hardening are required before deployment in a real enterprise environment.

RDRS is a prototype and should not be treated as a replacement for a production endpoint detection and response platform.

## License

See the [LICENSE](LICENSE) file for licensing information.

## Repository

[GitHub: Ransomware Detection and Response System](https://github.com/husna-fathima-713/Ransomware-Detection-Response-System)
