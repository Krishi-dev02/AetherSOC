# AetherSOC

![tests](https://github.com/Krishi-dev02/AetherSOC/actions/workflows/tests.yml/badge.svg)
![license](https://img.shields.io/badge/license-MIT-blue)

**A fully local, AI-powered Security Operations Center that runs on your own machine.**

No cloud. No data leaves your computer. Privacy-first by design.

<!-- Add your own screenshot or GIF here, then remove this line: ![AetherSOC dashboard](docs/dashboard.png) -->

## Why it exists

Cloud security tools send your alerts and logs to third parties. AetherSOC keeps everything on your machine: alerts are triaged by a local LLM (Ollama + Llama 3.2), mapped to MITRE ATT&CK, and explained in plain English, so you can practice SOC workflows without sending any data out.

## Features

- Real-time security alert dashboard with search and severity filters
- Local LLM triage using **Ollama + Llama 3.2**
- Automatic **MITRE ATT&CK** technique mapping
- Severity classification (Critical / High / Medium / Low) with a confidence score
- Plain-English explanation and recommended next step for every alert
- **Real log ingestion:** Suricata, Wazuh and syslog (HTTP, file tailing or UDP)
- **Docker Compose:** the whole stack with one command
- **Demo mode** that streams realistic fake attack alerts, no real logs needed
- **Blind review:** rate an alert's severity yourself first, then see Llama's verdict and learn from the disagreements
- **Exportable incident reports:** CSV and JSON export, a summary report and a printable report for every alert
- Automated tests and CI (including a Docker build check)
- Built and tested on macOS (Apple Silicon)

## How it works

```mermaid
flowchart LR
  S[Suricata / Wazuh / syslog] --> B[FastAPI backend]
  A[Demo mode] --> B
  B --> C[Ollama + Llama 3.2<br/>triage and MITRE mapping]
  C --> B
  B --> D[(SQLite)]
  B --> E[React dashboard]
```

## Tech stack

| Layer | Technology |
|-------|------------|
| Backend | FastAPI + SQLite (SQLAlchemy) |
| AI engine | Ollama (Llama 3.2) |
| Frontend | React + Vite + Tailwind CSS |
| Charts | Recharts |
| Packaging | Docker Compose |

## Quick start (Docker)

**You need:** [Docker Desktop](https://www.docker.com/products/docker-desktop/) and [Ollama](https://ollama.com).

1. Open the Ollama app and get the model:
   ```bash
   ollama pull llama3.2:3b
   ```
2. Get the code and start everything:
   ```bash
   git clone https://github.com/Krishi-dev02/AetherSOC.git
   cd AetherSOC
   docker compose up --build
   ```
3. Open <http://localhost:5173> (the API is at <http://localhost:8000/docs>).

Stop with `Ctrl + C`, then `docker compose down`. Alerts are kept in a Docker volume.

By default the containers use the Ollama app on your computer, which is fastest on a Mac. To run Ollama inside Docker too (slower, no GPU):

```bash
OLLAMA_URL=http://ollama:11434/api/generate docker compose --profile ollama up --build
docker compose exec ollama ollama pull llama3.2:3b
```

## Quick start (without Docker)

**You need:** [Ollama](https://ollama.com), Python 3.12+ and Node.js 18+.

```bash
ollama pull llama3.2:3b          # Ollama app must be running

git clone https://github.com/Krishi-dev02/AetherSOC.git
cd AetherSOC/backend
python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt
python -m uvicorn main:app --reload --port 8000
```

In a second terminal:

```bash
cd AetherSOC/frontend
npm install
npm run dev
```

Open <http://localhost:5173>.

**Windows (PowerShell):** the same steps work, but activate the virtual environment with `py -m venv venv` and `venv\Scripts\Activate.ps1` (if PowerShell blocks it, run `Set-ExecutionPolicy -Scope Process Bypass` first). The automated tests run on Ubuntu, macOS and Windows in GitHub Actions.

## Real log ingestion

AetherSOC can take real alerts from **Suricata** (EVE JSON), **Wazuh** (`alerts.json`) and **syslog**. Ingested alerts appear as "New". Click **Triage all new** in the dashboard and the local model analyses them.

### 1. Send logs over HTTP

```bash
curl -X POST http://localhost:8000/api/ingest/suricata --data-binary @samples/eve_sample.json
curl -X POST http://localhost:8000/api/ingest/wazuh    --data-binary @samples/wazuh_sample.json
curl -X POST http://localhost:8000/api/ingest/syslog   --data-binary @samples/syslog_sample.txt
```

Each call accepts one JSON object, a JSON array, or newline-delimited JSON (up to 500 events). It replies with how many alerts were created, duplicated or ignored.

### 2. Tail a log file

Point AetherSOC at a log file and it reads new lines as they are written:

```bash
AETHERSOC_SURICATA_EVE=/var/log/suricata/eve.json \
AETHERSOC_WAZUH_ALERTS=/var/ossec/logs/alerts/alerts.json \
python -m uvicorn main:app --port 8000
```

With Docker, the files are `logs/suricata/eve.json` and `logs/wazuh/alerts.json`. Only new lines are read (set `AETHERSOC_TAIL_FROM_START=true` to read existing content too).

### 3. Syslog over UDP

```bash
AETHERSOC_SYSLOG_PORT=5514 python -m uvicorn main:app --port 8000
echo '<38>Dec  9 10:21:03 web-01 sshd[2301]: Failed password for root from 203.0.113.47 port 40122 ssh2' | nc -u -w1 127.0.0.1 5514
```

Docker Compose already listens on UDP port 5514.

### Safety notes

- Log text can be controlled by an attacker, so AetherSOC cleans and shortens it, and tells the model to treat it as data and never as instructions.
- Set `AETHERSOC_INGEST_TOKEN` to require an `X-Ingest-Token` header on the HTTP ingestion endpoints.
- Repeats of the same alert within 60 seconds are dropped.

## Incident reports

Every alert has a **Report** button, and the **Reports** panel exports everything.

| What | How |
|------|-----|
| Incident report for one alert | **Report** button on the alert, or `/api/reports/incident/{id}?format=html` (also `md` or `json`) |
| Summary report (counts, top MITRE techniques, top source IPs, critical and high alerts) | **Summary report** button, or `/api/reports/summary?format=html` (also `md` or `json`) |
| All alerts as a spreadsheet | **Export CSV**, or `/api/reports/export?format=csv` |
| All alerts as data | **Export JSON**, or `/api/reports/export?format=json` |

The HTML reports are made for printing: open one and use your browser's **Print, then Save as PDF**. The exports follow the severity filter you have selected (or add `&severity=High` and `&status=New` yourself).

Logs can be written by an attacker, so everything is escaped in the HTML and Markdown reports, and the CSV export neutralises spreadsheet formulas.

## Blind review

Click **Blind review** in the dashboard to practise triage against the local model:

1. You see an alert, with no severity and no AI analysis.
2. You pick a severity (and, if you like, write why).
3. Only then is Llama's verdict revealed, with its MITRE technique and explanation.
4. Alerts where you and Llama disagree go into the **Learning log**.

The server does not send Llama's verdict until your answer is saved, so the review is really blind. If an alert has not been triaged yet, Llama is asked only after your answer. Llama is not the ground truth, so a disagreement means "look closer", not "you were wrong". Your reviews are stored in their own table, so existing databases keep working.

Thanks to Aditya Cyber for suggesting this feature.

```bash
curl http://localhost:8000/api/review/next                 # an alert to review
curl http://localhost:8000/api/review/stats                # how often you agree with Llama
curl http://localhost:8000/api/review/disagreements        # your learning log
```

## Demo mode

No real logs? Click **Start demo** in the dashboard. AetherSOC adds a realistic fake attack alert every few seconds and triages each one with the local LLM. Other buttons: **Add 5 alerts**, **Triage all new**, **Clear all**.

```bash
curl -X POST "http://localhost:8000/api/demo/start?interval=4"   # start
curl -X POST "http://localhost:8000/api/demo/stop"               # stop
```

Demo data uses reserved documentation IP ranges, so it never points at a real system.

## API

| Method | Endpoint | What it does |
|--------|----------|--------------|
| GET | `/api/alerts` | List alerts (optional `?status=New`) |
| POST | `/api/alerts` | Create an alert |
| POST | `/api/alerts/{id}/triage` | Triage one alert with the local LLM |
| POST | `/api/alerts/triage-all` | Triage the oldest New alerts |
| GET | `/api/stats` | Counts by severity and status |
| POST | `/api/ingest/suricata`, `/wazuh`, `/syslog` | Ingest real logs |
| GET | `/api/ingest/status` | Active sources and counters |
| GET | `/api/reports/export`, `/summary`, `/incident/{id}` | CSV, JSON, Markdown and printable HTML reports |
| GET / POST | `/api/review/next`, `/{id}`, `/stats`, `/disagreements`, `/reset?confirm=true` | Blind review |
| GET / POST | `/api/demo/status`, `/start`, `/stop`, `/burst`, `/clear?confirm=true` | Demo mode |

Interactive docs: <http://localhost:8000/docs>

## Configuration

| Variable | Default | Purpose |
|----------|---------|---------|
| `AETHERSOC_MODEL` | `llama3.2:3b` | Ollama model used for triage |
| `OLLAMA_URL` | `http://localhost:11434/api/generate` | Where Ollama is running |
| `AETHERSOC_DB_URL` | `sqlite:///./localai_soc.db` | Database location |
| `AETHERSOC_SURICATA_EVE` | off | Path of a Suricata `eve.json` to tail |
| `AETHERSOC_WAZUH_ALERTS` | off | Path of a Wazuh `alerts.json` to tail |
| `AETHERSOC_SYSLOG_PORT` | off | UDP port for the syslog listener |
| `AETHERSOC_SYSLOG_HOST` | `127.0.0.1` | Address the syslog listener binds to |
| `AETHERSOC_TAIL_FROM_START` | `false` | Also read existing lines when tailing |
| `AETHERSOC_INGEST_TOKEN` | off | Require this token on HTTP ingestion |

## Run the tests

```bash
cd backend
pip install -r requirements-dev.txt
pytest
```

## Project structure

```
AetherSOC/
├── docker-compose.yml
├── backend/
│   ├── main.py            # FastAPI app and routes
│   ├── ai_triage.py       # Ollama triage and output cleanup
│   ├── ingest.py          # Suricata, Wazuh and syslog ingestion
│   ├── demo.py            # Demo mode (fake alert stream)
│   ├── reports.py         # CSV, JSON, Markdown and HTML reports
│   ├── review.py          # Blind review and learning log
│   ├── models.py          # Alert model
│   ├── database.py        # SQLite setup
│   ├── Dockerfile
│   └── tests/
├── frontend/              # React + Vite + Tailwind dashboard
│   └── Dockerfile
├── samples/               # Example Suricata, Wazuh and syslog logs
└── logs/                  # suricata/eve.json and wazuh/alerts.json (Docker)
```

## Troubleshooting

- **Alerts stay "New" with "AI triage failed":** Ollama isn't running, or the model is missing. Open the Ollama app and run `ollama pull llama3.2:3b`.
- **Docker: triage fails but Ollama is running:** make sure the Ollama app is open on your computer, or use the `--profile ollama` option above.
- **Dashboard is empty:** the backend isn't running on port 8000. Check its logs.
- **Ingested alerts don't appear:** check `http://localhost:8000/api/ingest/status` to see which sources are active and how many alerts were ingested, duplicated or ignored.
- **First triage is slow:** the model loads into memory on first use.
- **Port already in use:** stop the old process or change the port.

## Roadmap

- [x] Demo mode with simulated attack alerts
- [x] Automated tests and CI
- [x] Docker Compose setup
- [x] Real log ingestion (syslog, Suricata, Wazuh)
- [x] Exportable incident reports
- [x] Blind review mode
- [ ] Testing on Linux and Windows

## Safety and limitations

AetherSOC is a learning and portfolio project, not a replacement for a production SIEM. LLM triage can be wrong, so always verify alerts yourself. The API has no user login and allows any origin, so run it on your own machine only and do not expose it to the internet.

## License

MIT. Built by [Krishi](https://github.com/Krishi-dev02).

1. Open the Ollama app and get the model:
   ```bash
   ollama pull llama3.2:3b
   ```
2. Get the code and start everything:
   ```bash
   git clone https://github.com/Krishi-dev02/AetherSOC.git
   cd AetherSOC
   docker compose up --build
   ```
3. Open <http://localhost:5173> (the API is at <http://localhost:8000/docs>).

Stop with `Ctrl + C`, then `docker compose down`. Alerts are kept in a Docker volume.

By default the containers use the Ollama app on your computer, which is fastest on a Mac. To run Ollama inside Docker too (slower, no GPU):

```bash
OLLAMA_URL=http://ollama:11434/api/generate docker compose --profile ollama up --build
docker compose exec ollama ollama pull llama3.2:3b
```

## Quick start (without Docker)

**You need:** [Ollama](https://ollama.com), Python 3.12+ and Node.js 18+.

```bash
ollama pull llama3.2:3b          # Ollama app must be running

git clone https://github.com/Krishi-dev02/AetherSOC.git
cd AetherSOC/backend
python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt
python -m uvicorn main:app --reload --port 8000
```

In a second terminal:

```bash
cd AetherSOC/frontend
npm install
npm run dev
```

Open <http://localhost:5173>.

## Real log ingestion

AetherSOC can take real alerts from **Suricata** (EVE JSON), **Wazuh** (`alerts.json`) and **syslog**. Ingested alerts appear as "New". Click **Triage all new** in the dashboard and the local model analyses them.

### 1. Send logs over HTTP

```bash
curl -X POST http://localhost:8000/api/ingest/suricata --data-binary @samples/eve_sample.json
curl -X POST http://localhost:8000/api/ingest/wazuh    --data-binary @samples/wazuh_sample.json
curl -X POST http://localhost:8000/api/ingest/syslog   --data-binary @samples/syslog_sample.txt
```

Each call accepts one JSON object, a JSON array, or newline-delimited JSON (up to 500 events). It replies with how many alerts were created, duplicated or ignored.

### 2. Tail a log file

Point AetherSOC at a log file and it reads new lines as they are written:

```bash
AETHERSOC_SURICATA_EVE=/var/log/suricata/eve.json \
AETHERSOC_WAZUH_ALERTS=/var/ossec/logs/alerts/alerts.json \
python -m uvicorn main:app --port 8000
```

With Docker, the files are `logs/suricata/eve.json` and `logs/wazuh/alerts.json`. Only new lines are read (set `AETHERSOC_TAIL_FROM_START=true` to read existing content too).

### 3. Syslog over UDP

```bash
AETHERSOC_SYSLOG_PORT=5514 python -m uvicorn main:app --port 8000
echo '<38>Dec  9 10:21:03 web-01 sshd[2301]: Failed password for root from 203.0.113.47 port 40122 ssh2' | nc -u -w1 127.0.0.1 5514
```

Docker Compose already listens on UDP port 5514.

### Safety notes

- Log text can be controlled by an attacker, so AetherSOC cleans and shortens it, and tells the model to treat it as data and never as instructions.
- Set `AETHERSOC_INGEST_TOKEN` to require an `X-Ingest-Token` header on the HTTP ingestion endpoints.
- Repeats of the same alert within 60 seconds are dropped.

## Demo mode

No real logs? Click **Start demo** in the dashboard. AetherSOC adds a realistic fake attack alert every few seconds and triages each one with the local LLM. Other buttons: **Add 5 alerts**, **Triage all new**, **Clear all**.

```bash
curl -X POST "http://localhost:8000/api/demo/start?interval=4"   # start
curl -X POST "http://localhost:8000/api/demo/stop"               # stop
```

Demo data uses reserved documentation IP ranges, so it never points at a real system.

## API

| Method | Endpoint | What it does |
|--------|----------|--------------|
| GET | `/api/alerts` | List alerts (optional `?status=New`) |
| POST | `/api/alerts` | Create an alert |
| POST | `/api/alerts/{id}/triage` | Triage one alert with the local LLM |
| POST | `/api/alerts/triage-all` | Triage the oldest New alerts |
| GET | `/api/stats` | Counts by severity and status |
| POST | `/api/ingest/suricata`, `/wazuh`, `/syslog` | Ingest real logs |
| GET | `/api/ingest/status` | Active sources and counters |
| GET / POST | `/api/demo/status`, `/start`, `/stop`, `/burst`, `/clear?confirm=true` | Demo mode |

Interactive docs: <http://localhost:8000/docs>

## Configuration

| Variable | Default | Purpose |
|----------|---------|---------|
| `AETHERSOC_MODEL` | `llama3.2:3b` | Ollama model used for triage |
| `OLLAMA_URL` | `http://localhost:11434/api/generate` | Where Ollama is running |
| `AETHERSOC_DB_URL` | `sqlite:///./localai_soc.db` | Database location |
| `AETHERSOC_SURICATA_EVE` | off | Path of a Suricata `eve.json` to tail |
| `AETHERSOC_WAZUH_ALERTS` | off | Path of a Wazuh `alerts.json` to tail |
| `AETHERSOC_SYSLOG_PORT` | off | UDP port for the syslog listener |
| `AETHERSOC_SYSLOG_HOST` | `127.0.0.1` | Address the syslog listener binds to |
| `AETHERSOC_TAIL_FROM_START` | `false` | Also read existing lines when tailing |
| `AETHERSOC_INGEST_TOKEN` | off | Require this token on HTTP ingestion |

## Run the tests

```bash
cd backend
pip install -r requirements-dev.txt
pytest
```

## Project structure

```
AetherSOC/
├── docker-compose.yml
├── backend/
│   ├── main.py            # FastAPI app and routes
│   ├── ai_triage.py       # Ollama triage and output cleanup
│   ├── ingest.py          # Suricata, Wazuh and syslog ingestion
│   ├── demo.py            # Demo mode (fake alert stream)
│   ├── models.py          # Alert model
│   ├── database.py        # SQLite setup
│   ├── Dockerfile
│   └── tests/
├── frontend/              # React + Vite + Tailwind dashboard
│   └── Dockerfile
├── samples/               # Example Suricata, Wazuh and syslog logs
└── logs/                  # suricata/eve.json and wazuh/alerts.json (Docker)
```

## Troubleshooting

- **Alerts stay "New" with "AI triage failed":** Ollama isn't running, or the model is missing. Open the Ollama app and run `ollama pull llama3.2:3b`.
- **Docker: triage fails but Ollama is running:** make sure the Ollama app is open on your computer, or use the `--profile ollama` option above.
- **Dashboard is empty:** the backend isn't running on port 8000. Check its logs.
- **Ingested alerts don't appear:** check `http://localhost:8000/api/ingest/status` to see which sources are active and how many alerts were ingested, duplicated or ignored.
- **First triage is slow:** the model loads into memory on first use.
- **Port already in use:** stop the old process or change the port.

## Roadmap

- [x] Demo mode with simulated attack alerts
- [x] Automated tests and CI
- [x] Docker Compose setup
- [x] Real log ingestion (syslog, Suricata, Wazuh)
- [ ] Exportable incident reports
- [ ] Testing on Linux and Windows

## Safety and limitations

AetherSOC is a learning and portfolio project, not a replacement for a production SIEM. LLM triage can be wrong, so always verify alerts yourself. The API has no user login and allows any origin, so run it on your own machine only and do not expose it to the internet.

## License

MIT. Built by [Krishi](https://github.com/Krishi-dev02).

## Who this is for

- SOC analysts and students who want to practice alert triage locally
- Anyone who wants LLM help with security alerts without sending logs to the cloud

## Related projects

More security tools by the same author: [SilverTongue](https://github.com/Krishi-dev02/Silvertongue) (LLM security lab), [VulnLens](https://github.com/Krishi-dev02/vulnlens) (web vulnerability scanner), [LogSentry](https://github.com/Krishi-dev02/logsentry) (SSH attack detection).

## Educational use

Built to learn how a security operations workflow can triage alerts locally. Use it for study and defensive experimentation on your own data.

## First run checklist

1. Ollama is open and `ollama pull llama3.2:3b` has finished.
2. `docker compose up --build` is running and the dashboard loads at <http://localhost:5173>.
3. Click **Start demo** — fake alerts should appear and get triaged with a severity, MITRE technique and plain-English explanation.
4. Try **Blind review** on one alert to compare your call with the model's.
5. Export a summary report from the **Reports** panel to see the incident-report flow end to end.

If alerts stay "New", Ollama is usually not running or the model is missing — see Troubleshooting above. AetherSOC is built and tested on macOS (Apple Silicon); Linux and Windows testing is still on the roadmap.
