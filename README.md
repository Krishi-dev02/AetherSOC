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
- **Demo mode** that streams realistic fake attack alerts, no real logs needed
- Automated tests and CI
- Built and tested on macOS (Apple Silicon)

## How it works

```mermaid
flowchart LR
  A[Alerts / demo mode] --> B[FastAPI backend]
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

## Quick start

**You need:** [Ollama](https://ollama.com), Python 3.12+ and Node.js 18+.

### 1. Get the model

Open the Ollama app (or run `ollama serve` in its own terminal), then:

```bash
ollama pull llama3.2:3b
```

### 2. Get the code

```bash
git clone https://github.com/Krishi-dev02/AetherSOC.git
cd AetherSOC
```

### 3. Start the backend

```bash
cd backend
python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt
python -m uvicorn main:app --reload --port 8000
```

Check it works: <http://localhost:8000/docs> shows the API.

### 4. Start the frontend

In a second terminal:

```bash
cd frontend
npm install
npm run dev
```

Open <http://localhost:5173>.

## Demo mode

No real logs? Click **Start demo** in the dashboard. AetherSOC adds a realistic fake attack alert every few seconds (brute force, ransomware, beaconing, exfiltration...) and triages each one with the local LLM.

Other buttons: **Add 5 alerts**, **Triage all new**, **Clear all**.

You can also control it from the command line:

```bash
curl -X POST "http://localhost:8000/api/demo/start?interval=4"   # start
curl -X POST "http://localhost:8000/api/demo/stop"               # stop
```

All demo data uses reserved documentation IP ranges, so it never points at a real system.

## API

| Method | Endpoint | What it does |
|--------|----------|--------------|
| GET | `/api/alerts` | List alerts (optional `?status=New`) |
| POST | `/api/alerts` | Create an alert |
| POST | `/api/alerts/{id}/triage` | Triage one alert with the local LLM |
| POST | `/api/alerts/triage-all` | Triage the oldest New alerts |
| GET | `/api/stats` | Counts by severity and status |
| GET / POST | `/api/demo/status`, `/start`, `/stop`, `/burst`, `/clear?confirm=true` | Demo mode controls |

Interactive docs: <http://localhost:8000/docs>

## Configuration

| Variable | Default | Purpose |
|----------|---------|---------|
| `AETHERSOC_MODEL` | `llama3.2:3b` | Ollama model used for triage |
| `OLLAMA_URL` | `http://localhost:11434/api/generate` | Where Ollama is running |
| `AETHERSOC_DB_URL` | `sqlite:///./localai_soc.db` | Database location |

## Run the tests

```bash
cd backend
pip install -r requirements-dev.txt
pytest
```

## Project structure

```
AetherSOC/
├── backend/
│   ├── main.py            # FastAPI app and routes
│   ├── ai_triage.py       # Ollama triage and output cleanup
│   ├── demo.py            # Demo mode (fake alert stream)
│   ├── models.py          # Alert model
│   ├── database.py        # SQLite setup
│   ├── requirements.txt
│   └── tests/
└── frontend/              # React + Vite + Tailwind dashboard
    └── src/App.jsx
```

## Troubleshooting

- **Alerts stay "New" with "AI triage failed":** Ollama isn't running, or the model is missing. Open the Ollama app and run `ollama pull llama3.2:3b`.
- **Dashboard is empty:** the backend isn't running on port 8000. Check its terminal for errors.
- **First triage is slow:** the model loads into memory on first use. Later ones are faster.
- **Port already in use:** stop the old process or change the port in the uvicorn command.

## Roadmap

- [x] Demo mode with simulated attack alerts
- [x] Automated tests and CI
- [x] Docker Compose setup
- [x] Real log ingestion (syslog, Suricata, Wazuh)
- [ ] Exportable incident reports
- [ ] Testing on Linux and Windows

## Safety and limitations

AetherSOC is a learning and portfolio project, not a replacement for a production SIEM. LLM triage can be wrong, so always verify alerts yourself. The API has no authentication and allows any origin, so run it on your own machine only and do not expose it to the internet.

## License

MIT. Built by [Krishi](https://github.com/Krishi-dev02).
