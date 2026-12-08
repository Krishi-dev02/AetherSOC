# AetherSOC

![license](https://img.shields.io/badge/license-MIT-blue)

**A fully local, AI-powered Security Operations Center that runs on your own machine.**

No cloud. No data leaves your computer. Privacy-first by design.


## Why it exists

Cloud security tools send your alerts and logs to third parties. AetherSOC keeps everything on your machine: alerts are triaged by a local LLM (Ollama + Llama 3.2), mapped to MITRE ATT&CK, and explained in plain English, so you can practice SOC workflows without sending any data out.

## Features

- Real-time security alert dashboard
- Local LLM triage using **Ollama + Llama 3.2**
- Automatic **MITRE ATT&CK** technique mapping
- Severity classification (Critical / High / Medium / Low)
- Plain-English explanation of every alert
- Responsive dark UI built with React and Tailwind
- Built on Apple Silicon (M-series)

## How it works

```mermaid
flowchart LR
  A[Security alerts] --> B[FastAPI backend]
  B --> C[Ollama + Llama 3.2<br/>triage and MITRE mapping]
  C --> B
  B --> D[(SQLite)]
  B --> E[React dashboard]
```

## Tech stack

| Layer | Technology |
|-------|------------|
| Backend | FastAPI + SQLite |
| AI engine | Ollama (Llama 3.2) |
| Frontend | React + Vite + Tailwind CSS |
| Charts | Recharts |

## Quick start

**You need:** [Ollama](https://ollama.com), Python 3.12+ and Node.js 18+. Built and tested on macOS with Apple Silicon; other platforms are untested.

### 1. Get the model
```bash
ollama pull llama3.2:3b
```
If you installed the Ollama app, it is already running. Otherwise run `ollama serve` in a separate terminal.

### 2. Start the backend
```bash
cd backend
python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt
python -m uvicorn main:app --reload --port 8000
```

### 3. Start the frontend
In a second terminal:
```bash
cd frontend
npm install
npm run dev
```
Open <http://localhost:5173>.

## Roadmap

- [ ] Demo mode with simulated attack alerts
- [ ] Docker Compose setup
- [ ] Real log ingestion (syslog, Suricata, Wazuh)
- [ ] Exportable incident reports
- [ ] Automated tests and CI

## Limitations

AetherSOC is a learning and portfolio project. It is not a replacement for a production SIEM, and LLM triage can be wrong, so always verify alerts yourself.

## What this project demonstrates

- SOC workflows and alert triage
- Detection engineering concepts
- Responsible use of local AI
- Full-stack development (FastAPI, React)

## License

MIT. Built by [Krishi](https://github.com/Krishi-dev02).
