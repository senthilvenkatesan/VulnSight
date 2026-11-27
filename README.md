# VulnSight — V0.1 → V0.4

A professional, modular vulnerability-assessment platform for **authorized systems and labs**.

## Release roadmap

### V0.1 — Assessment Core
- Flask API
- Nmap discovery
- asset/service inventory
- evidence
- deterministic exposure findings
- PDF reporting

### V0.2 — Vulnerability Intelligence
- PostgreSQL
- CPE candidate mapping
- NVD CVE correlation
- CVSS extraction
- FIRST EPSS enrichment
- CISA KEV enrichment
- contextual risk priority
- remediation guidance

### V0.3 — Scalable Platform
- React dashboard
- Redis
- Celery workers
- plugin architecture
- scan jobs
- historical analytics

### V0.4 — Evidence-Grounded AI
- AI-assisted finding explanation
- policy-controlled validation
- evidence-grounded reasoning
- assessment timeline
- remediation suggestions
- NO autonomous exploitation

## Quick start with Docker

```bash
cp .env.example .env
docker compose up --build
```

Open:
- Frontend: http://localhost:5173
- API: http://localhost:5000/health

Start a scan from the dashboard against an authorized lab target.

## Local development

Backend:
```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
python -m backend.app
```

Worker:
```bash
celery -A worker.celery_app.celery worker --loglevel=INFO
```

Frontend:
```bash
cd frontend
npm install
npm run dev
```

## Optional AI

Set:
```env
OPENAI_API_KEY=...
AI_MODEL=...
```

If no API key is supplied, VulnSight uses the deterministic evidence-based analyzer.

## Safety

Only scan systems you own or have explicit permission to assess. The AI layer is deliberately limited to evidence analysis and validation; it does not generate or execute exploit payloads.
