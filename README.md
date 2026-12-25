# ThreatForge — AI-Powered Malware Analysis Platform

A production-ready, full-stack malware analysis and threat intelligence platform built with React, Flask, Neo4j, Redis/Celery, and Claude AI.

<p align="center">
  <img src="https://github.com/user-attachments/assets/b0237dc4-e8a7-403a-972f-da3b5a07675d" alt="ThreatForge SOC Dashboard" width="100%" />
</p>

<details>
  <summary><b>📸 View More Platform Screenshots (Threat Graph, Pipeline, Reports & MISP)</b></summary>
  <br />
  <table>
    <tr>
      <td align="center">
        <img src="https://github.com/user-attachments/assets/3135513a-8168-4c95-aabc-19fc26415e8d" alt="Threat Intelligence Graph" /><br />
        <b>Threat Intelligence Graph (Neo4j + D3.js)</b>
      </td>
      <td align="center">
        <img src="https://github.com/user-attachments/assets/8650039a-4334-40d9-80dd-970957c6bb2e" alt="Upload and Scan Configuration" /><br />
        <b>Malware Upload & Scan Configuration</b>
      </td>
    </tr>
    <tr>
      <td align="center">
        <img src="https://github.com/user-attachments/assets/9b0c4160-7d31-4c82-bc44-42d251cd2c7f" alt="Pipeline Orchestration Engine" /><br />
        <b>Pipeline Orchestration Engine</b>
      </td>
      <td align="center">
        <img src="https://github.com/user-attachments/assets/8b8b028e-ab17-4cbf-8190-448711e916bf" alt="Live Analysis Log" /><br />
        <b>Live Analysis Log & Threat Score</b>
      </td>
    </tr>
    <tr>
      <td align="center">
        <img src="https://github.com/user-attachments/assets/c0ae1ee7-cba6-4baf-98dd-90a3b72b8cb2" alt="Malware Analysis Report" /><br />
        <b>Detailed Malware Analysis Report</b>
      </td>
      <td align="center">
        <img src="https://github.com/user-attachments/assets/2e808783-4aa4-4d9c-976e-77af227cedc4" alt="MISP Threat Intelligence" /><br />
        <b>MISP Threat Intelligence Feed</b>
      </td>
    </tr>
  </table>
</details>

## Architecture

```
┌─────────────────────────────────────────────────────────────────┐
│                        THREATFORGE PLATFORM                      │
├─────────────────────────────────────────────────────────────────┤
│  FRENDEND (React + Tailwind + Vite)                             │
│  ┌─────────┐ ┌─────────┐ ┌────────┐ ┌────────┐ ┌──────────┐    │
│  │Landing  │ │Dashboard│ │ Upload │ │ Report │ │ Graph    │    │
│  └─────────┘ └─────────┘ └────────┘ └────────┘ └──────────┘    │
│         │          │          │          │          │            │
│         └──────────┴──────────┴──────────┴──────────┘            │
│                              │                                    │
│                     API Layer (Axios)                             │
│                              │                                    │
├──────────────────────────────┼────────────────────────────────────┤
│  BACKEND (Flask + Python 3.11)                                   │
│  ┌─────────┐ ┌─────────┐ ┌────────┐ ┌────────┐ ┌──────────┐    │
│  │ Upload  │ │ Analysis│ │ Report │ │ Graph  │ │ SOAR/MISP│    │
│  └─────────┘ └─────────┘ └────────┘ └────────┘ └──────────┘    │
│         │          │          │          │          │            │
│         └──────────┴──────────┴──────────┴──────────┘            │
│                              │                                    │
│         ┌────────────────────┼────────────────────┐              │
│         ▼                    ▼                    ▼              │
│  ┌──────────┐         ┌───────────┐         ┌──────────┐        │
│  │  Celery  │         │  Neo4j    │         │  Redis   │        │
│  │ Workers  │         │  Graph DB │         │  Queue   │        │
│  └──────────┘         └───────────┘         └──────────┘        │
└─────────────────────────────────────────────────────────────────┘
```

## Quick Start

### Prerequisites
- Docker & Docker Compose
- API Keys: VirusTotal, AbuseIPDB, Anthropic (Claude)

### 1. Clone & Configure
```bash
git clone https://github.com/HimanshuAJ41/ThreatForge
cd threatforge
cp .env.example .env
# Edit .env with your API keys
```

### 2. Launch with Docker
```bash
docker compose up --build
```

### 3. Access
- **Frontend**: http://localhost:3000
- **Backend API**: http://localhost:5000
- **Neo4j Browser**: http://localhost:7474 (neo4j/threatforge123)

## Development Mode

### Backend
```bash
cd backend
python -m venv venv
source venv/bin/activate
pip install -r requirements.txt
cp ../.env.example .env
flask run
```

### Frontend
```bash
cd frontend
npm install
npm run dev
```

### Celery Worker
```bash
cd backend
celery -A celery_worker worker --loglevel=info
```

## API Endpoints

| Method | Endpoint | Description |
|--------|----------|-------------|
| POST | `/api/upload` | Upload file for analysis |
| POST | `/api/analyze/<file_id>` | Start analysis pipeline |
| GET | `/api/status/<task_id>` | Get task progress |
| GET | `/api/report/<file_id>` | Get full analysis report |
| GET | `/api/graph/iocs` | Get IOC graph data |
| POST | `/api/graph/query` | Custom Cypher query |
| GET | `/api/dashboard/stats` | Dashboard statistics |
| POST | `/api/soar/block` | Block IP via SOAR |
| POST | `/api/soar/isolate` | Isolate host via SOAR |
| POST | `/api/misp/share` | Share IOCs to MISP |
| GET | `/api/misp/feed` | Get MISP feed |

## Pipeline Stages

1. **Upload** - File validation, hashing (SHA256/MD5), storage
2. **Static Analysis** - PE parsing, section entropy, import analysis
3. **String Extraction** - IOCs: IPs, domains, URLs, registry, base64
4. **YARA Scanning** - 4000+ rules (Cobalt Strike, Ransomware, C2, Generic)
5. **Enrichment** - VirusTotal, AbuseIPDB, URLhaus (parallel)
6. **Threat Scoring** - 0-10 scale with severity classification
7. **AI Report** - Claude 3.5 Sonnet generates professional report
8. **Graph Update** - Neo4j IOC relationship mapping
9. **SOAR** - Auto-block/isolate for CRITICAL threats

## Threat Scoring Formula

```
score = 0.0

if yara_matches:              score += 3.0
if vt_ratio > 0.5:            score += 2.5
if entropy > 7.0:             score += 1.5
if suspicious_imports:        score += 1.0
if abuseipdb_score > 80:      score += 2.0
if urlhaus_malicious:         score += 1.5
if packed_and_vt_flagged:     score += 0.5 (bonus)

score = min(score, 10.0)

Severity:
  9.0-10.0 → CRITICAL (red)
  7.0-8.9  → HIGH (orange)
  4.0-6.9  → MEDIUM (yellow)
  0.0-3.9  → LOW (green)
```

## Environment Variables

| Variable | Description | Required |
|----------|-------------|----------|
| `FLASK_SECRET_KEY` | Flask session secret | Yes |
| `VIRUSTOTAL_API_KEY` | VirusTotal API key | For enrichment |
| `ABUSEIPDB_API_KEY` | AbuseIPDB API key | For enrichment |
| `ANTHROPIC_API_KEY` | Anthropic/Claude API key | For AI reports |
| `NEO4J_URI` | Neo4j Bolt URI | Yes |
| `NEO4J_USER` | Neo4j username | Yes |
| `NEO4J_PASSWORD` | Neo4j password | Yes |
| `REDIS_URL` | Redis connection URL | Yes |
| `MISP_URL` | MISP instance URL | For sharing |
| `MISP_KEY` | MISP API key | For sharing |

## Frontend Pages

| Page | Route | Features |
|------|-------|----------|
| Landing | `/landing` | Hero, pipeline viz, features, stats |
| Dashboard | `/dashboard` | Stats, threat dist, recent scans, SOAR log |
| Upload | `/upload` | Drag-drop, config, live pipeline, results |
| Report | `/report/:id` | Full AI report, IOCs, MITRE, score gauge |
| Graph | `/graph` | D3 force graph, node inspector, filters |
| MISP | `/misp` | Feed table, publish form, world map, stats |

## Tech Stack

- **Frontend**: React 18, Vite, Tailwind CSS, Recharts, D3.js, React Router
- **Backend**: Flask 3, Python 3.11, SQLAlchemy, Celery, Redis
- **Database**: SQLite (dev), PostgreSQL (prod), Neo4j 5
- **AI**: Anthropic Claude 3.5 Sonnet
- **Enrichment**: VirusTotal v3, AbuseIPDB v2, URLhaus
- **YARA**: yara-python with 4000+ public rules
- **PE Parsing**: pefile
- **Deploy**: Docker, Docker Compose, Nginx

## License

MIT License - Built for security teams, open source at heart.

## Contributing

1. Fork the repository
2. Create feature branch
3. Commit changes
4. Open Pull Request

---

**ThreatForge** — Detect. Analyze. Respond. Automatically.
