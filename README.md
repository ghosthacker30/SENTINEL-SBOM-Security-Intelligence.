# SENTINEL – SBOM Security Intelligence

An explainable Software Bill of Materials (SBOM) vulnerability analysis and prioritization system.

## Overview

SENTINEL analyzes software components from uploaded SBOM files, discovers known vulnerabilities, enriches findings with external security intelligence, and prioritizes risks using multiple security signals.

The project combines a FastAPI backend with a Next.js dashboard.

## Key Features

- SBOM file upload and parsing.
- Software component identification.
- OSV vulnerability discovery.
- NVD CVE intelligence enrichment.
- FIRST EPSS exploitation probability information.
- CISA Known Exploited Vulnerabilities (KEV) integration.
- Duplicate vulnerability consolidation.
- Explainable vulnerability prioritization.
- Interactive security dashboard.
- Automated Python test suite.

## Technology Stack

**Backend:** Python, FastAPI, Uvicorn, Requests.

**Frontend:** Next.js, React, TypeScript, Tailwind CSS, Recharts, Lucide React.

**Intelligence Sources:** OSV, NVD, FIRST EPSS, CISA KEV.

## Prioritization Methodology

The initial research model uses:

| Security Signal | Weight |
|---|---:|
| CVSS | 40% |
| EPSS | 35% |
| CISA KEV | 25% |

Available signals are normalized and combined into a prioritization score. Missing signals are excluded and the remaining weights are renormalized.

| Score | Priority |
|---|---|
| 80–100 | Critical |
| 60–79.99 | High |
| 40–59.99 | Medium |
| Below 40 | Low |

These are initial research heuristics, not an industry-standard risk formula.

## Architecture

1. User uploads an SBOM.
2. FastAPI receives the file.
3. The SBOM parser extracts software components.
4. OSV is queried for vulnerability information.
5. Findings are enriched using NVD, EPSS and CISA KEV.
6. Duplicate findings are consolidated.
7. The prioritization engine calculates risk scores.
8. Results are presented in the Next.js dashboard.

## Installation

### Prerequisites

- Python
- Node.js and npm
- Git

### Clone the repository

```bash
git clone https://github.com/ghosthacker30/SBOM-Vulnerability-Prioritization-System.git
cd SBOM-Vulnerability-Prioritization-System
```

### Backend setup

```bash
python -m venv venv
source venv/bin/activate
python -m pip install -r requirements-lock.txt
```

Start the backend:

```bash
uvicorn backend.main:app --reload --host 127.0.0.1 --port 8000
```

API documentation:

`http://127.0.0.1:8000/docs`

### Frontend setup

Open another terminal:

```bash
cd frontend
npm install
npm run dev
```

Open:

`http://localhost:3000`

The frontend uses the local backend address by default. Configure `NEXT_PUBLIC_API_URL` if your deployment or environment requires a different API address.

## API Endpoints

| Method | Endpoint | Description |
|---|---|---|
| GET | `/` | API information |
| GET | `/api/health` | Health check |
| POST | `/api/scan` | SBOM upload and vulnerability scan |

## Running Tests

From the project root:

```bash
python -m pytest -q
```

The current development environment has successfully passed 40 automated tests.

## Future Enhancements

- Broader SBOM format validation.
- Improved vulnerability version-range matching.
- VEX support.
- Historical scan comparison.
- Advanced report generation.
- Authentication and role-based access control.
- Deployment and operational monitoring.
- Further prioritization model evaluation.

## Limitations

- Prioritization weights are initial research heuristics.
- External intelligence sources may be unavailable or rate-limited.
- Missing intelligence data does not indicate zero risk.
- Results require independent security review.
- Production deployment requires additional security and reliability testing.

## Project Status

Actively developed cybersecurity research and portfolio project.

## Disclaimer

SENTINEL is intended for educational, research and defensive security purposes. Its results should be independently reviewed before security decisions are made.