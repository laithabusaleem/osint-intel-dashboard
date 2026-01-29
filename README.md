# OSINT Intelligence Dashboard

A web-based dashboard for aggregating and querying Open Source Intelligence (OSINT) data related to threat actors, infrastructure, and indicators of compromise.

## What It Does

Provides a centralized repository for storing and searching:
- IP addresses (with metadata: geolocation, ASN, reverse DNS)
- Domains (registration details, DNS records, SSL certificates)
- Threat actor names and aliases
- Associated indicators and relationships

Full-text search, filtering, and tagging capabilities enable rapid intelligence correlation.

## Cybersecurity Use Case

Security researchers and incident responders can:
- Rapidly query known malicious infrastructure
- Correlate indicators across threat campaigns
- Track threat actor operational infrastructure
- Build OSINT research portfolios for reports
- Cross-reference indicators from multiple sources

Example: Search for all domains associated with "Wizard Spider" → retrieve registered IPs, DNS records, and related campaigns.

## Pipeline Overview

```
User Input (IP/Domain/Actor)
    ↓
Database Query
    ↓
Retrieve Related Indicators (cross-reference)
    ↓
Display Results (filterable list)
    ↓
Optional: AI Summary (if OPENAI_API_KEY set)
```

## Setup & Run

### Requirements
- Python 3.10+
- SQLite3 (included with Python)
- Optional: OpenAI API key for AI summaries

### Installation

```bash
git clone <repo-url>
cd osint-intel-dashboard
python -m venv venv
source venv/bin/activate  # Windows: venv\Scripts\activate
pip install -r requirements.txt
cp .env.example .env
# Edit .env with your configuration (optional: OPENAI_API_KEY)
```

### Initialize Database

```bash
python src/init_db.py
```

This creates the SQLite database and loads sample OSINT data.

### Run Server

```bash
python src/app.py
```

Server runs on `http://localhost:5000`.

### API Endpoints

**Search IPs:**
```
GET /api/ips?query=192.168.1.1
```

**Search Domains:**
```
GET /api/domains?query=example.com
```

**Search Threat Actors:**
```
GET /api/actors?query=Wizard%20Spider
```

**Get Indicator Details:**
```
GET /api/ip/<ip_address>
GET /api/domain/<domain_name>
GET /api/actor/<actor_name>
```

**List All Indicators:**
```
GET /api/ips
GET /api/domains
GET /api/actors
```

## Example Input/Output

**Request:**
```
GET /api/domains?query=cobalt
```

**Response:**
```json
{
  "results": [
    {
      "id": 1,
      "domain": "cobalt-c2.example.com",
      "registered_date": "2023-01-15",
      "actor_associated": "Wizard Spider",
      "notes": "Cobalt Strike C2 server",
      "tags": ["cobalt-strike", "c2", "malware"]
    }
  ],
  "count": 1
}
```

## Limitations

- SQLite suitable for small-to-medium datasets (millions of records)
- No distributed query capability
- No advanced visualization beyond tabular display
- AI summaries optional and limited to model knowledge
- No authentication or role-based access control
- No automated OSINT feed ingestion (manual upload only)

## Architecture

- `src/app.py` — Flask web server and API routes
- `src/models.py` — SQLAlchemy ORM models
- `src/db.py` — Database initialization and queries
- `src/schemas.py` — Pydantic data validation
- `src/config.py` — Configuration management
- `tests/` — Unit and API tests
