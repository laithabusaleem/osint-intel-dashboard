# OSINT Intelligence Dashboard

A small Flask + SQLite JSON API for recording and searching IP addresses, domains and
threat actors. Despite the name there is no web interface yet: it is an API only.

## What it does

- Stores IPs (geolocation, ASN, reverse DNS), domains (registrar, date, name servers)
  and threat actors (aliases, attribution, tools, tactics), with notes. IPs and domains
  can be tagged.
- Lists entries, or searches them by substring.
- Validates input: real IP addresses, well-formed domain names, no unknown fields.

## What it does not do

- It does not collect or look up anything. You enter all data yourself.
- It has no AI features and no automatic correlation between indicators. A relationship
  table exists in `src/models.py`, but no route uses it.
- It has no user accounts. One optional shared token protects writes.
- The sample data is invented, apart from well-known actor names. Do not use it as
  threat intelligence.

## Setup

Requires Python 3.10+.

```bash
git clone https://github.com/laithabusaleem/osint-intel-dashboard.git
cd osint-intel-dashboard
python -m venv venv
source venv/bin/activate  # Windows: venv\Scripts\activate
pip install -r requirements.txt
cp .env.example .env      # optional

python -m src.init_db     # optional: load sample data
python -m src.app         # http://127.0.0.1:5000
```

The default SQLite file is `instance/osint.db`.

## API

| Request | Result |
|---|---|
| `GET /api/ips`, `/api/domains`, `/api/actors` | List. `?query=` searches, `?limit=` defaults to 50, maximum 500 |
| `GET /api/ip/<ip>`, `/api/domain/<domain>`, `/api/actor/<name>` | One entry, or 404 |
| `POST /api/ip`, `/api/domain`, `/api/actor` | Create, or update only the fields sent |

```bash
curl -X POST http://127.0.0.1:5000/api/domain \
  -H "Content-Type: application/json" \
  -d '{"domain": "c2.example.com", "tags": ["c2"], "notes": "Seen in case 12"}'

curl "http://127.0.0.1:5000/api/domains?query=c2"
```

`tags`, `aliases` and `name_servers` are lists of strings without commas.

## Security

- The server listens on `127.0.0.1` with debug mode off.
- To listen on another address, set `HOST` and `API_TOKEN`. The app refuses to start on a
  non-localhost address without a token, or with `DEBUG=true`. This check runs with
  `python -m src.app`; if you use another WSGI server, set `API_TOKEN` yourself.
- With `API_TOKEN` set, writes need `Authorization: Bearer <token>`. **Reads stay open**,
  so do not expose sensitive data without a proxy that adds authentication and TLS.
- `python -m src.app` uses Flask's development server. Use a real WSGI server in production.

## Tests

```bash
pip install -r requirements-dev.txt
python -m pytest
```

Tests use an in-memory database and never touch the configured one.
