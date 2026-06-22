# 🔐 Complete Offline Firewall System

This project provides a **fully local/offline firewall demo platform** for Ubuntu Server + Kali Linux lab scenarios.

## Included Components

- Flask backend on port **8000**
- Rule management engine
- Packet ingestion/sniffer simulation loop
- Threat detection with local JSON threat database
- Traffic analytics and alerting
- Attack simulator (port scan, DDoS, brute-force)
- SQLite persistence (`rules`, `traffic_logs`, `alerts`, `settings`)
- Frontend dashboard and pages for rules/traffic/alerts/simulator/analytics/settings

## File Layout

- `app.py` main app + API registration
- `config.py` configuration
- `setup_db.py` database initialization
- `modules/` core modules
- `api/` endpoint blueprints
- `frontend/` offline web GUI
- `database/*.json` local threat intelligence
- `tests/test_app.py` focused API tests

## Setup (Offline)

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
python3 setup_db.py
python3 app.py
```

Open: `http://localhost:8000`

## API Endpoints

- `GET/POST /api/rules`, `PUT/DELETE /api/rules/<id>`
- `GET /api/traffic?history=true|false`
- `GET/POST /api/alerts`
- `POST /api/simulate`
- `GET /api/analytics`
- `GET/POST /api/settings`
- `GET/POST /api/logs`

## Ubuntu + Kali Offline Demo Flow

1. Give static LAN IPs (example: Ubuntu `192.168.1.10`, Kali `192.168.1.20`)
2. Run firewall server on Ubuntu (`python3 app.py`)
3. Open dashboard from Ubuntu browser
4. Trigger attacks from Kali (or use simulator page)
5. Observe traffic, alerts, and analytics in real-time dashboard polling/API updates
