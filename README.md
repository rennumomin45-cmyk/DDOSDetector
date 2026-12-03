# THREAT-PULSE

**Hear the attack before it lands.**

AI-Based Real-Time Network Traffic Analysis and DoS/DDoS Attack Detection System

THREAT-PULSE is a defensive monitoring and alerting prototype that watches network traffic in short time windows, classifies each window with a machine-learning model, confirms attacks across consecutive windows, and raises severity-ranked alerts with recommended precautions. It is a decision-support tool for a human operator: it never blocks traffic automatically and never generates attack traffic.

## Project context

- **Course:** 5th-semester mini project, Department of CSE (AI & ML)
- **Institution:** Jain College of Engineering and Research, Belagavi
- **Team:** Aditya Karennavar, Shridhar Badiger, Shrihari Rodda, Mahammadrehan Momin
- **Guide:** Prof. Megha P. Patil
- **HOD:** Dr. Prakash K. Sonwalkar

## What it does

1. **Collects traffic** from one of three switchable sources: a built-in simulation engine (default), passive live capture with Scapy, or replay of an uploaded CSV/PCAP.
2. **Aggregates packets into time windows** (configurable 1–5 seconds, default 3 seconds) and extracts 7 grouped features per window: packets/sec, bytes/sec, average packet size, SYN ratio, protocol distribution (TCP/UDP/ICMP/HTTP shares), unique source IPs, and unique destination ports — 10 numeric values in total.
3. **Classifies each window** into one of six classes: Normal, SYN Flood, UDP Flood, ICMP Flood, HTTP Flood, or Legitimate Spike (a flash crowd that is high-volume but benign).
4. **Confirms attacks over consecutive windows** before raising a HIGH alert, which suppresses one-window noise and measures detection delay live.
5. **Pushes results to the dashboard in real time** over WebSockets and stores windows, detections, alerts, model metrics, and an audit log in SQLite (or MySQL).
6. **Recommends precautions per attack type** (for example SYN cookies for SYN floods, WAF rate limiting for HTTP floods). Mitigation is advisory and admin-approved only.

The ML pipeline compares Random Forest, Decision Tree, and Logistic Regression with stratified splits, 5-fold cross-validation, and hyperparameter search, then selects the best model by high recall, low false-positive rate, and fast inference. All metrics shown in the UI come from the actual training run — nothing is hard-coded.

## Architecture

```mermaid
flowchart LR
    subgraph Sources["Traffic sources (switchable)"]
        SIM["Simulation engine<br/>(feature windows only)"]
        LIVE["Live capture<br/>Scapy AsyncSniffer (passive)"]
        REPLAY["Replay<br/>CSV / PCAP upload"]
    end

    subgraph Backend["FastAPI backend"]
        FEAT["Feature extraction<br/>7 grouped features / window"]
        DET["Detector<br/>ML classify + consecutive-window confirm"]
        ALERT["Alert engine<br/>severity + precautions"]
        WS["WebSocket /ws/live"]
        API["REST API + JWT auth"]
    end

    subgraph Storage["Storage"]
        DB[("SQLite default<br/>MySQL optional")]
        MODEL["Trained model<br/>joblib + metrics JSON"]
    end

    subgraph Frontend["Browser"]
        LAND["Landing page /"]
        DASH["SOC dashboard /app"]
    end

    SIM --> FEAT
    LIVE --> FEAT
    REPLAY --> FEAT
    FEAT --> DET
    MODEL --> DET
    DET --> ALERT
    DET --> DB
    ALERT --> DB
    DET --> WS
    ALERT --> WS
    API --> DB
    WS --> DASH
    API --> DASH
    API --> LAND
```

## Quick start

Requirements: Python 3.10 or newer. No Docker, no external services, no administrator rights for the default simulation mode.

### Windows (recommended)

1. Unzip `threat-pulse.zip` and open the `threat-pulse` folder.
2. Double-click `run.bat` (or run it from a terminal in that folder).
3. Your browser opens at <http://localhost:8000>. Click **Launch Console** and sign in.

`run.bat` creates a virtual environment, installs pinned dependencies, trains the model if no saved model exists, seeds the database, starts the server, and opens the browser.

### Linux / macOS

```bash
unzip threat-pulse.zip
cd threat-pulse
chmod +x run.sh
./run.sh
```

Then open <http://localhost:8000>.

### Default logins

| Username | Password   | Role   |
|----------|------------|--------|
| `admin`  | `Admin@123`  | Admin  |
| `viewer` | `Viewer@123` | Viewer |

> **Change the default passwords immediately after first login.** The dashboard shows a change-password notice while defaults are in use. Default credentials are for local demonstration only and must never be used on a shared or production network.

The login page shows a live **Backend online/offline** indicator. When `DEMO_MODE=true` (the default), it also shows a one-click **Continue as Demo Admin** button that signs in with the seeded admin account — set `DEMO_MODE=false` in `.env` to hide it. The login page is served at both `/app` and `/login`.

To verify the whole login/API/WebSocket path without a browser, run the self-test:

```bash
python scripts/selftest.py
```

It starts the app in-process against a throwaway database and prints PASS/FAIL for health, login (good and bad password), session lookup, status, the WebSocket hello, model metrics, and page serving.

### VS Code

Open the project folder in VS Code and press **F5**. The bundled `.vscode/launch.json` starts the server with the project virtual environment, and `.vscode/tasks.json` provides setup and test tasks.

### Manual steps (any platform)

```bash
python -m venv .venv
# Windows: .venv\Scripts\activate
# Linux/macOS: source .venv/bin/activate
pip install -r requirements.txt
python ml/generate_dataset.py
python ml/train.py
python -m uvicorn app.main:app --host 0.0.0.0 --port 8000
```

If the saved model file is missing, the application trains one automatically on startup, so the manual training steps are optional.

## Demo script (for the viva)

### One-click Demo Mode

Sign in as `admin`, open the dashboard, and press **Demo Mode**. A scripted 90-second story runs without manual steps:

1. Normal traffic establishes the baseline.
2. A SYN flood begins; the banner switches to UNDER ATTACK, a HIGH alert appears after consecutive-window confirmation, and the mitigation panel shows SYN-specific precautions.
3. The attack stops and the system recovers to NORMAL.
4. A UDP flood is detected and alerted.
5. A legitimate flash-crowd spike occurs and is correctly **not** flagged as an attack — the key false-positive demonstration.

### Manual scenario walkthrough

1. Open **Lab Controller** and start **Normal**. Point out the baseline pps/Bps chart and the Normal classification.
2. Trigger **SYN Flood**. Watch the consecutive-window timeline (T-3, T-2, T-1, T) fill before the HIGH alert fires; note the detection delay and the top contributing features.
3. Open the alert in **Attack Alerts**, read the recommended precautions, then acknowledge and resolve it.
4. Trigger **Legit Spike**. Show that high volume alone does not raise an attack alert.
5. Open **ML Model Evaluation** and walk through the real Random Forest / Decision Tree / Logistic Regression comparison, confusion matrix, and feature importances.
6. Export the alert history as CSV or PDF from **Attack History**.

## Switching to MySQL

SQLite is the zero-setup default. To use MySQL:

1. Install MySQL Server and open MySQL Workbench.
2. Run `schema.sql` in Workbench to create the `threat_pulse` database and tables.
3. Copy `.env.example` to `.env` and set:

```ini
DB_BACKEND=mysql
MYSQL_HOST=127.0.0.1
MYSQL_PORT=3306
MYSQL_USER=threat_pulse
MYSQL_PASSWORD=your-password
MYSQL_DATABASE=threat_pulse
```

4. Restart the application. SQLAlchemy uses the same models against MySQL; no code changes are needed.

## Enabling live capture

Live mode passively sniffs real packets with Scapy. It never injects or crafts packets.

1. Install [Npcap](https://npcap.com/) (Windows) and run the terminal or VS Code as Administrator. On Linux, run with the privileges your distribution requires for packet capture.
2. Set `APP_MODE=live` and `CAPTURE_INTERFACE=<interface name>` in `.env`, or switch the mode and interface from the dashboard Lab Controller.
3. If Npcap or privileges are missing, the application falls back to simulation automatically and shows a clear notice in the UI instead of crashing.

## Using real CICDDoS2019 / CICIDS2017 data

The bundled dataset is synthetic (see the honesty note below). To train on real benchmark data:

1. Download CICDDoS2019 or CICIDS2017 CSV files from the Canadian Institute for Cybersecurity.
2. Drop the CSV files into `data/raw/`.
3. Convert them into the 7-feature window format:

```bash
python ml/prepare_cic_dataset.py
python ml/train.py
```

The preparation script maps the benchmark flow records into the same window features the detector uses, so the rest of the pipeline is unchanged.

## ML honesty note

The default dataset is generated by `ml/generate_dataset.py`: a statistically realistic synthetic window-level dataset with noise, overlapping class distributions, class imbalance, and hard negatives such as flash crowds. Metrics measured on it demonstrate that the pipeline learns and separates the modeled behaviours; they are **not** evidence of accuracy on a real production network. Real traffic drifts, attacks evolve, and benchmark results on CICDDoS2019 still differ from a live deployment. Every number in the UI is read from the actual training run (`/api/model/metrics`); if no training run exists, the UI says so instead of showing invented values. See `docs/VIVA_QA.md` for the limitations discussion.

## API reference

| Method | Endpoint | Role | Purpose |
|--------|----------|------|---------|
| GET | `/health` | Public | Service status, model loaded, current mode |
| POST | `/api/auth/login` | Public | Sign in; returns JWT access token |
| GET | `/api/auth/me` | Any signed-in | Current user identity |
| GET | `/api/status` | Any signed-in | Live system status summary |
| GET | `/api/windows` | Any signed-in | Recent traffic windows |
| GET | `/api/detections` | Any signed-in | Detection history |
| GET | `/api/alerts` | Any signed-in | Alerts (filterable) |
| POST | `/api/alerts/{id}/ack` | Any signed-in | Acknowledge an alert |
| POST | `/api/alerts/{id}/resolve` | Any signed-in | Resolve an alert |
| GET | `/api/model/metrics` | Any signed-in | Real metrics from the latest training run |
| GET | `/api/model/comparison` | Any signed-in | Random Forest / Decision Tree / Logistic Regression comparison |
| POST | `/api/model/retrain` | Admin | Retrain in a background task |
| POST | `/api/scenario/{name}` | Admin | Start/stop a lab scenario |
| PUT | `/api/settings` | Admin | Update settings (window seconds validated 1–5) |
| GET | `/api/export/alerts.csv` | Any signed-in | Export alerts as CSV |
| GET | `/api/export/report.pdf` | Any signed-in | Export PDF report |
| WS | `/ws/live` | Any signed-in | Real-time windows, predictions, and alerts |

## Project structure

```text
threat-pulse/
|-- app/
|   |-- main.py            FastAPI application entry point
|   |-- api/               REST and WebSocket routes
|   |-- core/              Config, security, database session
|   |-- services/          Capture, features, detector, alerts, simulator
|   |-- models/            SQLAlchemy tables
|   |-- schemas/           Pydantic request/response schemas
|   `-- static/            Landing page and dashboard (HTML/CSS/JS, CDN libraries)
|-- ml/
|   |-- generate_dataset.py    Synthetic window dataset generator
|   |-- prepare_cic_dataset.py CICDDoS2019/CICIDS2017 converter
|   `-- train.py               Training, evaluation, model selection
|-- data/
|   `-- raw/               Drop real benchmark CSVs here
|-- models/                Saved model and metrics from training runs
|-- docs/                  Architecture, test plan, viva Q&A
|-- tests/                 Pytest suite
|-- .vscode/               F5 launch and task configuration
|-- .env.example           Configuration template
|-- schema.sql             MySQL schema for MySQL Workbench
|-- requirements.txt       Pinned Python dependencies
|-- run.bat                Windows one-click start
`-- run.sh                 Linux/macOS one-click start
```

## Configuration

Copy `.env.example` to `.env` to override defaults. Key variables:

| Variable | Default | Meaning |
|----------|---------|---------|
| `APP_MODE` | `simulation` | `simulation`, `live`, or `replay` |
| `WINDOW_SECONDS` | `3` | Traffic window length (1–5) |
| `CONSECUTIVE_N` | `3` | Windows required to confirm a HIGH alert |
| `DB_BACKEND` | `sqlite` | `sqlite` or `mysql` |
| `DATABASE_URL` | SQLite file | Full SQLAlchemy URL (overrides backend settings) |
| `MYSQL_HOST` / `MYSQL_PORT` / `MYSQL_USER` / `MYSQL_PASSWORD` / `MYSQL_DATABASE` | — | MySQL connection (when `DB_BACKEND=mysql`) |
| `JWT_SECRET` | change me | Secret used to sign JWTs — set a long random value |
| `CAPTURE_INTERFACE` | auto | Network interface for live capture |
| `DEMO_MODE` | `true` | Shows the one-click Demo Admin button on the login page |
| `ALERT_WEBHOOK_URL` | empty (off) | Optional webhook for new HIGH alerts |
| `SMTP_*` | empty (off) | Optional email alert settings |

Never commit a real `.env` file or real secrets to version control.

## Limitations

- Detection quality is bounded by the training data. The synthetic dataset models known flood behaviours; novel or low-rate attacks may not match it.
- Window-level features detect volumetric floods well but cannot see payload-level attacks (for example SQL injection inside otherwise normal HTTP traffic).
- A 3-second window plus 3-window confirmation trades a few seconds of detection delay for far fewer false alarms.
- Encrypted traffic limits HTTP feature quality in live mode; the HTTP share relies on ports and flow behaviour, not payload inspection.
- This is a monitoring prototype, not a firewall. It recommends precautions; a human or a separate enforcement system must act on them.

## Ethical & Safety Boundary

THREAT-PULSE is a **defensive decision-support prototype**. The simulation engine fabricates feature windows only — it never crafts or transmits attack packets. Live mode is passive sniffing only, with no packet injection. Mitigation advice is advisory; the system takes no automatic blocking action.

Any real testing must be performed only on isolated networks or virtual machines that you own or are explicitly authorized to test. Never point capture or replay tooling at networks you do not own or have written permission to assess. Validate the system on your own network before any production use.

## Troubleshooting

- **Port 8000 already in use:** stop the other process, or start manually with a different port: `python -m uvicorn app.main:app --port 8001`, then open that port in the browser.
- **PowerShell execution policy blocks scripts:** `run.bat` works from File Explorer or `cmd`. In PowerShell, run `Set-ExecutionPolicy -Scope Process Bypass` for the session, or activate the venv with `.venv\Scripts\activate.bat`.
- **Model missing or stale:** delete the saved model in `models/` and restart (the app retrains), run `python ml/train.py` manually, or use the admin **Retrain model** button in ML Model Evaluation.
- **Live capture unavailable:** install Npcap, run as Administrator, and confirm the interface name in Settings. The UI notice explains the fallback to simulation.
- **Login fails after database changes:** the seeded users are created on first startup against an empty database. Delete the local SQLite file to reseed, then sign in and change the default passwords.
- **Login page stuck or "Server not reachable":** check the backend health dot on the login page and the server terminal (every login attempt is logged there). Confirm the server is running on port 8000, then run `python scripts/selftest.py` — if all checks pass, hard-refresh the browser (Ctrl+F5) to drop cached assets. "Wrong username or password" means the backend answered but rejected the credentials; after 10 failed attempts in a minute the login route returns 429 for that IP — wait a minute and retry.

## Documentation

- `docs/ARCHITECTURE.md` — components, data flow, database schema, security design
- `docs/TEST_PLAN.md` — test strategy, test cases, acceptance criteria
- `docs/VIVA_QA.md` — 25 viva questions with answers
