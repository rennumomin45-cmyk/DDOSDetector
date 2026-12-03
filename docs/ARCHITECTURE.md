# THREAT-PULSE — Architecture

AI-Based Real-Time Network Traffic Analysis and DoS/DDoS Attack Detection System. 5th-semester mini project, Dept. of CSE (AI & ML), Jain College of Engineering and Research, Belagavi. Team: Aditya Karennavar, Shridhar Badiger, Shrihari Rodda, Mahammadrehan Momin. Guide: Prof. Megha P. Patil. HOD: Dr. Prakash K. Sonwalkar.

THREAT-PULSE is a defensive monitoring and alerting prototype. It observes traffic, classifies time windows with a machine-learning model, confirms attacks across consecutive windows, and presents evidence and recommended precautions to a human operator. It never generates attack traffic and never blocks traffic automatically.

## Component diagram

```mermaid
flowchart TB
    subgraph Client["Browser client"]
        LAND["Landing page (/)<br/>GSAP + ScrollTrigger + Lenis"]
        DASH["SOC dashboard (/app)<br/>Chart.js live charts"]
    end

    subgraph API["FastAPI application"]
        ROUTES["REST routes<br/>auth, status, windows, detections,<br/>alerts, model, scenario, settings, export"]
        WS["WebSocket /ws/live"]
        AUTH["JWT auth + role checks<br/>bcrypt password hashing"]
    end

    subgraph Services["Services"]
        CAP["Capture service<br/>Scapy AsyncSniffer (passive)"]
        SIM["Simulator service<br/>feature windows only"]
        REP["Replay service<br/>CSV / PCAP"]
        FEAT["Feature extraction<br/>10 numeric features per window"]
        DET["Detector<br/>ML classify + streak confirmation"]
        ALR["Alert engine<br/>severity + precautions"]
    end

    subgraph ML["ML pipeline"]
        GEN["ml/generate_dataset.py"]
        CIC["ml/prepare_cic_dataset.py"]
        TRAIN["ml/train.py<br/>RF / DT / LR comparison"]
    end

    subgraph Data["Data layer"]
        DB[("SQLAlchemy<br/>SQLite default / MySQL optional")]
        ART["Model artifact + metrics JSON"]
    end

    LAND --> ROUTES
    DASH --> ROUTES
    DASH --> WS
    ROUTES --> AUTH
    SIM --> FEAT
    CAP --> FEAT
    REP --> FEAT
    FEAT --> DET
    ART --> DET
    DET --> ALR
    DET --> DB
    ALR --> DB
    DET --> WS
    ALR --> WS
    ROUTES --> DB
    GEN --> TRAIN
    CIC --> TRAIN
    TRAIN --> ART
    TRAIN --> DB
```

## Data flow

1. A traffic source produces raw observations. The simulator fabricates window-level statistics for normal browsing, diurnal variation, flash crowds, and each flood type with ramp-up and ramp-down. Live capture passively sniffs packet headers on a selected interface. Replay reads uploaded CSV windows or PCAP files at adjustable speed.
2. The feature service aggregates observations into fixed windows (1–5 seconds, default 3) and computes the 10 numeric features: `packets_per_sec`, `bytes_per_sec`, `avg_packet_size`, `syn_ratio`, `tcp_share`, `udp_share`, `icmp_share`, `http_share`, `unique_src_ips`, `unique_dst_ports`.
3. The detector scales the feature vector with the training scaler, classifies it with the selected model, and records the predicted class and confidence.
4. Consecutive-window confirmation updates the attack streak. Severity is LOW for low-confidence attack windows, MEDIUM for confirmed attack windows below the streak threshold, and HIGH once the streak reaches N. Normal and Legitimate Spike predictions reset the streak.
5. The alert engine creates or updates alerts with attack type, severity, confidence, packets/sec, top source IPs, contributing features, detection delay, and recommended precautions.
6. Windows, detections, and alerts are persisted, and each event is pushed to connected dashboards over `/ws/live`.
7. The dashboard renders live charts, the confirmation timeline, alert queues, model evaluation, and exports from the REST API and WebSocket stream.

## Detection pipeline

```mermaid
sequenceDiagram
    participant SRC as Traffic source
    participant FEAT as Feature extraction
    participant DET as Detector
    participant ALR as Alert engine
    participant DB as Database
    participant UI as Dashboard

    SRC->>FEAT: packets or simulated statistics
    FEAT->>DET: 10-feature window vector
    DET->>DET: scale + classify + confidence
    DET->>DET: update consecutive streak
    DET->>DB: store window + detection
    DET->>UI: push window + prediction (WebSocket)
    alt attack confirmed
        DET->>ALR: attack window, streak, confidence
        ALR->>ALR: severity + precautions + detection delay
        ALR->>DB: store alert
        ALR->>UI: push alert (WebSocket)
    end
```

Detection delay is measured from the recorded attack start (scenario start in simulation, first attack window in live/replay) to the confirmed alert timestamp.

## Database schema

SQLAlchemy models run unchanged on SQLite (default) and MySQL. `schema.sql` mirrors this schema for MySQL Workbench.

| Table | Purpose | Key columns |
|-------|---------|-------------|
| `users` | Accounts and roles | `id`, `username` (unique), `password_hash`, `role` (`admin`/`viewer`), `must_change_password`, `created_at` |
| `traffic_windows` | One row per analysed window | `id`, `timestamp`, the 10 feature columns, `source` (simulation/live/replay), `scenario` |
| `detections` | One row per classification | `id`, `window_id` (FK), `predicted_class`, `confidence`, `severity`, `streak`, `detection_delay_seconds`, `top_features` (JSON) |
| `alerts` | Operator-facing incidents | `id`, `detection_id` (FK), `attack_type`, `severity`, `status` (`New`/`Acknowledged`/`Resolved`), `confidence`, `packets_per_sec`, `top_src_ips` (JSON), `precautions` (JSON), `created_at`, `acknowledged_by`, `resolved_at` |
| `models` | Training run records | `id`, `algorithm`, `accuracy`, `precision`, `recall`, `f1`, `false_positive_rate`, `inference_latency_ms`, `is_selected`, `metrics_json`, `trained_at` |
| `audit_log` | Security-relevant actions | `id`, `user_id` (FK), `action`, `details`, `created_at` |

## ML pipeline design

- **Data:** `ml/generate_dataset.py` builds a synthetic window dataset with noise, overlapping distributions, class imbalance, and hard negatives (flash crowds, noisy normal traffic). `ml/prepare_cic_dataset.py` converts CICDDoS2019/CICIDS2017 CSVs dropped into `data/raw/` into the same feature format.
- **Training:** `ml/train.py` cleans duplicates and non-finite values, encodes labels, scales features, handles imbalance, uses a stratified split and 5-fold cross-validation with hyperparameter search for Random Forest, Decision Tree, and Logistic Regression.
- **Evaluation:** accuracy, precision, recall, F1, false-positive rate, confusion matrix, per-class report, feature importances, and per-window inference latency are computed from real predictions and saved to JSON, PNG exports, and the `models` table.
- **Selection:** the deployed model is chosen for high recall, low false-positive rate, and fast inference. If no model artifact exists at startup, the application trains one automatically.
- **Explainability:** alerts surface top contributing features from model importances and deviation from the rolling normal baseline.

## Security design

- Passwords are hashed with bcrypt via passlib; plain-text passwords are never stored or logged.
- JWT access tokens authenticate API and WebSocket access; role checks restrict scenario control, settings, retraining, and user management to admins.
- Seeded default accounts (`admin`, `viewer`) carry a must-change-password flag and a visible UI notice.
- The login route is rate-limited; inputs are validated with Pydantic schemas (for example window seconds must be 1–5); database access uses parameterized SQLAlchemy queries.
- Secrets live in `.env`, never in code; `.env.example` documents variables without real values.
- CORS is configured explicitly; errors return structured responses without internal details.
- Defensive boundary: the simulator fabricates feature windows only, live capture is passive sniffing with graceful fallback when Npcap or privileges are unavailable, and mitigation is advisory. Optional email/webhook alert hooks are off by default.

## Deployment notes

- **Local/demo:** unzip, run `run.bat` (Windows) or `run.sh` (Linux/macOS), open <http://localhost:8000>. The scripts create a venv, install pinned requirements, train if needed, seed the database, and start Uvicorn. VS Code F5 uses `.vscode/launch.json`.
- **Database:** SQLite file by default; set `DB_BACKEND=mysql` plus credentials in `.env` and apply `schema.sql` for MySQL.
- **Live capture:** requires Npcap on Windows and administrator privileges; the interface is selectable in `.env` and the dashboard. Missing capture support falls back to simulation with a UI notice.
- **Frontend:** static HTML/CSS/vanilla JS served by FastAPI; Chart.js, GSAP, ScrollTrigger, and Lenis load from pinned CDN versions with graceful fallback if a CDN is unreachable. No npm build step.
- **Hardening for shared use:** change default passwords, set a long random `JWT_SECRET`, place the app behind HTTPS, and restrict network exposure. THREAT-PULSE is a decision-support prototype; validate it on your own network before production use.
