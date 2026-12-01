# minimon

Small Python network monitor that turns packet and flow data into explainable
per-host anomaly events.

[![CI](https://img.shields.io/badge/CI-GitHub_Actions-2088FF?logo=githubactions&logoColor=white)](.github/workflows/ci.yml)
[![Python 3.11+](https://img.shields.io/badge/Python-3.11%2B-3776AB?logo=python&logoColor=white)](pyproject.toml)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)

## Why I built this

I wanted a compact way to explore the full path from packet capture to
aggregation, anomaly detection, and response. Minimon keeps those stages
separate so they can be replayed, tested, and compared without needing a live
network for development.

## Features

- Read pcap files or capture live traffic; ingest NetFlow v5 and sFlow v5.
- Aggregate monitored destinations into one-second packet, bandwidth, flow,
  SYN, source-IP, packet-size, and protocol metrics.
- Detect sustained threshold breaches and classify common flood patterns.
- Optionally train an IsolationForest on a benign pcap and score live windows.
- Log, invoke a script, send a webhook, or opt in to temporary nftables drops.
- Export top-host and attack metrics to Prometheus; includes a Grafana dashboard.
- Analyze emails, SMS, and messages for phishing, scam, and social-engineering
  indicators with the Message Threat Analyzer (offline, rule-based; no API keys).

## Architecture

```mermaid
flowchart LR
    config[config.yaml] --> cli[CLI]

    subgraph Inputs
        pcap[Pcap replay]
        live[Live interface]
        netflow[NetFlow v5]
        sflow[sFlow v5]
    end

    pcap --> records[Packet records]
    live --> records
    netflow --> records
    sflow --> records
    records --> aggregate[One-second host aggregation]
    aggregate --> threshold[Threshold detector]
    aggregate --> isolation[Optional IsolationForest]
    baseline[Benign baseline pcap] --> isolation
    threshold --> dispatch[Event dispatch and deduplication]
    isolation --> dispatch
    dispatch --> actions[Actions]
    dispatch --> metrics[Prometheus]
    metrics --> grafana[Grafana dashboard]
    cli --> pcap
    cli --> live
    cli --> netflow
    cli --> sflow
    cli --> aggregate
```

## Quickstart

With Python 3.11+ installed, the synthetic capture and replay take under two
minutes once dependencies are available. First-time package downloads depend
on network speed; offline replay needs no capture privileges.

```console
python -m pip install -e .
# Windows PowerShell
python scripts\generate_pcap.py --output demo.pcap --syn-count 4000
# macOS/Linux
python scripts/generate_pcap.py --output demo.pcap --syn-count 4000
```

Save this as `demo.yaml`:

```yaml
interface: demo
source: pcap
monitored_networks:
  - 203.0.113.0/24
thresholds:
  packets_per_second_per_host: 100
  megabits_per_second_per_host: 1000
  flows_per_second_per_host: 10000
ban_duration_seconds: 30
actions:
  - name: log
    settings:
      level: warning
```

Replay the generated capture:

```console
python -m minimon.cli run --config demo.yaml --pcap demo.pcap
```

The generator writes packets to disk; it does not transmit traffic. A confirmed
event is printed to the console and appears as a structured log record:

```text
WARNING:minimon.actions:{"action":"log","dry_run":true,"event":{"ip":"203.0.113.10","rates":{"flows_per_second":1001.0,"megabits_per_second":0.432432,"packets_per_second":1001.0,"protocol_counts":{"TCP":1001},"syn_count":1001},"timestamp":1700000003,"type":"syn_flood"}}
```

Start the web dashboard with the same configuration:

```console
minimon serve --config demo.yaml --pcap demo.pcap
```

Open `http://127.0.0.1:8000`. The dashboard streams one-second host snapshots
and detector events over Server-Sent Events. The server binds to localhost by
default; it has no authentication, so only bind it to a trusted interface.
Use `--pcap demo.pcap` to stream a file, or `--netflow-port` / `--sflow-port`
to select a flow collector.

## Configuration reference

| Setting | Meaning |
| --- | --- |
| `interface` | Live-capture interface; required but unused for pcap replay. |
| `source` | `live` (default), `pcap`, or `netflow`. Use `--sflow-port` for sFlow. |
| `monitored_networks` | Destination CIDRs included in aggregation. |
| `thresholds` | Per-host packet, Mbps, and flow limits; optional `consecutive_breaches` confirmation count (default: `3`). |
| `thresholds.consecutive_breaches` | Number of consecutive one-second threshold breaches required before confirming an attack; defaults to `3`. |
| `thresholds.syn_ratio_threshold_per_host` | Optional per-host SYN share limit in `[0, 1]`; unset by default. When set, a higher SYN-to-packet ratio counts as a breach. |
| `ban_duration_seconds` | Duration for temporary nftables blocks. |
| `actions` | Array of actions with `name`, optional `enabled`, and `settings`. |

Action settings include `log.level`, `script.script`, `webhook.url`, and
nftables `enforce`, `allowlist`, and `max_rules`.

Supported actions are `log`, `script`, `webhook`, and `nftables` (`firewall` is
an alias). Enforcement is disabled unless `enforce: true`; nftables settings
also support an IP/CIDR `allowlist` and `max_rules`. Collectors bind to
`127.0.0.1` by default; remote exporters require `--netflow-address` or
`--sflow-address` and suitable network filtering. `--netflow-port` and
`--sflow-port` select listener ports.

For ML training, install `python -m pip install -e ".[ml]"`, then pass
`--ml-baseline-pcap benign.pcap --ml-model model.joblib`. A saved model can be
loaded with `--ml-model` alone. See
[`notebooks/detector_comparison.ipynb`](notebooks/detector_comparison.ipynb)
for a synthetic precision/recall comparison.

## Message Threat Analyzer

The dashboard includes a **Message Threat Analyzer** (sidebar tab: "Message
Analyzer") that lets you paste email, SMS, WhatsApp, or any free-form text and
check it for phishing, scam, spam, and social-engineering indicators.

### Backend endpoint

`POST /api/analyze-message`

Request:

```json
{
  "message": "Your bank account is blocked. Click this link to verify your account."
}
```

Response:

```json
{
  "status": "HIGH RISK",
  "risk_score": 92,
  "category": "Phishing",
  "reasons": ["Urgent account warning", "Suspicious link", "Request for account verification"],
  "suspicious_keywords": ["blocked", "verify your account"],
  "urls": [],
  "recommendations": ["Do not click suspicious links", "Never share OTP or passwords"]
}
```

- Classification: `SAFE` (green), `SUSPICIOUS` (yellow), or `HIGH RISK` (red).
- Risk score: 0–100.
- Detection is entirely rule-based and offline; no links are visited, no
  attachments are opened, and no external APIs or API keys are required.
- Empty messages and inputs longer than 10,000 characters are rejected.

### Testing

Run the analyzer tests:

```console
pytest tests/test_message_detect.py tests/test_web.py -k analyze
```

## Testing

Run the built-in synthetic SYN-flood scenario without a pcap or configuration
file:

```console
minimon demo
```

It prints one-second traffic rates for normal traffic, a flood against one
host, and recovery, along with the detected attack and recovery events.

For a 30-second pcap replay instead, generate the offline capture and run it
with a configuration that monitors `203.0.113.0/24`:

```console
python scripts/generate_pcap.py --output synthetic_flood.pcap
minimon run --config demo.yaml --pcap synthetic_flood.pcap
```

The root `Makefile` provides `setup`, `test`, `lint`, `demo`, and `docker-up`.
The demo generates and replays a local synthetic SYN flood, then prints the
normal-traffic, detected attack, classified type, and recovery timeline:

```console
make setup
make demo
```

`make docker-up` starts the Minimon, Prometheus, and Grafana Compose stack.
GNU Make and Docker Compose are required for those targets.

Install the package and run the test suite from a fresh clone:

```console
python -m pip install -e .
pytest
```

For lint checks, install the development extra:

```console
python -m pip install -e ".[dev]"
ruff check .
ruff format --check .
```

CI runs these checks on Python 3.11 and 3.13:
[`.github/workflows/ci.yml`](.github/workflows/ci.yml).

## Benchmarks

Install the optional ML and plotting dependencies, then run both reproducible
benchmarks from the repository root:

```console
python -m pip install -e ".[ml,bench]"
python benchmarks/aggregation_throughput.py
python benchmarks/detector_comparison.py
```

The aggregation benchmark processes one million synthetic records and reports
packets/s plus retained and peak Python heap. The detector benchmark reports
episode-level precision, recall, and confirmed-event delay at 10%, 50%, 100%,
and 200% of the packet-rate threshold. Results and the comparison chart are
saved in [`docs/aggregation-benchmark.md`](docs/aggregation-benchmark.md),
[`docs/detector-comparison.md`](docs/detector-comparison.md), and
[`docs/detector-comparison.png`](docs/detector-comparison.png).

![Threshold and IsolationForest benchmark chart](docs/detector-comparison.png)

## Limitations and tradeoffs

- Synthetic pcap results are functional examples, not evidence of production
  accuracy. Tune thresholds and ML baselines with representative traffic.
- Capture and dispatch queues are bounded; overload drops the oldest queued
  packets to cap memory and favors recent traffic.
- NetFlow and sFlow use unauthenticated UDP. Keep the loopback default or use a
  trusted network and firewall when binding remotely.
- Loading joblib models can execute pickle payloads; load only trusted files.
- nftables enforcement is opt-in, Linux-specific, and requires `CAP_NET_ADMIN`.
- The active window tracks at most 10,000 hosts and 100,000 unique flows. New
  hosts are omitted at the host limit; packets for already tracked hosts still
  contribute packet/byte counts after the flow limit, but flow/source metrics
  may be incomplete. Capacity drops are logged.
- Live and NetFlow records more than 30 seconds ahead of the local clock are
  discarded to prevent exporter clock skew from advancing the detector far
  into the future.
- IP fragments are grouped by their fragment identifier and protocol; Minimon
  does not reassemble fragments, so non-initial fragments have no transport
  ports.
- Webhook destinations are trusted configuration. Redirect responses are not
  followed, but use only destinations controlled by the operator.

## Roadmap

- Consider approximate flow counting when a hard cardinality cap is reached.
- Add exporter source allowlists or authenticated collector transport.
- Compare detectors on labeled captures and publish reproducible performance
  benchmarks.

## License

This project is released under the [MIT License](LICENSE).
