"""Convert real CICDDoS2019 / CICIDS2017 CSVs into THREAT-PULSE windows.

Drop the original CIC CSV files into data/raw/ and run:
    python -m ml.prepare_cic_dataset

How conversion works:
- CIC files are flow-level records. When a Timestamp column exists, flows
  are grouped into fixed 3-second windows and aggregated into the same ten
  numeric features the synthetic generator produces (packets/sec, bytes/sec,
  mean packet size, SYN ratio, protocol shares, unique source IPs and
  destination ports). A window takes the majority label of its flows.
- When no Timestamp column exists, each flow row is approximated as one
  window from its own duration and packet/byte totals. This is a rough
  approximation and is documented as such.
- Labels are mapped: BENIGN -> Normal; SYN/Syn -> SYN Flood; UDP -> UDP
  Flood; ICMP -> ICMP Flood; HTTP/WebDDoS -> HTTP Flood. Other attack
  labels (e.g. MSSQL, LDAP, NTP amplification) are mapped to UDP Flood
  when the label mentions UDP/amplification, otherwise skipped and counted.

Output: data/dataset.csv (same format as the synthetic dataset), after which
`python -m ml.train` trains on the real data. Back up the synthetic
data/dataset.csv first if you want to keep it.
"""
from __future__ import annotations

from pathlib import Path

import numpy as np
import pandas as pd

from app.core.config import BASE_DIR, DATASET_PATH
from app.services.features import FEATURE_COLUMNS

RAW_DIR = BASE_DIR / "data" / "raw"
WINDOW_SECONDS = 3.0


def _col(frame: pd.DataFrame, *candidates: str) -> str | None:
    lowered = {str(c).strip().lower(): c for c in frame.columns}
    for candidate in candidates:
        if candidate.lower() in lowered:
            return lowered[candidate.lower()]
    return None


def _map_label(raw: object) -> str | None:
    text = str(raw).strip().lower()
    if "benign" in text or text == "normal":
        return "Normal"
    if "syn" in text:
        return "SYN Flood"
    if "icmp" in text:
        return "ICMP Flood"
    if "http" in text or "webddos" in text or "web ddos" in text:
        return "HTTP Flood"
    if "udp" in text or "amplification" in text or "mssql" in text or "ldap" in text or "ntp" in text:
        return "UDP Flood"
    return None


def _window_from_flows(flows: pd.DataFrame, cols: dict) -> dict | None:
    total_packets = float(flows[cols["packets"]].sum()) if cols.get("packets") else float(len(flows))
    if total_packets <= 0:
        return None
    total_bytes = float(flows[cols["bytes"]].sum()) if cols.get("bytes") else total_packets * 500.0
    syn = float(flows[cols["syn"]].sum()) if cols.get("syn") else 0.0
    protocol = flows[cols["protocol"]].astype(str).str.lower() if cols.get("protocol") else pd.Series([""] * len(flows))
    tcp = float((protocol.isin(["6", "tcp"])).mean())
    udp = float((protocol.isin(["17", "udp"])).mean())
    icmp = float((protocol.isin(["1", "icmp"])).mean())
    if cols.get("dst_port"):
        ports = pd.to_numeric(flows[cols["dst_port"]], errors="coerce")
        http = float(ports.isin([80, 443, 8080]).mean())
        unique_ports = int(ports.nunique())
    else:
        http, unique_ports = 0.0, 1
    unique_src = int(flows[cols["src_ip"]].nunique()) if cols.get("src_ip") else 1
    labels = flows["_mapped_label"].dropna()
    if labels.empty:
        return None
    return {
        "packets_per_sec": total_packets / WINDOW_SECONDS,
        "bytes_per_sec": total_bytes / WINDOW_SECONDS,
        "avg_packet_size": total_bytes / total_packets,
        "syn_ratio": min(syn / total_packets, 1.0),
        "tcp_share": tcp,
        "udp_share": udp,
        "icmp_share": icmp,
        "http_share": http,
        "unique_src_ips": unique_src,
        "unique_dst_ports": unique_ports,
        "label": labels.mode().iloc[0],
    }


def convert_file(path: Path) -> list[dict]:
    frame = pd.read_csv(path, low_memory=False)
    frame.columns = [str(c).strip() for c in frame.columns]
    label_col = _col(frame, "Label")
    if label_col is None:
        print(f"Skipping {path.name}: no Label column")
        return []
    frame["_mapped_label"] = frame[label_col].map(_map_label)
    skipped = int(frame["_mapped_label"].isna().sum())
    frame = frame.dropna(subset=["_mapped_label"])
    if skipped:
        print(f"{path.name}: skipped {skipped} rows with unmapped labels")

    cols = {
        "packets": _col(frame, "Total Fwd Packets", "Total Packets", "Tot Fwd Pkts"),
        "bytes": _col(frame, "Total Length of Fwd Packets", "Total Bytes", "TotLen Fwd Pkts"),
        "syn": _col(frame, "SYN Flag Count", "Syn Flag Cnt"),
        "protocol": _col(frame, "Protocol"),
        "src_ip": _col(frame, "Source IP", "Src IP"),
        "dst_port": _col(frame, "Destination Port", "Dst Port"),
        "timestamp": _col(frame, "Timestamp"),
        "duration": _col(frame, "Flow Duration"),
    }
    for key in ("packets", "bytes", "syn"):
        if cols.get(key):
            frame[cols[key]] = pd.to_numeric(frame[cols[key]], errors="coerce").fillna(0)

    windows: list[dict] = []
    if cols.get("timestamp"):
        stamps = pd.to_datetime(frame[cols["timestamp"]], errors="coerce")
        frame = frame[stamps.notna()].copy()
        frame["_window"] = (stamps[stamps.notna()].astype("int64") // int(WINDOW_SECONDS * 1e9))
        for _, group in frame.groupby("_window"):
            window = _window_from_flows(group, cols)
            if window:
                windows.append(window)
    else:
        print(f"{path.name}: no Timestamp column; using row-wise approximation")
        for _, row in frame.iterrows():
            duration_s = max(float(row[cols["duration"]]) / 1e6, 0.001) if cols.get("duration") else WINDOW_SECONDS
            packets = float(row[cols["packets"]]) if cols.get("packets") else 1.0
            total_bytes = float(row[cols["bytes"]]) if cols.get("bytes") else packets * 500.0
            proto = str(row[cols["protocol"]]).lower() if cols.get("protocol") else ""
            port = float(row[cols["dst_port"]]) if cols.get("dst_port") and pd.notna(row[cols["dst_port"]]) else 0
            windows.append({
                "packets_per_sec": packets / duration_s,
                "bytes_per_sec": total_bytes / duration_s,
                "avg_packet_size": total_bytes / max(packets, 1.0),
                "syn_ratio": min(float(row[cols["syn"]]) / max(packets, 1.0), 1.0) if cols.get("syn") else 0.0,
                "tcp_share": 1.0 if proto in ("6", "tcp") else 0.0,
                "udp_share": 1.0 if proto in ("17", "udp") else 0.0,
                "icmp_share": 1.0 if proto in ("1", "icmp") else 0.0,
                "http_share": 1.0 if port in (80, 443, 8080) else 0.0,
                "unique_src_ips": 1,
                "unique_dst_ports": 1,
                "label": row["_mapped_label"],
            })
    return windows


def main() -> None:
    files = sorted(RAW_DIR.glob("*.csv"))
    if not files:
        print(f"No CSV files found in {RAW_DIR}. Drop CICDDoS2019/CICIDS2017 CSVs there first.")
        return
    all_windows: list[dict] = []
    for path in files:
        windows = convert_file(path)
        print(f"{path.name}: {len(windows)} windows")
        all_windows.extend(windows)
    if not all_windows:
        print("No windows produced; check the input files.")
        return
    dataset = pd.DataFrame(all_windows)[FEATURE_COLUMNS + ["label"]]
    dataset = dataset.replace([np.inf, -np.inf], np.nan).dropna()
    DATASET_PATH.parent.mkdir(parents=True, exist_ok=True)
    dataset.to_csv(DATASET_PATH, index=False)
    print(f"Wrote {len(dataset)} real-data windows to {DATASET_PATH}")
    print("Now run: python -m ml.train")


if __name__ == "__main__":
    main()
