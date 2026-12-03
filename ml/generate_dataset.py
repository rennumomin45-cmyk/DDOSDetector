"""Generate a statistically realistic synthetic window-level dataset.

The real CICDDoS2019 / CICIDS2017 datasets are not bundled (they are large
and separately licensed), so this script builds tens of thousands of
labelled traffic windows with overlapping, noisy distributions, class
imbalance, and hard negatives (flash crowds and noisy normal traffic).
Metrics trained on this data measure performance on synthetic windows only;
see ml/prepare_cic_dataset.py to train on real CIC data instead.
"""
from __future__ import annotations

from pathlib import Path

import numpy as np
import pandas as pd

from app.core.config import DATASET_PATH
from app.services.features import CLASSES, FEATURE_COLUMNS

SEED = 42

# Imbalanced class counts (total 30,000 windows).
COUNTS = {
    "Normal": 12000,
    "SYN Flood": 4200,
    "UDP Flood": 3600,
    "ICMP Flood": 3000,
    "HTTP Flood": 3600,
    "Legitimate Spike": 3600,
}


def _shares(rng: np.random.Generator, n: int, tcp: float, udp: float, icmp: float,
            http_frac_of_tcp: float) -> tuple[np.ndarray, np.ndarray, np.ndarray, np.ndarray]:
    raw = np.column_stack([
        rng.normal(tcp, 0.11, n),
        rng.normal(udp, 0.09, n),
        rng.normal(icmp, 0.06, n),
    ])
    raw = np.clip(raw, 0.001, None)
    raw = raw / raw.sum(axis=1, keepdims=True)
    http = np.clip(raw[:, 0] * rng.normal(http_frac_of_tcp, 0.18, n), 0.0, 1.0)
    return raw[:, 0], raw[:, 1], raw[:, 2], http


def _make_class(rng: np.random.Generator, label: str, n: int) -> pd.DataFrame:
    if label == "Normal":
        noisy = rng.random(n) < 0.3  # hard negatives: noisy normal traffic
        pps = rng.lognormal(mean=np.log(140), sigma=0.55, size=n)
        pps = np.where(noisy, pps * rng.uniform(2.0, 6.0, n), pps)
        avg = np.clip(rng.normal(720, 150, n), 120, 1500)
        syn = np.clip(rng.normal(0.05, 0.03, n), 0, 0.35)
        tcp, udp, icmp, http = _shares(rng, n, 0.70, 0.22, 0.08, 0.5)
        src = np.clip(rng.normal(24, 10, n) * np.where(noisy, 2.0, 1.0), 2, 300)
        ports = np.clip(rng.normal(16, 6, n), 3, 80)
    elif label == "Legitimate Spike":
        pps = rng.lognormal(mean=np.log(2000), sigma=0.55, size=n)
        avg = np.clip(rng.normal(900, 160, n), 300, 1500)
        syn = np.clip(rng.normal(0.05, 0.025, n), 0, 0.25)
        tcp, udp, icmp, http = _shares(rng, n, 0.78, 0.16, 0.06, 0.75)
        src = np.clip(rng.normal(330, 90, n), 60, 900)
        ports = np.clip(rng.normal(22, 7, n), 5, 90)
    elif label == "SYN Flood":
        pps = rng.lognormal(mean=np.log(3300), sigma=0.55, size=n)
        avg = np.clip(rng.normal(66, 14, n), 40, 160)
        syn = np.clip(rng.normal(0.9, 0.07, n), 0.45, 1.0)
        tcp, udp, icmp, http = _shares(rng, n, 0.94, 0.04, 0.02, 0.03)
        src = np.clip(rng.normal(420, 140, n), 20, 1500)
        ports = rng.integers(1, 4, n).astype(float)
    elif label == "UDP Flood":
        pps = rng.lognormal(mean=np.log(2600), sigma=0.55, size=n)
        avg = np.clip(rng.normal(410, 110, n), 90, 900)
        syn = np.clip(rng.normal(0.02, 0.02, n), 0, 0.2)
        tcp, udp, icmp, http = _shares(rng, n, 0.07, 0.89, 0.04, 0.05)
        src = np.clip(rng.normal(180, 70, n), 5, 800)
        ports = rng.integers(1, 5, n).astype(float)
    elif label == "ICMP Flood":
        pps = rng.lognormal(mean=np.log(2100), sigma=0.55, size=n)
        avg = np.clip(rng.normal(110, 30, n), 56, 300)
        syn = np.clip(rng.normal(0.015, 0.015, n), 0, 0.15)
        tcp, udp, icmp, http = _shares(rng, n, 0.06, 0.04, 0.90, 0.03)
        src = np.clip(rng.normal(120, 50, n), 3, 600)
        ports = rng.integers(1, 3, n).astype(float)
    elif label == "HTTP Flood":
        pps = rng.lognormal(mean=np.log(1800), sigma=0.55, size=n)
        avg = np.clip(rng.normal(800, 170, n), 250, 1500)
        syn = np.clip(rng.normal(0.06, 0.03, n), 0, 0.3)
        tcp, udp, icmp, http = _shares(rng, n, 0.90, 0.06, 0.04, 0.9)
        src = np.clip(rng.normal(90, 40, n), 3, 500)
        ports = rng.integers(1, 3, n).astype(float)
    else:
        raise ValueError(f"Unknown label: {label}")

    frame = pd.DataFrame({
        "packets_per_sec": pps,
        "bytes_per_sec": pps * avg * rng.normal(1.0, 0.05, n),
        "avg_packet_size": avg,
        "syn_ratio": syn,
        "tcp_share": tcp,
        "udp_share": udp,
        "icmp_share": icmp,
        "http_share": http,
        "unique_src_ips": np.round(src),
        "unique_dst_ports": np.round(ports),
        "label": label,
    })

    # Transition windows: real attacks ramp up and low-rate attacks sit close
    # to normal traffic, so blend a slice of attack windows toward a normal
    # profile. This makes class boundaries genuinely overlap instead of
    # being trivially separable.
    if label in ("SYN Flood", "UDP Flood", "ICMP Flood", "HTTP Flood"):
        mask = rng.random(n) < 0.20
        if mask.any():
            alpha = rng.uniform(0.35, 0.75, n)
            normal_pps = rng.lognormal(mean=np.log(140), sigma=0.5, size=n)
            normal_avg = np.clip(rng.normal(720, 180, n), 120, 1500)
            n_tcp, n_udp, n_icmp, n_http = _shares(rng, n, 0.70, 0.22, 0.08, 0.5)
            normal_profile = {
                "packets_per_sec": normal_pps,
                "bytes_per_sec": normal_pps * normal_avg,
                "avg_packet_size": normal_avg,
                "syn_ratio": np.clip(rng.normal(0.05, 0.04, n), 0, 0.4),
                "tcp_share": n_tcp,
                "udp_share": n_udp,
                "icmp_share": n_icmp,
                "http_share": n_http,
                "unique_src_ips": np.round(np.clip(rng.normal(24, 12, n), 2, 300)),
                "unique_dst_ports": np.round(np.clip(rng.normal(16, 7, n), 3, 80)),
            }
            for col in FEATURE_COLUMNS:
                frame.loc[mask, col] = (
                    frame.loc[mask, col] * (1.0 - alpha[mask])
                    + normal_profile[col][mask] * alpha[mask]
                )
    elif label == "Legitimate Spike":
        # Some flash crowds look close to an HTTP flood (few heavy sources).
        mask = rng.random(n) < 0.15
        if mask.any():
            frame.loc[mask, "unique_src_ips"] = np.round(
                np.clip(rng.normal(110, 45, int(mask.sum())), 5, 400)
            )
            frame.loc[mask, "http_share"] = np.clip(
                rng.normal(0.78, 0.12, int(mask.sum())), 0.2, 1.0
            )
    return frame


def generate(output_path: Path | None = None) -> Path:
    rng = np.random.default_rng(SEED)
    frames = [_make_class(rng, label, COUNTS[label]) for label in CLASSES]
    dataset = pd.concat(frames, ignore_index=True).sample(frac=1.0, random_state=SEED)
    dataset = dataset[FEATURE_COLUMNS + ["label"]]
    path = output_path or DATASET_PATH
    path.parent.mkdir(parents=True, exist_ok=True)
    dataset.to_csv(path, index=False)
    return path


def main() -> None:
    path = generate()
    print(f"Wrote synthetic dataset to {path}")
    print("Note: synthetic windows approximate real traffic; validate on real captures before any production use.")


if __name__ == "__main__":
    main()
