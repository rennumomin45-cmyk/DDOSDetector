# Synthetic detector comparison

Run environment: Python 3.13.14, scikit-learn
1.9.1, Windows-11-10.0.26300-SP0. Seed: 2026; attack and
benign episodes per intensity: 40.

Deterministic synthetic evaluation using a benign-only IsolationForest baseline.
The threshold detector is configured for 1,000 packets/s, 100 Mbps, and 800
flows/s; both detectors confirm after two consecutive one-second windows.
Attacks are SYN floods at the specified fraction of the packet-rate threshold.
Threshold comparisons are strict (`>`), so exactly 100% of the packet-rate
threshold does not trigger a threshold breach. Precision is 0 when a detector
emits no positive attack predictions.
Each intensity is tested against an equal number of held-out synthetic benign
episodes. Precision and recall are episode-level; mean delay is reported only
for detected attack episodes, from the first attack window to the confirmed
event (seconds). This is a repeatable comparison fixture, not a production
accuracy claim.

| Intensity | Detector | Precision | Recall | Mean delay (s) | Detected attacks | False positives |
| ---: | --- | ---: | ---: | ---: | ---: | ---: |
| 10% | Threshold | 0.000 | 0.000 | n/a | 0 | 0 |
| 10% | IsolationForest | 0.976 | 1.000 | 1.00 | 40 | 1 |
| 50% | Threshold | 0.000 | 0.000 | n/a | 0 | 0 |
| 50% | IsolationForest | 0.976 | 1.000 | 1.00 | 40 | 1 |
| 100% | Threshold | 0.000 | 0.000 | n/a | 0 | 0 |
| 100% | IsolationForest | 0.976 | 1.000 | 1.00 | 40 | 1 |
| 200% | Threshold | 1.000 | 1.000 | 1.00 | 40 | 0 |
| 200% | IsolationForest | 0.976 | 1.000 | 1.00 | 40 | 1 |
