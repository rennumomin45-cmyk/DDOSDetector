# THREAT-PULSE — Test Plan

AI-Based Real-Time Network Traffic Analysis and DoS/DDoS Attack Detection System. 5th-semester mini project, Dept. of CSE (AI & ML), Jain College of Engineering and Research, Belagavi.

## Test strategy

Testing is layered so that each layer proves a different kind of correctness:

1. **Contract tests** pin the shared feature columns and class list that the simulator, capture service, detector, ML pipeline, and UI all depend on. A silent contract change fails fast.
2. **Policy tests** verify the detection rules that carry the product's safety claims: consecutive-window confirmation, severity escalation, streak reset, and per-attack precautions.
3. **API tests** exercise the HTTP surface end to end through FastAPI's TestClient against a throwaway SQLite database: authentication, authorization, validation, response shapes, and exports.
4. **ML verification** is empirical rather than unit-tested: `ml/train.py` reports real metrics from held-out data, and the UI displays only those measured values.
5. **Manual demo testing** walks the exact story presented in the viva, including the flash-crowd false-positive check.

The automated suite runs without a trained model, without network access, and without administrator rights. `tests/conftest.py` points the app at a temporary SQLite file, disables the background traffic engine, and sets a test JWT secret before importing the application, so tests are fast and deterministic. API tests assert response shape and status codes, never exact metric values, so they pass both before training (metrics reported as unavailable) and after a real training run.

Run the suite with:

```bash
python -m pytest tests/ -v
```

## Automated test cases

| ID | Test | File | What it proves |
|----|------|------|----------------|
| F1 | `test_feature_columns_exact_and_ordered` | `tests/test_features.py` | The 10 numeric feature columns match the contract exactly, in order |
| F2 | `test_feature_columns_are_ten_unique_names` | `tests/test_features.py` | Feature names are unique, non-empty strings |
| F3 | `test_classes_exact` | `tests/test_features.py` | The 6 classes match the contract exactly |
| F4 | `test_classes_include_four_attacks_and_flash_crowd` | `tests/test_features.py` | All 4 flood classes plus Normal and Legitimate Spike exist |
| F5 | `test_protocol_distribution_is_grouped_feature_set` | `tests/test_features.py` | TCP/UDP/ICMP/HTTP shares are part of the feature set |
| F6 | `test_feature_vector_length_and_order` | `tests/test_features.py` | A window dict converts to a correctly ordered vector |
| F7 | `test_feature_vector_distinguishes_syn_flood` | `tests/test_features.py` | Flood windows differ from normal windows on SYN ratio and pps |
| F8 | `test_protocol_shares_sum_to_one` | `tests/test_features.py` | Protocol shares form a valid distribution |
| F9 | `test_window_fixtures_cover_every_feature` | `tests/test_features.py` | Test windows provide every feature as a number |
| D1 | `test_first_attack_window_is_medium` | `tests/test_detector.py` | First confirmed attack window is MEDIUM, not HIGH |
| D2 | `test_streak_reaching_n_is_high` | `tests/test_detector.py` | Streak reaching N escalates to HIGH |
| D3 | `test_streak_beyond_n_stays_high` | `tests/test_detector.py` | Longer streaks remain HIGH |
| D4 | `test_low_confidence_attack_is_low` | `tests/test_detector.py` | Attack confidence below 0.6 is LOW |
| D5 | `test_streak_below_n_is_medium` | `tests/test_detector.py` | Partial streaks stay MEDIUM |
| D6 | `test_confidence_boundary_counts_as_confirmed` | `tests/test_detector.py` | Confidence exactly 0.6 counts as confirmed |
| D7 | `test_detector_streak_escalates_to_high` | `tests/test_detector.py` | Scripted attack windows escalate MEDIUM → HIGH at N |
| D8 | `test_detector_normal_prediction_resets_streak` | `tests/test_detector.py` | A Normal prediction resets the streak to zero |
| D9 | `test_detector_low_confidence_attack_is_low` | `tests/test_detector.py` | Detector reports LOW for low-confidence attacks |
| D10 | `test_detector_result_shape` | `tests/test_detector.py` | Detector output carries class, confidence, severity, streak |
| A1 | `test_every_attack_has_precautions` | `tests/test_alerts.py` | Each of the 4 attack types has substantive precautions |
| A2 | `test_syn_flood_precautions_mention_syn_cookies` | `tests/test_alerts.py` | SYN advice includes SYN cookies |
| A3 | `test_syn_flood_precautions_mention_rate_limit_or_backlog` | `tests/test_alerts.py` | SYN advice includes rate limiting or backlog tuning |
| A4 | `test_udp_flood_precautions_mention_filtering_or_rate_limit` | `tests/test_alerts.py` | UDP advice includes filtering or rate limiting |
| A5 | `test_icmp_flood_precautions_mention_echo_or_rate_limit` | `tests/test_alerts.py` | ICMP advice addresses echo traffic or rate limits |
| A6 | `test_http_flood_precautions_mention_waf_or_rate_limit` | `tests/test_alerts.py` | HTTP advice includes WAF, rate limiting, or challenges |
| A7 | `test_benign_classes_are_not_treated_as_attacks` | `tests/test_alerts.py` | Normal and Legitimate Spike get no attack mitigation advice |
| A8 | `test_unknown_attack_type_does_not_crash` | `tests/test_alerts.py` | Unknown attack types are handled safely |
| API1 | `test_health_ok` | `tests/test_api.py` | `/health` returns status, model_loaded, and mode |
| API2 | `test_status_ok` | `tests/test_api.py` | `/api/status` returns a status object |
| API3 | `test_login_admin_success` | `tests/test_api.py` | Seeded admin can sign in and receives a token |
| API4 | `test_login_viewer_success` | `tests/test_api.py` | Seeded viewer can sign in with viewer role |
| API5 | `test_login_wrong_password_rejected` | `tests/test_api.py` | Wrong password returns 401 |
| API6 | `test_login_unknown_user_rejected` | `tests/test_api.py` | Unknown user returns 401 |
| API7 | `test_me_without_token_is_401` | `tests/test_api.py` | Unauthenticated identity request returns 401 |
| API8 | `test_me_with_token_returns_identity` | `tests/test_api.py` | Valid token returns the signed-in identity |
| API9 | `test_me_with_bad_token_is_401` | `tests/test_api.py` | Invalid token returns 401 |
| API10 | `test_windows_list_shape` | `tests/test_api.py` | Windows endpoint returns a list |
| API11 | `test_detections_list_shape` | `tests/test_api.py` | Detections endpoint returns a list |
| API12 | `test_alerts_list_shape` | `tests/test_api.py` | Alerts endpoint returns a list |
| API13 | `test_ack_nonexistent_alert_is_404` | `tests/test_api.py` | Acknowledging a missing alert returns 404 |
| API14 | `test_metrics_shape` | `tests/test_api.py` | Metrics endpoint reports availability honestly |
| API15 | `test_admin_can_start_scenario` | `tests/test_api.py` | Admin scenario control succeeds |
| API16 | `test_viewer_cannot_start_scenario` | `tests/test_api.py` | Viewer scenario control returns 403 |
| API17 | `test_scenario_without_token_is_401` | `tests/test_api.py` | Unauthenticated scenario control returns 401 |
| API18 | `test_settings_rejects_window_seconds_out_of_range` | `tests/test_api.py` | Window seconds above 5 returns 422 |
| API19 | `test_settings_rejects_zero_window_seconds` | `tests/test_api.py` | Window seconds of 0 returns 422 |
| API20 | `test_settings_accepts_valid_window_seconds` | `tests/test_api.py` | Valid window seconds are accepted |
| API21 | `test_viewer_cannot_change_settings` | `tests/test_api.py` | Viewer settings change returns 403 |
| API22 | `test_export_alerts_csv` | `tests/test_api.py` | Alerts CSV export returns CSV content |

## ML verification procedure

1. Run `python ml/generate_dataset.py` and confirm the dataset summary reports the expected classes and class imbalance.
2. Run `python ml/train.py` and confirm it prints real accuracy, precision, recall, F1, false-positive rate, per-class report, and inference latency for Random Forest, Decision Tree, and Logistic Regression.
3. Confirm the confusion-matrix and feature-importance PNGs and the metrics JSON are written, and that the selected model is recorded in the `models` table.
4. Start the app and confirm the ML Model Evaluation page shows the same values as the training output, and that `/api/model/metrics` reports them as available.
5. Delete the saved model, restart the app, and confirm it retrains automatically instead of failing.

## Manual demo test script

Perform on a clean checkout using `run.bat` (Windows) or `run.sh` (Linux/macOS):

1. **Startup:** the browser opens at <http://localhost:8000>; the landing page loads, scrolls smoothly, and the Launch Console button reaches the login page.
2. **Login:** sign in as `admin` / `Admin@123`; the change-password notice is visible; the dashboard opens on Overview with NORMAL status.
3. **Demo Mode:** press Demo Mode and observe the 90-second story: normal baseline, SYN flood HIGH alert with mitigation advice, recovery, UDP flood alert, and a flash crowd that raises no attack alert.
4. **Manual scenarios:** in Lab Controller, start Normal, then trigger each of SYN, UDP, ICMP, and HTTP in turn. For each, confirm the attack tile activates, the confirmation timeline fills, a HIGH alert appears, and precautions match the attack type.
5. **Flash crowd:** trigger Legit Spike and confirm no HIGH attack alert is raised.
6. **Alert workflow:** open an alert, acknowledge it, resolve it, and confirm the status changes persist after a page refresh.
7. **Analysis pages:** confirm Traffic Analysis shows protocol breakdown and top ports, and Attack History filters and exports CSV and PDF.
8. **Model page:** confirm the comparison table, confusion matrix, and feature importances reflect the training run; trigger Retrain as admin and observe progress reporting.
9. **Roles:** sign in as `viewer` / `Viewer@123`; confirm monitoring works and scenario/settings controls are denied.
10. **Live fallback:** switch to Live mode without Npcap or privileges; confirm the UI shows the fallback notice and simulation continues instead of an error page.
11. **Responsive check:** resize to a mobile width and confirm navigation, charts, and tables remain usable; toggle light/dark theme and confirm no console errors.

## Acceptance criteria

- The pytest suite passes in full (`python -m pytest tests/ -v`) on a clean environment with only `requirements.txt` installed.
- `run.bat` on a clean Windows machine with Python 3.10+ reaches a working dashboard at <http://localhost:8000> with no manual fixes.
- Training produces real, reproducible metrics; no metric shown in the UI is hard-coded.
- Each of the 4 flood scenarios produces a HIGH alert after consecutive-window confirmation, and the Legitimate Spike scenario produces no attack alert.
- Detection delay is displayed and consistent with window length and confirmation count.
- Viewer accounts cannot control scenarios or change settings; unauthenticated requests to protected endpoints return 401.
- Alerts can be acknowledged and resolved, and history exports to CSV and PDF.
- Live mode without capture support falls back to simulation with a clear notice; the application never crashes on mode switch.
- The landing page and dashboard render without console errors, remain usable on mobile widths, and degrade gracefully if a CDN asset fails to load.
