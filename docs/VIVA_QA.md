# THREAT-PULSE — Viva Questions and Answers

Prepared for the 5th-semester mini-project viva, Dept. of CSE (AI & ML), Jain College of Engineering and Research, Belagavi. Team: Aditya Karennavar, Shridhar Badiger, Shrihari Rodda, Mahammadrehan Momin. Guide: Prof. Megha P. Patil.

## 1. What problem does THREAT-PULSE solve?

Denial-of-service and distributed denial-of-service attacks flood a service with traffic until legitimate users cannot be served. Manual monitoring reacts too slowly, and simple volume thresholds raise false alarms during legitimate traffic surges. THREAT-PULSE classifies traffic windows with machine learning, confirms attacks over consecutive windows, and alerts an operator with evidence and recommended precautions within seconds.

## 2. Why did you choose Random Forest as the primary model?

Random Forest handles non-linear feature interactions well, is robust to noisy and overlapping features, needs little feature engineering, provides feature importances for explainability, and gives probability estimates for confidence. We did not assume it was best: the training pipeline compares Random Forest, Decision Tree, and Logistic Regression with cross-validation and selects the winner by high recall, low false-positive rate, and fast inference.

## 3. Why compare three models instead of using one?

A comparison proves the choice is evidence-based. Logistic Regression is a fast linear baseline, a single Decision Tree shows what one interpretable tree can do, and Random Forest shows the benefit of ensembling. The evaluation page displays the real measured metrics for all three from the actual training run.

## 4. Why window-based features instead of per-packet classification?

Floods are statistical phenomena: a single SYN packet is harmless, but 18,000 SYN packets per second from thousands of sources is an attack. Aggregating packets into 1–5 second windows captures rates, ratios, and diversity that individual packets cannot express, and it keeps inference cheap — one prediction per window instead of thousands per second.

## 5. Explain the 7 features.

Packets/sec and bytes/sec measure volume. Average packet size separates tiny flood packets from normal mixed traffic. SYN ratio exposes SYN floods, where almost every packet is a connection attempt. Protocol distribution (TCP, UDP, ICMP, HTTP shares) identifies which protocol is flooding. Unique source IPs captures the distributed nature of a DDoS. Unique destination ports shows whether traffic concentrates on one service or spreads normally.

## 6. Why include a "Legitimate Spike" class?

Flash crowds — a sale, a viral link, a class logging in at once — look like floods by volume alone. Training with high-volume benign examples teaches the model that volume plus normal protocol mix, packet sizes, and port diversity is not an attack. This directly attacks the false-positive problem, and the demo shows a flash crowd correctly not being flagged.

## 7. What is consecutive-window confirmation and why is it needed?

A single anomalous window can be noise, a routing hiccup, or a brief legitimate burst. Requiring an attack classification to persist over N consecutive windows (default 3) before a HIGH alert trades a few seconds of delay for a large reduction in false alarms. A single attack window still produces a MEDIUM alert, and a low-confidence attack window produces LOW, so nothing is silently ignored.

## 8. How is severity decided?

Severity combines the streak of consecutive attack windows and prediction confidence. Confidence below 0.6 yields LOW. An attack window with confidence at least 0.6 yields MEDIUM, and once the streak reaches N it escalates to HIGH. A Normal or Legitimate Spike prediction resets the streak to zero.

## 9. What is detection delay and how do you measure it?

Detection delay is the time from attack start to the confirmed alert. The simulator records when a scenario's attack begins, and the detector timestamps the confirmed alert; the difference is shown live and averaged on the overview page. With a 3-second window and N=3, the theoretical minimum delay is about 9 seconds plus inference time.

## 10. What is the false-positive rate and why does it matter more than accuracy here?

The false-positive rate is the fraction of benign windows incorrectly flagged as attacks. In a security operations setting, false alarms cause alert fatigue and operators start ignoring the system, so a model with slightly lower accuracy but a much lower false-positive rate can be operationally better. That is why model selection weights low FPR alongside high recall.

## 11. How do you read the confusion matrix?

Rows are actual classes and columns are predicted classes. Diagonal cells are correct predictions. Off-diagonal cells show exactly which classes are confused — for example, Legitimate Spike predicted as HTTP Flood would be the dangerous false-alarm pattern, while SYN Flood predicted as Normal would be a missed attack. The evaluation page renders the matrix from the real test-set predictions.

## 12. How did you handle class imbalance?

Real traffic is mostly normal, and flood classes are rarer, so the dataset is deliberately imbalanced. Training uses stratified train/test splits so every class keeps its proportion, class weighting (or equivalent resampling) so minority attack classes are not ignored, and per-class precision/recall reporting instead of accuracy alone, because accuracy can look high while a rare attack class is missed entirely.

## 13. Why scale features if Random Forest does not need scaling?

Scaling is required for Logistic Regression to behave well and keeps the pipeline uniform across all three models, so the comparison is fair. The scaler is fitted on training data only and reused at inference, which prevents data leakage.

## 14. Is your data real? What are the limits of synthetic data?

The bundled dataset is synthetic, generated with realistic distributions, noise, overlapping classes, and hard negatives. It validates the pipeline end to end, but metrics on synthetic data do not prove performance on a production network. The project therefore includes a converter for real CICDDoS2019/CICIDS2017 data, and the README states this limitation plainly. No metric in the UI is invented; all values come from the training run that produced the loaded model.

## 15. What is data drift and how would it affect this system?

Data drift is the gradual change of traffic patterns over time — new applications, new user behaviour, new attack variants. A model trained on yesterday's traffic slowly loses accuracy. Mitigations include periodic retraining on recent data, monitoring prediction confidence and class distributions, and re-validating after network changes.

## 16. What is the inference latency and why does it matter?

Inference latency is the time to classify one window, measured during training evaluation and reported per model. It must stay far below the window length (seconds) so detection keeps up with traffic in real time. All three candidate models classify a 10-feature vector in well under a millisecond to a few milliseconds, so latency is not the bottleneck; window length and confirmation count dominate detection delay.

## 17. Why not block attack traffic automatically?

Automatic blocking on a false positive would deny service to legitimate users — the system would become the DoS. THREAT-PULSE is decision support: it detects, explains, and recommends precautions such as SYN cookies or WAF rate limiting, and a human operator approves enforcement. This is the safe design for a prototype and for production advisory systems.

## 18. How does live capture work, and what is Scapy's role?

Scapy's AsyncSniffer passively captures packets on a chosen interface. The capture service aggregates packet headers into the same window features the simulator produces, so the detector is source-agnostic. Capture is passive only — no packets are crafted or injected. On Windows, Npcap and administrator privileges are required; without them the app falls back to simulation with a UI notice.

## 19. Why WebSockets instead of polling?

The dashboard must reflect each new window, prediction, and alert as it happens. WebSockets push events from server to browser over one persistent connection, giving sub-second updates without repeated HTTP requests. REST endpoints still serve history, configuration, and exports.

## 20. How does authentication and authorization work?

Passwords are hashed with bcrypt via passlib and never stored in plain text. Login returns a signed JWT; the API verifies it on every request. Two roles exist: admin (scenario control, settings, retraining, user management) and viewer (read-only monitoring). The login route is rate-limited, and seeded default accounts carry a change-password notice.

## 21. Why SQLite by default, and when would you use MySQL?

SQLite needs zero setup, which suits a one-click demo on any student laptop. The same SQLAlchemy models run against MySQL by changing `.env` settings, which suits a shared deployment with concurrent users. `schema.sql` creates the MySQL schema in Workbench.

## 22. How do you explain a detection to the operator?

Each alert shows the predicted class, confidence, the consecutive-window timeline, and the top contributing features — derived from model feature importances and each feature's deviation from the rolling normal baseline. An operator can see, for example, that SYN ratio and packets/sec drove a SYN Flood alert, rather than trusting a bare label.

## 23. What attacks can this system not detect?

Payload-level attacks inside normal-looking flows (SQL injection, XSS), very low-rate application-layer attacks designed to mimic benign statistics, and encrypted-traffic content attacks are outside window-level flood features. The system targets volumetric and protocol floods, which is the stated scope.

## 24. How would you scale this beyond a college network?

Deploy capture sensors at network edges feeding a central detector, move inference to a streaming pipeline, store windows in a time-series-friendly database, add per-tenant baselines, and integrate alerting with existing SOC tooling. The window-feature design scales because aggregation happens at the sensor and only compact feature vectors travel.

## 25. What are the main limitations and future scope?

Limitations: synthetic training data until real captures are used, detection delay inherent to window confirmation, no payload inspection, and advisory-only mitigation. Future scope: training and validating on CICDDoS2019 and campus captures, adaptive per-network baselines, additional attack classes such as DNS amplification and slow-rate HTTP attacks, drift monitoring with scheduled retraining, and integration with firewalls for operator-approved enforcement.
