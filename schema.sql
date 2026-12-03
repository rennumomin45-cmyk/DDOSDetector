-- THREAT-PULSE MySQL schema (for MySQL Workbench)
CREATE DATABASE IF NOT EXISTS threat_pulse CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci;
USE threat_pulse;

CREATE TABLE IF NOT EXISTS users (
    id INT AUTO_INCREMENT PRIMARY KEY,
    username VARCHAR(64) NOT NULL UNIQUE,
    password_hash VARCHAR(255) NOT NULL,
    role VARCHAR(16) NOT NULL DEFAULT 'viewer',
    must_change_password TINYINT(1) NOT NULL DEFAULT 1,
    created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
) ENGINE=InnoDB;

CREATE TABLE IF NOT EXISTS traffic_windows (
    id INT AUTO_INCREMENT PRIMARY KEY,
    ts DATETIME NOT NULL,
    packets_per_sec DOUBLE NOT NULL,
    bytes_per_sec DOUBLE NOT NULL,
    avg_packet_size DOUBLE NOT NULL,
    syn_ratio DOUBLE NOT NULL,
    tcp_share DOUBLE NOT NULL,
    udp_share DOUBLE NOT NULL,
    icmp_share DOUBLE NOT NULL,
    http_share DOUBLE NOT NULL,
    unique_src_ips INT NOT NULL,
    unique_dst_ports INT NOT NULL,
    total_packets INT NOT NULL,
    top_src_ips TEXT,
    top_dst_ports TEXT,
    source VARCHAR(32) NOT NULL DEFAULT 'simulation',
    INDEX idx_windows_ts (ts)
) ENGINE=InnoDB;

CREATE TABLE IF NOT EXISTS detections (
    id INT AUTO_INCREMENT PRIMARY KEY,
    ts DATETIME NOT NULL,
    window_id INT NOT NULL,
    predicted_class VARCHAR(64) NOT NULL,
    confidence DOUBLE NOT NULL,
    state VARCHAR(32) NOT NULL,
    streak INT NOT NULL DEFAULT 0,
    detection_delay_s DOUBLE NULL,
    top_features TEXT,
    CONSTRAINT fk_det_window FOREIGN KEY (window_id) REFERENCES traffic_windows(id) ON DELETE CASCADE,
    INDEX idx_det_ts (ts)
) ENGINE=InnoDB;

CREATE TABLE IF NOT EXISTS alerts (
    id INT AUTO_INCREMENT PRIMARY KEY,
    ts DATETIME NOT NULL,
    attack_type VARCHAR(64) NOT NULL,
    severity VARCHAR(16) NOT NULL,
    status VARCHAR(32) NOT NULL DEFAULT 'New',
    confidence DOUBLE NOT NULL,
    pps DOUBLE NOT NULL,
    top_src_ips TEXT,
    detection_delay_s DOUBLE NULL,
    precautions TEXT,
    window_id INT NOT NULL,
    CONSTRAINT fk_alert_window FOREIGN KEY (window_id) REFERENCES traffic_windows(id) ON DELETE CASCADE,
    INDEX idx_alert_ts (ts),
    INDEX idx_alert_status (status)
) ENGINE=InnoDB;

CREATE TABLE IF NOT EXISTS models (
    id INT AUTO_INCREMENT PRIMARY KEY,
    name VARCHAR(64) NOT NULL,
    trained_at DATETIME NOT NULL,
    accuracy DOUBLE NULL,
    precision_score DOUBLE NULL,
    recall_score DOUBLE NULL,
    f1_score DOUBLE NULL,
    false_positive_rate DOUBLE NULL,
    latency_ms DOUBLE NULL,
    metrics_json TEXT,
    is_selected TINYINT(1) NOT NULL DEFAULT 0
) ENGINE=InnoDB;

CREATE TABLE IF NOT EXISTS audit_log (
    id INT AUTO_INCREMENT PRIMARY KEY,
    ts DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    username VARCHAR(64) NULL,
    action VARCHAR(128) NOT NULL,
    detail TEXT
) ENGINE=InnoDB;
