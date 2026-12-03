"""SQLAlchemy database models."""
from __future__ import annotations

import json
from datetime import datetime, timezone

from sqlalchemy import Boolean, DateTime, Float, ForeignKey, Integer, String, Text
from sqlalchemy.orm import Mapped, mapped_column

from app.core.database import Base


def _utcnow() -> datetime:
    return datetime.now(timezone.utc).replace(tzinfo=None)


class User(Base):
    __tablename__ = "users"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    username: Mapped[str] = mapped_column(String(64), unique=True, nullable=False, index=True)
    password_hash: Mapped[str] = mapped_column(String(255), nullable=False)
    role: Mapped[str] = mapped_column(String(16), nullable=False, default="viewer")
    must_change_password: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, nullable=False, default=_utcnow)


class TrafficWindow(Base):
    __tablename__ = "traffic_windows"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    ts: Mapped[datetime] = mapped_column(DateTime, nullable=False, default=_utcnow, index=True)
    packets_per_sec: Mapped[float] = mapped_column(Float, nullable=False)
    bytes_per_sec: Mapped[float] = mapped_column(Float, nullable=False)
    avg_packet_size: Mapped[float] = mapped_column(Float, nullable=False)
    syn_ratio: Mapped[float] = mapped_column(Float, nullable=False)
    tcp_share: Mapped[float] = mapped_column(Float, nullable=False)
    udp_share: Mapped[float] = mapped_column(Float, nullable=False)
    icmp_share: Mapped[float] = mapped_column(Float, nullable=False)
    http_share: Mapped[float] = mapped_column(Float, nullable=False)
    unique_src_ips: Mapped[int] = mapped_column(Integer, nullable=False)
    unique_dst_ports: Mapped[int] = mapped_column(Integer, nullable=False)
    total_packets: Mapped[int] = mapped_column(Integer, nullable=False)
    top_src_ips_json: Mapped[str] = mapped_column(Text, nullable=False, default="[]")
    top_dst_ports_json: Mapped[str] = mapped_column(Text, nullable=False, default="[]")
    source: Mapped[str] = mapped_column(String(32), nullable=False, default="simulation")

    @property
    def top_src_ips(self) -> list:
        return json.loads(self.top_src_ips_json or "[]")

    @property
    def top_dst_ports(self) -> list:
        return json.loads(self.top_dst_ports_json or "[]")


class Detection(Base):
    __tablename__ = "detections"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    ts: Mapped[datetime] = mapped_column(DateTime, nullable=False, default=_utcnow, index=True)
    window_id: Mapped[int] = mapped_column(ForeignKey("traffic_windows.id", ondelete="CASCADE"), nullable=False)
    predicted_class: Mapped[str] = mapped_column(String(64), nullable=False)
    confidence: Mapped[float] = mapped_column(Float, nullable=False)
    state: Mapped[str] = mapped_column(String(32), nullable=False)
    streak: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    detection_delay_s: Mapped[float | None] = mapped_column(Float, nullable=True)
    top_features_json: Mapped[str] = mapped_column(Text, nullable=False, default="[]")

    @property
    def top_features(self) -> list:
        return json.loads(self.top_features_json or "[]")


class Alert(Base):
    __tablename__ = "alerts"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    ts: Mapped[datetime] = mapped_column(DateTime, nullable=False, default=_utcnow, index=True)
    attack_type: Mapped[str] = mapped_column(String(64), nullable=False)
    severity: Mapped[str] = mapped_column(String(16), nullable=False)
    status: Mapped[str] = mapped_column(String(32), nullable=False, default="New", index=True)
    confidence: Mapped[float] = mapped_column(Float, nullable=False)
    pps: Mapped[float] = mapped_column(Float, nullable=False)
    top_src_ips_json: Mapped[str] = mapped_column(Text, nullable=False, default="[]")
    detection_delay_s: Mapped[float | None] = mapped_column(Float, nullable=True)
    precautions_json: Mapped[str] = mapped_column(Text, nullable=False, default="[]")
    window_id: Mapped[int] = mapped_column(ForeignKey("traffic_windows.id", ondelete="CASCADE"), nullable=False)

    @property
    def top_src_ips(self) -> list:
        return json.loads(self.top_src_ips_json or "[]")

    @property
    def precautions(self) -> list:
        return json.loads(self.precautions_json or "[]")


class ModelRecord(Base):
    __tablename__ = "models"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    name: Mapped[str] = mapped_column(String(64), nullable=False)
    trained_at: Mapped[datetime] = mapped_column(DateTime, nullable=False, default=_utcnow)
    accuracy: Mapped[float | None] = mapped_column(Float, nullable=True)
    precision_score: Mapped[float | None] = mapped_column(Float, nullable=True)
    recall_score: Mapped[float | None] = mapped_column(Float, nullable=True)
    f1_score: Mapped[float | None] = mapped_column(Float, nullable=True)
    false_positive_rate: Mapped[float | None] = mapped_column(Float, nullable=True)
    latency_ms: Mapped[float | None] = mapped_column(Float, nullable=True)
    metrics_json: Mapped[str | None] = mapped_column(Text, nullable=True)
    is_selected: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)


class AuditLog(Base):
    __tablename__ = "audit_log"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    ts: Mapped[datetime] = mapped_column(DateTime, nullable=False, default=_utcnow)
    username: Mapped[str | None] = mapped_column(String(64), nullable=True)
    action: Mapped[str] = mapped_column(String(128), nullable=False)
    detail: Mapped[str | None] = mapped_column(Text, nullable=True)
