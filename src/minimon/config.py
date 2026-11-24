"""Application configuration loading and validation."""

import ipaddress
from pathlib import Path
from typing import Any, Literal

import yaml
from pydantic import BaseModel, ConfigDict, Field, field_validator


class ThresholdConfig(BaseModel):
    """Per-host traffic thresholds used for anomaly detection."""

    model_config = ConfigDict(extra="forbid")

    packets_per_second_per_host: int = Field(gt=0)
    megabits_per_second_per_host: float = Field(gt=0)
    flows_per_second_per_host: int = Field(gt=0)
    consecutive_breaches: int = Field(default=3, ge=1)
    syn_ratio_threshold_per_host: float | None = Field(default=None, ge=0, le=1)


class ActionConfig(BaseModel):
    """Settings for an individual response action."""

    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)

    name: str = Field(min_length=1)
    enabled: bool = True
    settings: dict[str, Any] = Field(default_factory=dict)


class MinimonConfig(BaseModel):
    """Validated application configuration."""

    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)

    interface: str = Field(min_length=1)
    monitored_networks: list[ipaddress.IPv4Network | ipaddress.IPv6Network]
    thresholds: ThresholdConfig
    ban_duration_seconds: int = Field(gt=0)
    actions: list[ActionConfig] = Field(default_factory=list)
    source: Literal["pcap", "live", "netflow"] = "live"

    @field_validator("monitored_networks", mode="before")
    @classmethod
    def parse_monitored_networks(
        cls, value: object
    ) -> list[ipaddress.IPv4Network | ipaddress.IPv6Network]:
        """Parse and strictly validate each monitored CIDR."""
        if not isinstance(value, list):
            raise ValueError("monitored_networks must be a list of CIDR strings")

        networks: list[ipaddress.IPv4Network | ipaddress.IPv6Network] = []
        for cidr in value:
            if not isinstance(cidr, str):
                raise ValueError("each monitored network must be a CIDR string")
            try:
                networks.append(ipaddress.ip_network(cidr, strict=True))
            except ValueError as error:
                raise ValueError(f"invalid network CIDR {cidr!r}: {error}") from error
        return networks


def load_config(path: str | Path = "config.yaml") -> MinimonConfig:
    """Load YAML from *path* and validate it as a minimon configuration."""
    with Path(path).open(encoding="utf-8") as config_file:
        raw_config = yaml.safe_load(config_file)
    return MinimonConfig.model_validate(raw_config)
