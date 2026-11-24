from pathlib import Path

import pytest
import yaml
from pydantic import ValidationError

from minimon.config import MinimonConfig, load_config

VALID_CONFIG = """\
interface: eth0
monitored_networks:
  - 192.0.2.0/24
  - 2001:db8::/32
thresholds:
  packets_per_second_per_host: 10000
  megabits_per_second_per_host: 100
  flows_per_second_per_host: 1000
ban_duration_seconds: 300
actions:
  - name: log
    enabled: true
    settings:
      level: warning
"""


def test_load_config_parses_valid_yaml(tmp_path: Path) -> None:
    config_path = tmp_path / "config.yaml"
    config_path.write_text(VALID_CONFIG, encoding="utf-8")

    config = load_config(config_path)

    assert config.interface == "eth0"
    assert [str(network) for network in config.monitored_networks] == [
        "192.0.2.0/24",
        "2001:db8::/32",
    ]
    assert config.thresholds.packets_per_second_per_host == 10000
    assert config.thresholds.megabits_per_second_per_host == 100
    assert config.thresholds.flows_per_second_per_host == 1000
    assert config.thresholds.consecutive_breaches == 3
    assert config.thresholds.syn_ratio_threshold_per_host is None
    assert config.ban_duration_seconds == 300
    assert config.actions[0].settings == {"level": "warning"}
    assert config.source == "live"


def test_config_accepts_syn_ratio_threshold() -> None:
    data = yaml.safe_load(VALID_CONFIG)
    data["thresholds"]["syn_ratio_threshold_per_host"] = 0.75

    config = MinimonConfig.model_validate(data)

    assert config.thresholds.syn_ratio_threshold_per_host == 0.75


def test_config_accepts_consecutive_breaches() -> None:
    data = yaml.safe_load(VALID_CONFIG)
    data["thresholds"]["consecutive_breaches"] = 2

    config = MinimonConfig.model_validate(data)

    assert config.thresholds.consecutive_breaches == 2


@pytest.mark.parametrize("value", [0, -1])
def test_config_rejects_non_positive_consecutive_breaches(value: int) -> None:
    data = yaml.safe_load(VALID_CONFIG)
    data["thresholds"]["consecutive_breaches"] = value

    with pytest.raises(ValidationError):
        MinimonConfig.model_validate(data)


@pytest.mark.parametrize("value", [-0.01, 1.01])
def test_config_rejects_syn_ratio_threshold_outside_unit_interval(
    value: float,
) -> None:
    data = yaml.safe_load(VALID_CONFIG)
    data["thresholds"]["syn_ratio_threshold_per_host"] = value

    with pytest.raises(ValidationError):
        MinimonConfig.model_validate(data)


@pytest.mark.parametrize("source", ["pcap", "live", "netflow"])
def test_config_accepts_supported_sources(source: str) -> None:
    data = yaml.safe_load(VALID_CONFIG)
    data["source"] = source

    assert MinimonConfig.model_validate(data).source == source


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("monitored_networks", "not-a-list"),
        ("monitored_networks", ["192.0.2.1/24"]),
        ("monitored_networks", ["192.0.2.0/33"]),
        ("ban_duration_seconds", 0),
        ("interface", "   "),
        ("source", "udp"),
        ("unexpected", True),
    ],
)
def test_config_rejects_invalid_values(field: str, value: object) -> None:
    data = {
        "interface": "eth0",
        "monitored_networks": ["192.0.2.0/24"],
        "thresholds": {
            "packets_per_second_per_host": 10000,
            "megabits_per_second_per_host": 100,
            "flows_per_second_per_host": 1000,
        },
        "ban_duration_seconds": 300,
        "actions": [],
    }
    data[field] = value

    with pytest.raises(ValidationError):
        MinimonConfig.model_validate(data)


def test_config_rejects_non_positive_threshold() -> None:
    data = {
        "interface": "eth0",
        "monitored_networks": [],
        "thresholds": {
            "packets_per_second_per_host": 0,
            "megabits_per_second_per_host": 100,
            "flows_per_second_per_host": 1000,
        },
        "ban_duration_seconds": 300,
    }

    with pytest.raises(ValidationError):
        MinimonConfig.model_validate(data)


def test_config_rejects_blank_action_name() -> None:
    data = {
        "interface": "eth0",
        "monitored_networks": [],
        "thresholds": {
            "packets_per_second_per_host": 10000,
            "megabits_per_second_per_host": 100,
            "flows_per_second_per_host": 1000,
        },
        "ban_duration_seconds": 300,
        "actions": [{"name": "   "}],
    }

    with pytest.raises(ValidationError):
        MinimonConfig.model_validate(data)


def test_load_config_rejects_malformed_yaml(tmp_path: Path) -> None:
    config_path = tmp_path / "config.yaml"
    config_path.write_text("interface: [", encoding="utf-8")

    with pytest.raises(yaml.YAMLError):
        load_config(config_path)
