"""Dry-run-first handlers for attack and recovery events."""

from __future__ import annotations

import ipaddress
import json
import logging
import math
import subprocess
import sys
import threading
import time
import urllib.request
from abc import ABC, abstractmethod
from dataclasses import asdict, dataclass
from pathlib import Path
from urllib.parse import urlsplit

from minimon.detect import AttackEvent, DetectionEvent

logger = logging.getLogger(__name__)


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(
        self,
        req: urllib.request.Request,
        fp: object,
        code: int,
        msg: str,
        headers: object,
        newurl: str,
    ) -> None:
        return None


@dataclass(frozen=True, slots=True)
class ActionResult:
    """Outcome of an action invocation."""

    dry_run: bool
    executed: bool


class Action(ABC):
    """Interface for handlers that process detection events."""

    def __init__(self, dry_run: bool = True) -> None:
        self.dry_run = dry_run

    @abstractmethod
    def execute(self, event: DetectionEvent) -> ActionResult:
        """Handle a detection event."""
        raise NotImplementedError

    def _log_dry_run(self, action: str, event: DetectionEvent, **details: str) -> None:
        payload = {
            "action": action,
            "dry_run": True,
            "event": _event_payload(event),
            **details,
        }
        logger.info("%s", _to_json(payload))


class LogAction(Action):
    """Write each event as a structured JSON log record."""

    def __init__(self, level: str | int = logging.INFO, dry_run: bool = True) -> None:
        super().__init__(dry_run=dry_run)
        if isinstance(level, str):
            resolved_level = logging.getLevelName(level.upper())
            if not isinstance(resolved_level, int):
                raise ValueError(f"unknown logging level {level!r}")
            self.level = resolved_level
        elif isinstance(level, int) and not isinstance(level, bool):
            self.level = level
        else:
            raise ValueError("logging level must be a name or integer")

    def execute(self, event: DetectionEvent) -> ActionResult:
        payload = {
            "action": "log",
            "dry_run": self.dry_run,
            "event": _event_payload(event),
        }
        logger.log(self.level, "%s", _to_json(payload))
        return ActionResult(dry_run=self.dry_run, executed=True)


class ScriptAction(Action):
    """Run a configured script with a JSON-encoded event argument."""

    def __init__(
        self,
        script: str | Path,
        dry_run: bool = True,
        timeout_seconds: float = 30.0,
    ) -> None:
        super().__init__(dry_run=dry_run)
        script_path = str(script).strip()
        if not script_path:
            raise ValueError("script path must not be blank")
        self.script = Path(script_path)
        if not math.isfinite(timeout_seconds) or timeout_seconds <= 0:
            raise ValueError("timeout_seconds must be finite and greater than zero")
        self.timeout_seconds = timeout_seconds

    def execute(self, event: DetectionEvent) -> ActionResult:
        if self.dry_run:
            self._log_dry_run("script", event, script=str(self.script))
            return ActionResult(dry_run=True, executed=False)

        argv = [str(self.script)]
        if self.script.suffix.lower() == ".py":
            argv.insert(0, sys.executable)
        argv.extend(("--event-json", _to_json(_event_payload(event))))
        subprocess.run(
            argv,
            check=True,
            shell=False,
            timeout=self.timeout_seconds,
        )
        return ActionResult(dry_run=False, executed=True)


class WebhookAction(Action):
    """POST detection events as JSON to an HTTP(S) webhook."""

    def __init__(
        self,
        url: str,
        dry_run: bool = True,
        timeout_seconds: float = 5.0,
    ) -> None:
        super().__init__(dry_run=dry_run)
        parsed_url = urlsplit(url)
        if (
            parsed_url.scheme not in {"http", "https"}
            or not parsed_url.hostname
            or parsed_url.username is not None
            or parsed_url.password is not None
        ):
            raise ValueError("url must be an HTTP(S) URL without embedded credentials")
        if not math.isfinite(timeout_seconds) or timeout_seconds <= 0:
            raise ValueError("timeout_seconds must be finite and greater than zero")
        self.url = url
        self.timeout_seconds = timeout_seconds

    def execute(self, event: DetectionEvent) -> ActionResult:
        body = _to_json(_event_payload(event)).encode("utf-8")
        if self.dry_run:
            self._log_dry_run("webhook", event, url=self.url)
            return ActionResult(dry_run=True, executed=False)

        request = urllib.request.Request(
            self.url,
            data=body,
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        opener = urllib.request.build_opener(_NoRedirectHandler())
        with opener.open(request, timeout=self.timeout_seconds) as response:
            if not 200 <= response.status < 300:
                raise RuntimeError(
                    f"webhook returned unexpected HTTP status {response.status}"
                )
        return ActionResult(dry_run=False, executed=True)


class NftablesAction(Action):
    """Temporarily drop offending sources for attacked hosts using nftables."""

    TABLE = "minimon"
    SET_V4 = "blocked4"
    SET_V6 = "blocked6"
    ALLOW_V4 = "allow4"
    ALLOW_V6 = "allow6"

    def __init__(
        self,
        ban_duration_seconds: int,
        *,
        enforce: bool = False,
        allowlist: tuple[str, ...] | list[str] = (),
        max_rules: int = 100,
        dry_run: bool | None = None,
        timeout_seconds: float = 5.0,
    ) -> None:
        if (
            not isinstance(ban_duration_seconds, int)
            or isinstance(ban_duration_seconds, bool)
            or ban_duration_seconds <= 0
        ):
            raise ValueError("ban_duration_seconds must be a positive integer")
        if not isinstance(enforce, bool):
            raise ValueError("enforce must be a boolean")
        if (
            not isinstance(max_rules, int)
            or isinstance(max_rules, bool)
            or max_rules < 1
        ):
            raise ValueError("max_rules must be a positive integer")
        if not math.isfinite(timeout_seconds) or timeout_seconds <= 0:
            raise ValueError("timeout_seconds must be finite and greater than zero")
        if dry_run is not None and not isinstance(dry_run, bool):
            raise ValueError("dry_run must be a boolean")

        super().__init__(dry_run=not enforce or dry_run is True)
        self.enforce = enforce
        self.ban_duration_seconds = ban_duration_seconds
        self.max_rules = max_rules
        self.timeout_seconds = timeout_seconds
        if isinstance(allowlist, str) or not isinstance(allowlist, (tuple, list)):
            raise ValueError("allowlist must be a list of IP addresses or CIDRs")
        self.allowlist = tuple(
            self._parse_allowlist_entry(entry) for entry in allowlist
        )
        self._active_rules: dict[tuple[str, str], float] = {}
        self._ruleset_initialized = False
        self._lock = threading.Lock()

    @staticmethod
    def _parse_allowlist_entry(
        entry: str,
    ) -> (
        ipaddress.IPv4Address
        | ipaddress.IPv6Address
        | ipaddress.IPv4Network
        | ipaddress.IPv6Network
    ):
        if not isinstance(entry, str) or not entry.strip():
            raise ValueError("allowlist entries must be IP addresses or CIDRs")
        try:
            if "/" in entry:
                return ipaddress.ip_network(entry, strict=False)
            return ipaddress.ip_address(entry)
        except ValueError as error:
            raise ValueError(f"invalid allowlist entry {entry!r}") from error

    def execute(self, event: DetectionEvent) -> ActionResult:
        if not isinstance(event, AttackEvent):
            self._audit(event, "ignored_non_attack")
            return ActionResult(dry_run=self.dry_run, executed=False)

        destination = ipaddress.ip_address(event.ip)
        sources = sorted(set(event.rates.source_ips))
        if not sources:
            self._audit(event, "no_offending_sources")
            return ActionResult(dry_run=self.dry_run, executed=False)

        candidates: list[str] = []
        for source_text in sources:
            try:
                source = ipaddress.ip_address(source_text)
            except ValueError:
                self._audit(event, "invalid_source", source_ip=source_text)
                continue
            if source.version != destination.version:
                self._audit(event, "address_family_mismatch", source_ip=str(source))
                continue
            if self._is_allowlisted(source):
                self._audit(event, "allowlisted", source_ip=str(source))
                continue
            candidates.append(str(source))

        if not candidates:
            return ActionResult(dry_run=self.dry_run, executed=False)
        if not self.enforce:
            for source in candidates:
                self._audit(event, "enforcement_disabled", source_ip=source)
            return ActionResult(dry_run=True, executed=False)
        if self.dry_run:
            for source in candidates:
                self._audit(event, "dry_run", source_ip=source)
            return ActionResult(dry_run=True, executed=False)

        executed = False
        with self._lock:
            self._expire_local_rules()
            self._ensure_ruleset(event)
            active_rule_count = self._kernel_rule_count(event)
            for source in candidates:
                key = (source, str(destination))
                if key in self._active_rules:
                    self._audit(
                        event,
                        "already_active",
                        source_ip=source,
                        destination_ip=str(destination),
                    )
                    continue
                if active_rule_count >= self.max_rules:
                    self._audit(
                        event,
                        "rule_limit_reached",
                        source_ip=source,
                        destination_ip=str(destination),
                        max_rules=str(self.max_rules),
                    )
                    continue

                set_name = self.SET_V4 if destination.version == 4 else self.SET_V6
                command = ["nft", "add", "element", "inet", self.TABLE, set_name]
                element_args = [
                    "{",
                    source,
                    ".",
                    str(destination),
                    "timeout",
                    f"{self.ban_duration_seconds}s",
                    "}",
                ]
                try:
                    subprocess.run(
                        [*command, *element_args],
                        check=True,
                        shell=False,
                        timeout=self.timeout_seconds,
                        capture_output=True,
                        text=True,
                    )
                except subprocess.CalledProcessError as error:
                    error_text = error.stderr or str(error)
                    if "File exists" in error_text:
                        self._audit(
                            event,
                            "already_blocked",
                            source_ip=source,
                            destination_ip=str(destination),
                        )
                        continue
                    self._audit(
                        event,
                        "nft_command_failed",
                        operation="add_element",
                        source_ip=source,
                        destination_ip=str(destination),
                        error=error_text,
                    )
                    raise
                except (OSError, subprocess.TimeoutExpired) as error:
                    self._audit(
                        event,
                        "nft_command_failed",
                        operation="add_element",
                        source_ip=source,
                        destination_ip=str(destination),
                        error=str(error),
                    )
                    raise

                self._active_rules[key] = time.monotonic() + self.ban_duration_seconds
                active_rule_count += 1
                self._audit(
                    event,
                    "rule_added",
                    source_ip=source,
                    destination_ip=str(destination),
                    ban_duration_seconds=str(self.ban_duration_seconds),
                    nft_command=" ".join([*command, *element_args]),
                )
                executed = True
        return ActionResult(dry_run=False, executed=executed)

    def _is_allowlisted(
        self, source: ipaddress.IPv4Address | ipaddress.IPv6Address
    ) -> bool:
        for entry in self.allowlist:
            if isinstance(entry, (ipaddress.IPv4Address, ipaddress.IPv6Address)):
                if source == entry:
                    return True
            elif source.version == entry.version and source in entry:
                return True
        return False

    def _expire_local_rules(self) -> None:
        now = time.monotonic()
        self._active_rules = {
            key: expiry for key, expiry in self._active_rules.items() if expiry > now
        }

    def _ensure_ruleset(self, event: AttackEvent) -> None:
        if self._ruleset_initialized:
            return
        try:
            existing = subprocess.run(
                ["nft", "list", "table", "inet", self.TABLE],
                check=False,
                shell=False,
                timeout=self.timeout_seconds,
                capture_output=True,
                text=True,
            )
            if existing.returncode == 0:
                required = (
                    f"set {self.SET_V4}",
                    f"set {self.SET_V6}",
                    f"set {self.ALLOW_V4}",
                    f"set {self.ALLOW_V6}",
                    f"ip saddr @{self.ALLOW_V4} return",
                    f"ip6 saddr @{self.ALLOW_V6} return",
                    f"@{self.SET_V4} drop",
                    f"@{self.SET_V6} drop",
                )
                if not all(token in existing.stdout for token in required):
                    self._audit(event, "ruleset_conflict", table=self.TABLE)
                    raise RuntimeError(
                        f"nftables table inet {self.TABLE} exists but is not "
                        "the expected minimon ruleset"
                    )
                subprocess.run(
                    ["nft", "-f", "-"],
                    input=self._allowlist_script(),
                    check=True,
                    shell=False,
                    timeout=self.timeout_seconds,
                    capture_output=True,
                    text=True,
                )
            else:
                subprocess.run(
                    ["nft", "-f", "-"],
                    input=self._ruleset_script(),
                    check=True,
                    shell=False,
                    timeout=self.timeout_seconds,
                    capture_output=True,
                    text=True,
                )
            self._ruleset_initialized = True
            self._audit(event, "ruleset_ready", table=self.TABLE)
        except subprocess.CalledProcessError as error:
            self._audit(
                event,
                "nft_command_failed",
                operation="initialize_ruleset",
                error=error.stderr or str(error),
            )
            raise
        except (OSError, subprocess.TimeoutExpired) as error:
            self._audit(
                event,
                "nft_command_failed",
                operation="initialize_ruleset",
                error=str(error),
            )
            raise

    def _kernel_rule_count(self, event: AttackEvent) -> int:
        try:
            result = subprocess.run(
                ["nft", "-j", "list", "table", "inet", self.TABLE],
                check=True,
                shell=False,
                timeout=self.timeout_seconds,
                capture_output=True,
                text=True,
            )
        except subprocess.CalledProcessError as error:
            self._audit(
                event,
                "nft_command_failed",
                operation="count_rules",
                error=error.stderr or str(error),
            )
            raise
        except (OSError, subprocess.TimeoutExpired) as error:
            self._audit(
                event,
                "nft_command_failed",
                operation="count_rules",
                error=str(error),
            )
            raise

        try:
            document = json.loads(result.stdout)
            objects = document["nftables"]
            if not isinstance(objects, list):
                raise ValueError("nftables JSON must contain a list")
            found_sets: set[str] = set()
            rule_count = 0
            for item in objects:
                set_data = item.get("set") if isinstance(item, dict) else None
                if not isinstance(set_data, dict):
                    continue
                name = set_data.get("name")
                if name not in {self.SET_V4, self.SET_V6}:
                    continue
                found_sets.add(name)
                elements = set_data.get("elem", [])
                if not isinstance(elements, list):
                    raise ValueError(f"nftables set {name} has invalid elements")
                rule_count += len(elements)
            if found_sets != {self.SET_V4, self.SET_V6}:
                raise ValueError("nftables JSON is missing minimon block sets")
            return rule_count
        except (json.JSONDecodeError, KeyError, TypeError, ValueError) as error:
            self._audit(
                event,
                "nft_response_invalid",
                operation="count_rules",
                error=str(error),
            )
            raise RuntimeError(
                "could not determine active nftables rule count"
            ) from error

    def _ruleset_script(self) -> str:
        allow_v4 = self._allowlist_entries(4)
        allow_v6 = self._allowlist_entries(6)
        allow_v4_elements = (
            f"        elements = {{ {', '.join(allow_v4)} }}\n" if allow_v4 else ""
        )
        allow_v6_elements = (
            f"        elements = {{ {', '.join(allow_v6)} }}\n" if allow_v6 else ""
        )
        return f"""\
table inet {self.TABLE} {{
    set {self.ALLOW_V4} {{
        type ipv4_addr
        flags interval
{allow_v4_elements}    }}
    set {self.ALLOW_V6} {{
        type ipv6_addr
        flags interval
{allow_v6_elements}    }}
    set {self.SET_V4} {{
        type ipv4_addr . ipv4_addr
        flags timeout
        timeout {self.ban_duration_seconds}s
        size {self.max_rules}
    }}
    set {self.SET_V6} {{
        type ipv6_addr . ipv6_addr
        flags timeout
        timeout {self.ban_duration_seconds}s
        size {self.max_rules}
    }}
    chain prerouting {{
        type filter hook prerouting priority raw; policy accept;
        ip saddr @{self.ALLOW_V4} return
        ip6 saddr @{self.ALLOW_V6} return
        ip saddr . ip daddr @{self.SET_V4} drop
        ip6 saddr . ip6 daddr @{self.SET_V6} drop
    }}
}}
"""

    def _allowlist_entries(self, version: int) -> list[str]:
        return [str(entry) for entry in self.allowlist if entry.version == version]

    def _allowlist_script(self) -> str:
        commands = [
            f"flush set inet {self.TABLE} {self.ALLOW_V4}",
            f"flush set inet {self.TABLE} {self.ALLOW_V6}",
        ]
        for set_name, entries in (
            (self.ALLOW_V4, self._allowlist_entries(4)),
            (self.ALLOW_V6, self._allowlist_entries(6)),
        ):
            if entries:
                commands.append(
                    f"add element inet {self.TABLE} {set_name} "
                    f"{{ {', '.join(entries)} }}"
                )
        return "\n".join(commands) + "\n"

    def _audit(self, event: DetectionEvent, outcome: str, **details: str) -> None:
        logger.info(
            "%s",
            _to_json(
                {
                    "action": "nftables",
                    "outcome": outcome,
                    "enforce": self.enforce,
                    "dry_run": self.dry_run,
                    "event": _event_payload(event),
                    **details,
                }
            ),
        )


FirewallAction = NftablesAction


def _to_json(value: object) -> str:
    return json.dumps(value, separators=(",", ":"), sort_keys=True)


def _event_payload(event: DetectionEvent) -> dict[str, object]:
    """Keep the action event schema stable as internal metrics gain features."""
    payload = asdict(event)
    rates = payload.get("rates")
    if isinstance(rates, dict):
        rates.pop("unique_source_ips", None)
        rates.pop("average_packet_size_bytes", None)
        rates.pop("source_ips", None)
    return payload
