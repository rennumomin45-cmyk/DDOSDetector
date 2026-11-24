"""Time-windowed per-destination traffic aggregation."""

from __future__ import annotations

import ipaddress
import logging
import math
import time
from collections.abc import Iterable
from dataclasses import dataclass, field
from functools import lru_cache

from minimon.capture import PacketRecord

logger = logging.getLogger(__name__)

Network = ipaddress.IPv4Network | ipaddress.IPv6Network
FlowKey = tuple[str, str, int | None, int | None, int | None]
IPAddress = ipaddress.IPv4Address | ipaddress.IPv6Address


@lru_cache(maxsize=4096)
def _parse_destination_ip(value: str) -> tuple[IPAddress, str]:
    address = ipaddress.ip_address(value)
    return address, str(address)


@dataclass(frozen=True, slots=True)
class HostMetrics:
    """Traffic rates and protocol counts for a destination host in the last second."""

    packets_per_second: float
    megabits_per_second: float
    flows_per_second: float
    syn_count: int
    protocol_counts: dict[str, int] = field(default_factory=dict)
    unique_source_ips: int = 0
    average_packet_size_bytes: float = 0.0
    source_ips: tuple[str, ...] = ()


@dataclass(slots=True)
class _BucketHost:
    packets: int = 0
    byte_count: int = 0
    syn_count: int = 0
    flows: set[FlowKey] = field(default_factory=set)
    protocol_counts: dict[str, int] = field(default_factory=dict)


@dataclass(slots=True)
class _HostTotals:
    packets: int = 0
    byte_count: int = 0
    syn_count: int = 0
    flow_references: dict[FlowKey, int] = field(default_factory=dict)
    protocol_counts: dict[str, int] = field(default_factory=dict)


@dataclass(slots=True)
class _Bucket:
    index: int | None = None
    hosts: dict[str, _BucketHost] = field(default_factory=dict)


class TrafficAggregator:
    """Aggregate monitored destination hosts into a bucketed one-second window.

    Ten 100 ms buckets cover one second; an additional slot retains the
    partially overlapping oldest bucket. This gives up to 100 ms of bucket
    granularity at the window boundary.
    """

    WINDOW_SECONDS = 1.0
    BUCKET_DURATION_SECONDS = 0.1
    BUCKET_COUNT = 11
    MAX_TRACKED_HOSTS = 10_000
    MAX_TRACKED_FLOWS = 100_000

    def __init__(
        self,
        monitored_networks: Iterable[str | Network],
    ) -> None:
        self._networks = tuple(
            network
            if isinstance(network, (ipaddress.IPv4Network, ipaddress.IPv6Network))
            else ipaddress.ip_network(network, strict=True)
            for network in monitored_networks
        )
        self._buckets = [_Bucket() for _ in range(self.BUCKET_COUNT)]
        self._totals: dict[str, _HostTotals] = {}
        self._current_bucket_index: int | None = None
        self._tracked_flow_count = 0
        self._capacity_warning_second: int | None = None
        self._capacity_warnings: set[str] = set()

    def add_packet(self, record: PacketRecord) -> None:
        """Add a packet if its destination is within a monitored network."""
        destination, destination_ip = _parse_destination_ip(record.dst_ip)
        if not any(destination in network for network in self._networks):
            return

        if not math.isfinite(record.timestamp):
            raise ValueError("packet timestamp must be finite")
        if (
            not isinstance(record.packet_count, int)
            or isinstance(record.packet_count, bool)
            or record.packet_count < 1
        ):
            raise ValueError("packet_count must be greater than zero")
        if (
            not isinstance(record.size, int)
            or isinstance(record.size, bool)
            or record.size < 0
            or (
                record.byte_count is not None
                and (
                    not isinstance(record.byte_count, int)
                    or isinstance(record.byte_count, bool)
                    or record.byte_count < 0
                )
            )
        ):
            raise ValueError("packet byte counts cannot be negative")
        if not isinstance(record.protocol, str) or not record.protocol:
            raise ValueError("protocol must be a non-empty string")
        if record.tcp_flags is not None and not isinstance(record.tcp_flags, str):
            raise ValueError("tcp_flags must be a string or None")
        for port in (record.src_port, record.dst_port):
            if port is not None and (
                not isinstance(port, int)
                or isinstance(port, bool)
                or not 0 <= port <= 65535
            ):
                raise ValueError("ports must be integers between 0 and 65535")

        source_ip = str(ipaddress.ip_address(record.src_ip))
        protocol = record.protocol.upper()
        flags = (record.tcp_flags or "").upper()
        syn_count = record.syn_count
        if syn_count is None:
            syn_count = record.packet_count if "S" in flags and "A" not in flags else 0
        if (
            not isinstance(syn_count, int)
            or isinstance(syn_count, bool)
            or syn_count < 0
            or syn_count > record.packet_count
        ):
            raise ValueError("syn_count must be between zero and packet_count")
        if record.fragment_id is not None and (
            not isinstance(record.fragment_id, int)
            or isinstance(record.fragment_id, bool)
            or not 0 <= record.fragment_id <= 0xFFFFFFFF
        ):
            raise ValueError("fragment_id must be an unsigned 32-bit integer or None")

        bucket_index = math.floor(record.timestamp / self.BUCKET_DURATION_SECONDS)
        self._advance_time(bucket_index)
        assert self._current_bucket_index is not None
        oldest_index = self._current_bucket_index - self.BUCKET_COUNT + 1
        if bucket_index < oldest_index:
            return

        if (
            destination_ip not in self._totals
            and len(self._totals) >= self.MAX_TRACKED_HOSTS
        ):
            self._warn_capacity("host", self.MAX_TRACKED_HOSTS)
            return

        bucket = self._buckets[bucket_index % self.BUCKET_COUNT]
        if bucket.index != bucket_index:
            self._clear_bucket(bucket)
            bucket.index = bucket_index

        host_bucket = bucket.hosts.get(destination_ip)
        if host_bucket is None:
            host_bucket = _BucketHost()
            bucket.hosts[destination_ip] = host_bucket
        totals = self._totals.get(destination_ip)
        if totals is None:
            totals = _HostTotals()
            self._totals[destination_ip] = totals
        packet_bytes = (
            record.byte_count
            if record.byte_count is not None
            else record.size * record.packet_count
        )
        host_bucket.packets += record.packet_count
        host_bucket.byte_count += packet_bytes
        totals.packets += record.packet_count
        totals.byte_count += packet_bytes
        host_bucket.protocol_counts[protocol] = (
            host_bucket.protocol_counts.get(protocol, 0) + record.packet_count
        )
        totals.protocol_counts[protocol] = (
            totals.protocol_counts.get(protocol, 0) + record.packet_count
        )

        host_bucket.syn_count += syn_count
        totals.syn_count += syn_count

        flow: FlowKey
        if record.fragment_id is not None:
            flow = (source_ip, protocol, None, None, record.fragment_id)
        else:
            flow = (
                source_ip,
                protocol,
                record.src_port,
                record.dst_port,
                None,
            )
        if flow not in host_bucket.flows:
            if (
                flow not in totals.flow_references
                and self._tracked_flow_count >= self.MAX_TRACKED_FLOWS
            ):
                self._warn_capacity("flow", self.MAX_TRACKED_FLOWS)
                return
            host_bucket.flows.add(flow)
            references = totals.flow_references.get(flow, 0)
            totals.flow_references[flow] = references + 1
            if references == 0:
                self._tracked_flow_count += 1

    def get_metrics(self, now: float | None = None) -> dict[str, HostMetrics]:
        """Return rates for active destination hosts in the current window.

        Pass *now* in packet timestamp units to query deterministic/offline
        captures. If omitted, the current Unix time is used.
        """
        current_time = time.time() if now is None else now
        if not math.isfinite(current_time):
            raise ValueError("query time must be finite")
        bucket_index = math.floor(current_time / self.BUCKET_DURATION_SECONDS)
        if (
            self._current_bucket_index is not None
            and bucket_index < self._current_bucket_index
        ):
            raise ValueError("metric query time must not move backwards")
        self._advance_time(bucket_index)
        assert self._current_bucket_index is not None

        result: dict[str, HostMetrics] = {}
        for host, totals in self._totals.items():
            source_ips = tuple(sorted({flow[0] for flow in totals.flow_references}))
            result[host] = HostMetrics(
                packets_per_second=totals.packets / self.WINDOW_SECONDS,
                megabits_per_second=(
                    totals.byte_count * 8 / 1_000_000 / self.WINDOW_SECONDS
                ),
                flows_per_second=(len(totals.flow_references) / self.WINDOW_SECONDS),
                syn_count=totals.syn_count,
                protocol_counts=dict(totals.protocol_counts),
                unique_source_ips=len(source_ips),
                average_packet_size_bytes=(
                    totals.byte_count / totals.packets if totals.packets else 0.0
                ),
                source_ips=source_ips,
            )
        return result

    def _advance_time(self, bucket_index: int) -> None:
        if self._current_bucket_index is None or bucket_index > (
            self._current_bucket_index
        ):
            previous_second = (
                None
                if self._current_bucket_index is None
                else self._current_bucket_index // 10
            )
            self._current_bucket_index = bucket_index
            current_second = bucket_index // 10
            if current_second != previous_second:
                self._capacity_warning_second = current_second
                self._capacity_warnings.clear()
            self._expire_before(bucket_index - self.BUCKET_COUNT + 1)

    def _warn_capacity(self, kind: str, limit: int) -> None:
        if self._current_bucket_index is None:
            return
        current_second = self._current_bucket_index // 10
        if current_second != self._capacity_warning_second:
            self._capacity_warning_second = current_second
            self._capacity_warnings.clear()
        if kind in self._capacity_warnings:
            return
        self._capacity_warnings.add(kind)
        logger.warning(
            "Dropping new %s from the current window because the tracking limit "
            "of %d was reached",
            "host" if kind == "host" else "flow",
            limit,
        )

    def _expire_before(self, oldest_index: int) -> None:
        for bucket in self._buckets:
            if bucket.index is not None and bucket.index < oldest_index:
                self._clear_bucket(bucket)

    def _clear_bucket(self, bucket: _Bucket) -> None:
        for host, bucket_host in bucket.hosts.items():
            totals = self._totals[host]
            totals.packets -= bucket_host.packets
            totals.byte_count -= bucket_host.byte_count
            totals.syn_count -= bucket_host.syn_count
            for protocol, count in bucket_host.protocol_counts.items():
                remaining = totals.protocol_counts[protocol] - count
                if remaining:
                    totals.protocol_counts[protocol] = remaining
                else:
                    del totals.protocol_counts[protocol]
            for flow in bucket_host.flows:
                references = totals.flow_references[flow] - 1
                if references:
                    totals.flow_references[flow] = references
                else:
                    del totals.flow_references[flow]
                    self._tracked_flow_count -= 1
            if totals.packets == 0:
                del self._totals[host]
        bucket.index = None
        bucket.hosts.clear()
