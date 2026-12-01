"""Command-line entry point for minimon."""

from __future__ import annotations

import asyncio
import logging
import math
import time
from collections.abc import Callable, Iterator
from dataclasses import dataclass
from pathlib import Path
from queue import Empty, Full, Queue
from threading import Event, Thread
from typing import Annotated

import typer
from rich.console import Console
from rich.live import Live
from rich.table import Table

from minimon.actions import (
    Action,
    LogAction,
    NftablesAction,
    ScriptAction,
    WebhookAction,
)
from minimon.aggregate import HostMetrics, TrafficAggregator
from minimon.capture import (
    LiveSource,
    PacketRecord,
    PacketSource,
    PcapFileSource,
    SFlowSource,
)
from minimon.collectors.netflow import NetFlowV5Listener
from minimon.config import ActionConfig, MinimonConfig, ThresholdConfig, load_config
from minimon.detect import (
    AttackDetector,
    AttackEvent,
    DetectionEvent,
    RecoveryEvent,
)
from minimon.metrics import PrometheusExporter
from minimon.ml_detect import MLAnomalyDetector, load_pcap_windows

app = typer.Typer(no_args_is_help=True)
logger = logging.getLogger(__name__)
_CAPTURE_QUEUE_SIZE = 8192
_MAX_FUTURE_TIMESTAMP_SKEW_SECONDS = 30.0


@dataclass(frozen=True, slots=True)
class _EndOfCapture:
    pass


_END_OF_CAPTURE = _EndOfCapture()
_CaptureMessage = PacketRecord | Exception | _EndOfCapture
UpdateCallback = Callable[[dict[str, HostMetrics], list[DetectionEvent], float], None]


@app.command()
def run(
    config: Annotated[Path, typer.Option("--config", help="Path to config.yaml.")],
    pcap: Annotated[
        Path | None,
        typer.Option("--pcap", exists=True, dir_okay=False, help="Read a pcap."),
    ] = None,
    netflow_port: Annotated[
        int | None,
        typer.Option("--netflow-port", min=1, max=65535, help="Listen for NetFlow v5."),
    ] = None,
    sflow_port: Annotated[
        int | None,
        typer.Option("--sflow-port", min=1, max=65535, help="Listen for sFlow v5."),
    ] = None,
    netflow_address: Annotated[
        str,
        typer.Option(
            "--netflow-address",
            help="NetFlow bind address (default: localhost).",
        ),
    ] = "127.0.0.1",
    sflow_address: Annotated[
        str,
        typer.Option(
            "--sflow-address",
            help="sFlow bind address (default: localhost).",
        ),
    ] = "127.0.0.1",
    metrics_port: Annotated[
        int | None,
        typer.Option(
            "--metrics-port",
            min=1,
            max=65535,
            help="Expose Prometheus metrics on this TCP port.",
        ),
    ] = None,
    metrics_address: Annotated[
        str,
        typer.Option(
            "--metrics-address",
            help="Prometheus bind address (default: localhost).",
        ),
    ] = "127.0.0.1",
    ml_baseline_pcap: Annotated[
        Path | None,
        typer.Option(
            "--ml-baseline-pcap",
            exists=True,
            dir_okay=False,
            help="Train the optional IsolationForest on benign pcap traffic.",
        ),
    ] = None,
    ml_model: Annotated[
        Path | None,
        typer.Option(
            "--ml-model",
            help=(
                "Load a saved ML model, or save the model trained from the "
                "baseline pcap."
            ),
        ),
    ] = None,
) -> None:
    """Run capture, aggregation, detection, and configured actions."""
    runtime_config = load_config(config)
    aggregator = TrafficAggregator(runtime_config.monitored_networks)
    detector = AttackDetector(
        runtime_config.thresholds,
        consecutive_breaches=runtime_config.thresholds.consecutive_breaches,
    )
    attack_count = 0

    def report_events(
        _metrics: dict[str, HostMetrics],
        events: list[DetectionEvent],
        _timestamp: float,
    ) -> None:
        nonlocal attack_count
        for event in events:
            if isinstance(event, AttackEvent):
                attack_count += 1
                typer.echo(
                    f"ATTACK t={event.timestamp:.1f}s host={event.ip} type={event.type}"
                )
            elif isinstance(event, RecoveryEvent):
                typer.echo(
                    f"RECOVERED t={event.timestamp:.1f}s host={event.ip} "
                    f"type={event.recovered_attack_type}"
                )

    ml_detector = None
    if ml_baseline_pcap is not None:
        ml_detector = MLAnomalyDetector().fit(
            load_pcap_windows(
                ml_baseline_pcap,
                runtime_config.monitored_networks,
            )
        )
        if ml_model is not None:
            ml_detector.save(ml_model)
            logger.info("Saved ML model to %s", ml_model)
    elif ml_model is not None:
        ml_detector = MLAnomalyDetector.load(ml_model)
    actions = _build_actions(runtime_config, config.parent)
    exporter = PrometheusExporter() if metrics_port is not None else None

    try:
        if exporter is not None and metrics_port is not None:
            exporter.start(metrics_address, metrics_port)
        selected_sources = sum(
            source is not None for source in (pcap, netflow_port, sflow_port)
        )
        if selected_sources > 1:
            raise typer.BadParameter(
                "--pcap, --netflow-port, and --sflow-port are mutually exclusive"
            )
        if pcap is not None:
            _run_pcap(
                PcapFileSource(pcap),
                aggregator,
                detector,
                actions,
                exporter,
                ml_detector,
                report_events,
            )
        elif netflow_port is not None:
            _run_netflow(
                NetFlowV5Listener(
                    listen_address=netflow_address,
                    port=netflow_port,
                ),
                aggregator,
                detector,
                actions,
                exporter,
                ml_detector,
                report_events,
            )
        elif sflow_port is not None:
            _run_live(
                SFlowSource(listen_address=sflow_address, port=sflow_port),
                aggregator,
                detector,
                actions,
                exporter,
                ml_detector,
                report_events,
            )
        elif runtime_config.source == "pcap":
            raise typer.BadParameter("--pcap is required when config source is 'pcap'")
        elif runtime_config.source == "netflow":
            _run_netflow(
                NetFlowV5Listener(listen_address=netflow_address),
                aggregator,
                detector,
                actions,
                exporter,
                ml_detector,
                report_events,
            )
        else:
            _run_live(
                LiveSource(runtime_config.interface),
                aggregator,
                detector,
                actions,
                exporter,
                ml_detector,
                report_events,
            )
    except KeyboardInterrupt:
        typer.echo("Interrupted; shutting down.", err=True)
    finally:
        if exporter is not None:
            exporter.stop()
    typer.echo(f"{attack_count} attack{'s' if attack_count != 1 else ''} detected")


@app.command()
def demo() -> None:
    """Run a built-in synthetic SYN-flood scenario."""
    target = "203.0.113.10"
    base_timestamp = 1_700_000_000.0
    thresholds = ThresholdConfig(
        packets_per_second_per_host=100,
        megabits_per_second_per_host=1000,
        flows_per_second_per_host=10_000,
    )
    aggregator = TrafficAggregator(["203.0.113.0/24"])
    detector = AttackDetector(thresholds)
    rows: list[tuple[int, str, HostMetrics]] = []
    events: list[str] = []
    phases = (
        ("NORMAL", 20, "A"),
        ("SYN FLOOD", 250, "S"),
        ("RECOVERY", 20, "A"),
    )

    def record_update(
        metrics: dict[str, HostMetrics],
        detected_events: list[DetectionEvent],
        timestamp: float,
    ) -> None:
        second = int(timestamp - base_timestamp)
        phase = phases[second // 10][0]
        rates = metrics.get(target)
        if rates is not None:
            rows.append((second + 1, phase, rates))
        for event in detected_events:
            event_second = int(event.timestamp - base_timestamp)
            if isinstance(event, RecoveryEvent):
                events.append(
                    f"RECOVERED t+{event_second}s host={event.ip} "
                    f"type={event.recovered_attack_type}"
                )
            else:
                events.append(
                    f"ATTACK t+{event_second}s host={event.ip} "
                    f"type={event.type} "
                    f"pps={event.rates.packets_per_second:.0f}"
                )

    for second in range(30):
        _, packet_count, tcp_flags = phases[second // 10]
        for packet_index in range(packet_count):
            aggregator.add_packet(
                PacketRecord(
                    timestamp=(
                        base_timestamp
                        + second
                        + (packet_index + 1) / (packet_count + 1)
                    ),
                    src_ip="198.51.100.1",
                    dst_ip=target,
                    protocol="TCP",
                    src_port=20_000 + packet_index,
                    dst_port=80,
                    size=60,
                    tcp_flags=tcp_flags,
                )
            )
        _evaluate(
            aggregator,
            detector,
            [],
            base_timestamp + second + 0.99,
            on_update=record_update,
        )

    table = Table(title="Minimon synthetic SYN-flood demo (one-second rates)")
    table.add_column("Second", justify="right")
    table.add_column("Phase")
    table.add_column("Destination IP")
    table.add_column("Packets/sec", justify="right")
    table.add_column("Mbps", justify="right")
    table.add_column("Flows/sec", justify="right")
    for second, phase, rates in rows:
        table.add_row(
            str(second),
            phase,
            target,
            f"{rates.packets_per_second:,.1f}",
            f"{rates.megabits_per_second:,.3f}",
            f"{rates.flows_per_second:,.1f}",
        )
    Console().print(table)
    for event in events:
        typer.echo(event)


@app.command()
def serve(
    config: Annotated[
        Path, typer.Option("--config", help="Path to config.yaml.")
    ] = Path("config.yaml"),
    host: Annotated[
        str, typer.Option("--host", help="Web UI bind address (default: localhost).")
    ] = "127.0.0.1",
    port: Annotated[
        int, typer.Option("--port", min=1, max=65535, help="Web UI TCP port.")
    ] = 8000,
    pcap: Annotated[
        Path | None,
        typer.Option("--pcap", exists=True, dir_okay=False, help="Read a pcap."),
    ] = None,
    netflow_port: Annotated[
        int | None,
        typer.Option("--netflow-port", min=1, max=65535, help="Listen for NetFlow v5."),
    ] = None,
    sflow_port: Annotated[
        int | None,
        typer.Option("--sflow-port", min=1, max=65535, help="Listen for sFlow v5."),
    ] = None,
    netflow_address: Annotated[
        str, typer.Option("--netflow-address", help="NetFlow bind address.")
    ] = "127.0.0.1",
    sflow_address: Annotated[
        str, typer.Option("--sflow-address", help="sFlow bind address.")
    ] = "127.0.0.1",
) -> None:
    """Run the web dashboard and stream live host metrics."""
    import uvicorn

    from minimon.web.app import create_app
    from minimon.web.monitor import DashboardMonitor
    from minimon.web.simulation import SimulationEngine

    monitor = DashboardMonitor(
        config_path=config,
        pcap=pcap,
        netflow_port=netflow_port,
        sflow_port=sflow_port,
        netflow_address=netflow_address,
        sflow_address=sflow_address,
    )
    simulation_engine = SimulationEngine(event_stream=monitor.event_stream)
    uvicorn.run(
        create_app(monitor, simulation_engine), host=host, port=port
    )


@app.command()
def top(
    config: Annotated[
        Path, typer.Option("--config", help="Path to config.yaml.")
    ] = Path("config.yaml"),
) -> None:
    """Show the top ten monitored hosts by packets per second."""
    runtime_config = load_config(config)
    aggregator = TrafficAggregator(runtime_config.monitored_networks)
    source = LiveSource(runtime_config.interface)
    messages, worker = _start_live_capture(source)

    try:
        with Live(_render_table({}), refresh_per_second=4, auto_refresh=False) as live:
            last_refresh = 0.0
            while True:
                try:
                    message = messages.get(timeout=0.25)
                except Empty:
                    message = None

                if message is _END_OF_CAPTURE:
                    break
                if isinstance(message, Exception):
                    raise message
                if isinstance(message, PacketRecord):
                    aggregator.add_packet(message)

                now = time.time()
                if now - last_refresh >= 0.25:
                    live.update(
                        _render_table(aggregator.get_metrics(now)), refresh=True
                    )
                    last_refresh = now
    except KeyboardInterrupt:
        typer.echo("Interrupted; shutting down.", err=True)
    finally:
        source.stop()
        worker.join()


def _run_pcap(
    source: PacketSource,
    aggregator: TrafficAggregator,
    detector: AttackDetector,
    actions: list[Action],
    exporter: PrometheusExporter | None = None,
    ml_detector: MLAnomalyDetector | None = None,
    on_update: UpdateCallback | None = None,
    stop_event: Event | None = None,
    playback_speed: float | None = None,
) -> None:
    if playback_speed is not None and playback_speed <= 0:
        raise ValueError("playback_speed must be greater than zero")
    next_tick: float | None = None
    start_monotonic: float | None = None
    first_timestamp: float | None = None
    for record in source:
        if stop_event is not None and stop_event.is_set():
            return
        if playback_speed is not None:
            if start_monotonic is None:
                start_monotonic = time.monotonic()
                first_timestamp = record.timestamp
            target = start_monotonic + (record.timestamp - first_timestamp) / playback_speed
            while True:
                if stop_event is not None and stop_event.is_set():
                    return
                remaining = target - time.monotonic()
                if remaining <= 0:
                    break
                time.sleep(min(remaining, 0.05))
        if next_tick is None:
            next_tick = math.floor(record.timestamp)
        while next_tick < record.timestamp:
            _evaluate(
                aggregator,
                detector,
                actions,
                next_tick,
                exporter,
                ml_detector,
                on_update,
            )
            next_tick += 1
            if next_tick < record.timestamp and not aggregator.get_metrics(
                now=next_tick
            ):
                # Long empty gap: jump directly to the record's second
                next_tick = math.floor(record.timestamp)
        aggregator.add_packet(record)
        while next_tick <= record.timestamp:
            _evaluate(
                aggregator,
                detector,
                actions,
                next_tick,
                exporter,
                ml_detector,
                on_update,
            )
            next_tick += 1


def _run_live(
    source: PacketSource,
    aggregator: TrafficAggregator,
    detector: AttackDetector,
    actions: list[Action],
    exporter: PrometheusExporter | None = None,
    ml_detector: MLAnomalyDetector | None = None,
    on_update: UpdateCallback | None = None,
) -> None:
    messages, worker = _start_live_capture(source)
    next_tick = math.floor(time.time()) + 1
    try:
        while True:
            timeout = max(0.0, next_tick - time.time())
            try:
                message = messages.get(timeout=timeout)
            except Empty:
                _evaluate(
                    aggregator,
                    detector,
                    actions,
                    next_tick,
                    exporter,
                    ml_detector,
                    on_update,
                )
                next_tick += 1
                continue

            if message is _END_OF_CAPTURE:
                break
            if isinstance(message, Exception):
                raise message
            if not isinstance(message, PacketRecord):
                continue
            if _has_future_timestamp_skew(message):
                continue

            while next_tick < message.timestamp:
                _evaluate(
                    aggregator,
                    detector,
                    actions,
                    next_tick,
                    exporter,
                    ml_detector,
                    on_update,
                )
                next_tick += 1
            aggregator.add_packet(message)
            while next_tick <= message.timestamp:
                _evaluate(
                    aggregator,
                    detector,
                    actions,
                    next_tick,
                    exporter,
                    ml_detector,
                    on_update,
                )
                next_tick += 1
    finally:
        _stop_live_source(source)
        worker.join()


def _run_netflow(
    source: NetFlowV5Listener,
    aggregator: TrafficAggregator,
    detector: AttackDetector,
    actions: list[Action],
    exporter: PrometheusExporter | None = None,
    ml_detector: MLAnomalyDetector | None = None,
    on_update: UpdateCallback | None = None,
    stop_event: Event | None = None,
) -> None:
    asyncio.run(
        _run_netflow_async(
            source,
            aggregator,
            detector,
            actions,
            exporter,
            ml_detector,
            on_update,
            stop_event,
        )
    )


async def _run_netflow_async(
    source: NetFlowV5Listener,
    aggregator: TrafficAggregator,
    detector: AttackDetector,
    actions: list[Action],
    exporter: PrometheusExporter | None,
    ml_detector: MLAnomalyDetector | None,
    on_update: UpdateCallback | None = None,
    stop_event: Event | None = None,
) -> None:
    records = source.listen()
    next_tick = math.floor(time.time()) + 1
    pending = asyncio.create_task(anext(records))
    try:
        while True:
            timeout = max(0.0, next_tick - time.time())
            if stop_event is not None:
                timeout = min(timeout, 0.2)
            completed, _ = await asyncio.wait({pending}, timeout=timeout)
            if not completed:
                if stop_event is not None and stop_event.is_set():
                    break
                if time.time() >= next_tick:
                    _evaluate(
                        aggregator,
                        detector,
                        actions,
                        next_tick,
                        exporter,
                        ml_detector,
                        on_update,
                    )
                    next_tick += 1
                continue

            try:
                record = pending.result()
            except StopAsyncIteration:
                break
            pending = asyncio.create_task(anext(records))
            if _has_future_timestamp_skew(record):
                continue
            while next_tick < record.timestamp:
                _evaluate(
                    aggregator,
                    detector,
                    actions,
                    next_tick,
                    exporter,
                    ml_detector,
                    on_update,
                )
                next_tick += 1
            aggregator.add_packet(record)
            while next_tick <= record.timestamp:
                _evaluate(
                    aggregator,
                    detector,
                    actions,
                    next_tick,
                    exporter,
                    ml_detector,
                    on_update,
                )
                next_tick += 1
    finally:
        if not pending.done():
            pending.cancel()
            try:
                await pending
            except asyncio.CancelledError:
                pass
        await records.aclose()


def _has_future_timestamp_skew(record: PacketRecord) -> bool:
    skew_seconds = record.timestamp - time.time()
    if skew_seconds <= _MAX_FUTURE_TIMESTAMP_SKEW_SECONDS:
        return False
    logger.warning(
        "Ignoring packet timestamp %.3f because it is %.1f seconds ahead of "
        "the local clock",
        record.timestamp,
        skew_seconds,
    )
    return True


def _start_live_capture(
    source: PacketSource,
) -> tuple[Queue[_CaptureMessage], Thread]:
    messages: Queue[_CaptureMessage] = Queue(maxsize=_CAPTURE_QUEUE_SIZE)
    worker = Thread(
        target=_produce_packets,
        args=(iter(source), messages),
        daemon=True,
    )
    worker.start()
    return messages, worker


def _stop_live_source(source: PacketSource) -> None:
    if isinstance(source, (LiveSource, SFlowSource)):
        source.stop()


def _produce_packets(
    records: Iterator[PacketRecord], messages: Queue[_CaptureMessage]
) -> None:
    dropped_packets = 0
    failure: Exception | None = None
    try:
        for record in records:
            try:
                messages.put_nowait(record)
            except Full:
                try:
                    messages.get_nowait()
                except Empty:
                    pass
                else:
                    dropped_packets += 1
                try:
                    messages.put_nowait(record)
                except Full:
                    dropped_packets += 1
    except Exception as error:
        failure = error
    finally:
        if failure is not None:
            dropped_packets += _enqueue_control_message(messages, failure)
        else:
            dropped_packets += _enqueue_control_message(messages, _END_OF_CAPTURE)
        if dropped_packets:
            logger.warning(
                "Dropped %d capture packets because the processing queue was full",
                dropped_packets,
            )


def _enqueue_control_message(
    messages: Queue[_CaptureMessage],
    message: Exception | _EndOfCapture,
) -> int:
    try:
        messages.put_nowait(message)
        return 0
    except Full:
        try:
            messages.get_nowait()
        except Empty:
            pass
        else:
            messages.put_nowait(message)
            return 1
        messages.put_nowait(message)
        return 0


def _evaluate(
    aggregator: TrafficAggregator,
    detector: AttackDetector,
    actions: list[Action],
    timestamp: float,
    exporter: PrometheusExporter | None = None,
    ml_detector: MLAnomalyDetector | None = None,
    on_update: UpdateCallback | None = None,
) -> None:
    metrics = aggregator.get_metrics(now=timestamp)
    if exporter is not None:
        exporter.update_hosts(metrics)
    events = detector.evaluate(metrics, timestamp=timestamp)
    if ml_detector is not None:
        events.extend(ml_detector.evaluate(metrics, timestamp=timestamp))
    events = _deduplicate_events(events)
    if on_update is not None:
        on_update(metrics, events, timestamp)
    for event in events:
        if exporter is not None:
            exporter.record_event(event)
        for action in actions:
            action.execute(event)


def _deduplicate_events(events: list[DetectionEvent]) -> list[DetectionEvent]:
    unique_events: list[DetectionEvent] = []
    seen: set[tuple[str, str, str]] = set()
    for event in events:
        if isinstance(event, RecoveryEvent):
            key = ("recovery", event.ip, event.recovered_attack_type)
        else:
            key = ("attack", event.ip, event.type)
        if key not in seen:
            seen.add(key)
            unique_events.append(event)
    return unique_events


def _build_actions(config: MinimonConfig, config_directory: Path) -> list[Action]:
    actions: list[Action] = []
    for configured_action in config.actions:
        if not configured_action.enabled:
            continue
        actions.append(
            _build_action(
                configured_action,
                config_directory,
                config.ban_duration_seconds,
            )
        )
    return actions


def _build_action(
    action: ActionConfig,
    config_directory: Path,
    ban_duration_seconds: int = 300,
) -> Action:
    settings = action.settings
    if action.name in {"firewall", "nftables"}:
        enforce = settings.get("enforce", False)
        if not isinstance(enforce, bool):
            raise ValueError("nftables action setting enforce must be a boolean")
        dry_run = settings.get("dry_run", not enforce)
        if not isinstance(dry_run, bool):
            raise ValueError("nftables action setting dry_run must be a boolean")
        allowlist = settings.get("allowlist", [])
        if not isinstance(allowlist, list) or any(
            not isinstance(entry, str) for entry in allowlist
        ):
            raise ValueError(
                "nftables action setting allowlist must be a list of strings"
            )
        max_rules = settings.get("max_rules", 100)
        if isinstance(max_rules, bool) or not isinstance(max_rules, int):
            raise ValueError("nftables action setting max_rules must be an integer")
        return NftablesAction(
            ban_duration_seconds,
            enforce=enforce,
            allowlist=allowlist,
            max_rules=max_rules,
            dry_run=dry_run,
        )

    dry_run = settings.get("dry_run", True)
    if not isinstance(dry_run, bool):
        raise ValueError(f"{action.name} action setting dry_run must be a boolean")

    if action.name == "log":
        level = settings.get("level", "INFO")
        if not isinstance(level, (str, int)) or isinstance(level, bool):
            raise ValueError("log action setting level must be a name or integer")
        return LogAction(level=level, dry_run=dry_run)
    if action.name == "script":
        script = settings.get("script")
        if not isinstance(script, str) or not script.strip():
            raise ValueError("script action requires a non-empty script setting")
        script_path = Path(script)
        if not script_path.is_absolute():
            script_path = config_directory / script_path
        timeout = _timeout_setting(settings.get("timeout_seconds", 30.0))
        return ScriptAction(script_path, dry_run=dry_run, timeout_seconds=timeout)
    if action.name == "webhook":
        url = settings.get("url")
        if not isinstance(url, str):
            raise ValueError("webhook action requires a URL setting")
        timeout = _timeout_setting(settings.get("timeout_seconds", 5.0))
        return WebhookAction(url, dry_run=dry_run, timeout_seconds=timeout)
    raise ValueError(f"unsupported action {action.name!r}")


def _timeout_setting(value: object) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ValueError("timeout_seconds must be a positive number")
    timeout = float(value)
    if not math.isfinite(timeout) or timeout <= 0:
        raise ValueError("timeout_seconds must be a positive number")
    return timeout


def _render_table(metrics: dict[str, HostMetrics]) -> Table:
    table = Table(title="minimon live traffic")
    table.add_column("Destination IP", style="cyan")
    table.add_column("Packets/sec", justify="right")
    table.add_column("Mbps", justify="right")
    table.add_column("Flows/sec", justify="right")

    top_hosts = sorted(
        metrics.items(),
        key=lambda item: (
            item[1].packets_per_second,
            item[1].megabits_per_second,
        ),
        reverse=True,
    )[:10]
    if not top_hosts:
        table.add_row("No monitored traffic", "-", "-", "-")
    else:
        for host, rates in top_hosts:
            table.add_row(
                host,
                f"{rates.packets_per_second:,.1f}",
                f"{rates.megabits_per_second:,.3f}",
                f"{rates.flows_per_second:,.1f}",
            )
    return table


def main() -> None:
    """Run the Typer application."""
    logging.basicConfig(level=logging.INFO)
    app()


if __name__ == "__main__":
    main()
