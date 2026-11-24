# Changelog

Notable changes to minimon are recorded here.

## Unreleased

- Bound live-capture and dispatch queues; under sustained overload, discard
  oldest queued packets and log the number dropped instead of allowing memory
  use to grow without limit.
- Bind NetFlow v5 and sFlow collectors to loopback by default. Remote exporters
  require an explicit `--netflow-address` or `--sflow-address`.
- Ignore and log malformed synchronous UDP collector datagrams so one invalid
  packet does not terminate capture; summarize NetFlow queue overflow once per
  datagram.
- Validate packet records before mutating aggregation totals, and avoid
  re-parsing repeated destination addresses or scanning every bucket for every
  packet.
- Skip empty one-second windows over sparse pcap timestamp gaps during replay
  and ML baseline preparation.
- Document the data flow with a Mermaid architecture diagram in the README.
