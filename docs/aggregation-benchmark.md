# Aggregation throughput benchmark

Run: `1,000,000` synthetic `PacketRecord`s through
`TrafficAggregator.add_packet` in one process. Records span
`100.0` simulated seconds and target 254 monitored
IPv4 hosts. Throughput includes record construction. Memory is measured in a
separate pass with Python `tracemalloc`; it excludes native allocations and is
not process RSS. Results vary by machine and Python build.

| Python | Platform | Packets | Hosts | Throughput (pps) | Retained (MiB) | Peak (MiB) |
| --- | --- | ---: | ---: | ---: | ---: | ---: |
| 3.13.14 | Windows-11-10.0.26300-SP0 | 1,000,000 | 254 | 62,670 | 3.93 | 4.18 |
