from scapy.all import rdpcap, IP
from collections import Counter
p = rdpcap("synthetic_traffic.pcap")
t0 = float(p[0].time)
c = Counter()
for x in p:
    if IP in x:
        c[(x[IP].dst, int(float(x.time) - t0))] += 1
print("duration (s):", round(float(p[-1].time) - t0, 2))
for (dst, sec), n in c.most_common(5):
    print(dst, "second", sec, "->", n, "packets")