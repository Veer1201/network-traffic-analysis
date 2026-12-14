"""
pcap_analyzer.py - a small command-line tool that reads a Wireshark capture
(.pcap file) and prints a plain-English report about it.

Usage:
    python pcap_analyzer.py summary <file.pcap>   # what's in the capture
    python pcap_analyzer.py tcp     <file.pcap>   # handshake, RTT, throughput
    python pcap_analyzer.py dns     <file.pcap>   # lookups, response times, CNAMEs
    python pcap_analyzer.py bgp     <file.pcap>   # BGP session + routing table

Add --charts to save PNG charts into the charts/ folder.

I wrote this to double-check what I was seeing in Wireshark's GUI and to
learn how the bytes of each protocol are actually laid out.
"""

import argparse
import os
import statistics
import struct
from collections import Counter, defaultdict

from scapy.all import ARP, DNS, IP, TCP, UDP, rdpcap

CHART_DIR = "charts"

# Well-known ports -> friendly names (used by the summary command)
PORT_NAMES = {
    53: "DNS", 80: "HTTP", 443: "HTTPS/TLS", 179: "BGP",
    5353: "mDNS", 1900: "SSDP", 67: "DHCP", 68: "DHCP", 123: "NTP",
}


# ---------------------------------------------------------------------------
# Small helpers
# ---------------------------------------------------------------------------

def tcp_payload_len(pkt):
    """Length of the TCP data, worked out from the IP header.

    I don't use len(pkt[TCP].payload) because small Ethernet frames get
    padded with zeros, which would count as fake 'data'.
    """
    ip = pkt[IP]
    return ip.len - ip.ihl * 4 - pkt[TCP].dataofs * 4


def flags(pkt):
    return str(pkt[TCP].flags)  # e.g. "S", "SA", "A", "PA", "FA"


def save_chart(fig, name):
    os.makedirs(CHART_DIR, exist_ok=True)
    path = os.path.join(CHART_DIR, name)
    fig.savefig(path, dpi=150, bbox_inches="tight")
    print(f"  [chart saved] {path}")


# ---------------------------------------------------------------------------
# 1. SUMMARY - what is in this capture?
# ---------------------------------------------------------------------------

def summary(packets):
    start, end = packets[0].time, packets[-1].time
    print(f"Packets : {len(packets)}")
    print(f"Duration: {float(end - start):.3f} s\n")

    protocols = Counter()
    talkers = Counter()  # bytes sent by each IP address
    for pkt in packets:
        if IP in pkt:
            talkers[pkt[IP].src] += len(pkt)
        if TCP in pkt or UDP in pkt:
            layer = pkt[TCP] if TCP in pkt else pkt[UDP]
            port = min(layer.sport, layer.dport)  # server port is usually the smaller one
            transport = "TCP" if TCP in pkt else "UDP"
            protocols[f"{transport}/{PORT_NAMES.get(port, port)}"] += 1
        elif ARP in pkt:
            protocols["ARP"] += 1
        elif IP in pkt:
            name = {1: "ICMP", 2: "IGMP"}.get(pkt[IP].proto, f"IP proto {pkt[IP].proto}")
            protocols[name] += 1
        else:
            protocols["Other (non-IP, e.g. STP)"] += 1

    print("Protocol breakdown:")
    for name, count in protocols.most_common():
        print(f"  {name:<28} {count:>5} pkts  ({100 * count / len(packets):.1f}%)")

    print("\nTop talkers (bytes sent):")
    for ip, nbytes in talkers.most_common(5):
        print(f"  {ip:<18} {nbytes:>9,} bytes")


# ---------------------------------------------------------------------------
# 2. TCP - handshake, RTT and throughput of the biggest connection
# ---------------------------------------------------------------------------

def tcp_analysis(packets, make_charts):
    tcp_pkts = [p for p in packets if IP in p and TCP in p]
    if not tcp_pkts:
        print("No TCP traffic found.")
        return

    # Pick the connection that carried the most bytes.
    def conn_key(p):
        a = (p[IP].src, p[TCP].sport)
        b = (p[IP].dst, p[TCP].dport)
        return tuple(sorted([a, b]))

    sizes = Counter()
    for p in tcp_pkts:
        sizes[conn_key(p)] += len(p)
    main = sizes.most_common(1)[0][0]
    conn = [p for p in tcp_pkts if conn_key(p) == main]

    # The side that sent the first SYN is the client.
    syn = next((p for p in conn if flags(p) == "S"), None)
    if syn is None:
        print("Handshake not in capture; can't tell who the client is.")
        return
    client = (syn[IP].src, syn[TCP].sport)
    server = (syn[IP].dst, syn[TCP].dport)
    synack = next(p for p in conn if flags(p) == "SA")
    t0 = syn.time

    print(f"Connection: {client[0]}:{client[1]}  ->  {server[0]}:{server[1]}")
    print(f"Packets in this connection: {len(conn)}\n")

    # --- Handshake ---
    print("3-way handshake:")
    print(f"  SYN      at {0:8.4f} s   client ISN = {syn[TCP].seq}")
    print(f"  SYN-ACK  at {float(synack.time - t0):8.4f} s   server ISN = {synack[TCP].seq}")
    print(f"  -> handshake RTT ~ {1000 * float(synack.time - t0):.1f} ms")
    opts = dict((k, v) for k, v in syn[TCP].options if isinstance(k, str))
    print(f"  Client options: MSS={opts.get('MSS')}, window scale={opts.get('WScale')}, "
          f"SACK allowed={'SAckOK' in opts}\n")

    # --- Walk through the data the client sent and the ACKs it got back ---
    isn = syn[TCP].seq
    sent = {}            # end-of-segment seq -> time first sent
    retransmitted = set()
    rtt_samples = []     # (time, rtt)
    seq_points = []      # (time, relative seq) for the sequence graph
    total_bytes = 0

    for p in conn:
        src = (p[IP].src, p[TCP].sport)
        length = tcp_payload_len(p)
        if src == client and length > 0:
            end = p[TCP].seq + length
            if end in sent:
                retransmitted.add(end)          # same bytes sent again
            else:
                sent[end] = p.time
                total_bytes += length
            seq_points.append((float(p.time - t0), p[TCP].seq - isn))
        elif src == server and "A" in flags(p):
            ack = p[TCP].ack
            # Karn's rule: don't measure RTT from retransmitted segments,
            # because we can't tell which copy the ACK is for.
            if ack in sent and ack not in retransmitted:
                rtt_samples.append((float(p.time - t0), float(p.time - sent[ack])))
                del sent[ack]  # only use each segment once

    # EstimatedRTT the way TCP does it: a moving average with alpha = 0.125
    est, estimated = None, []
    for t, sample in rtt_samples:
        est = sample if est is None else 0.875 * est + 0.125 * sample
        estimated.append((t, est))

    data_times = [t for t, _ in seq_points]
    duration = max(rtt_samples[-1][0] if rtt_samples else 0, data_times[-1]) - data_times[0]

    print("Data transfer (client -> server):")
    print(f"  Bytes sent          : {total_bytes:,}")
    print(f"  Data segments       : {len(seq_points)}")
    print(f"  Retransmissions     : {len(retransmitted)}")
    if rtt_samples:
        values = [r for _, r in rtt_samples]
        print(f"  RTT samples         : {len(values)} "
              f"(min {1000 * min(values):.1f} ms, median {1000 * statistics.median(values):.1f} ms, "
              f"max {1000 * max(values):.1f} ms)")
        print(f"  Final EstimatedRTT  : {1000 * est:.1f} ms")
    if duration > 0:
        print(f"  Transfer time       : {duration:.3f} s")
        print(f"  Average throughput  : {8 * total_bytes / duration / 1e6:.2f} Mbit/s")

    if make_charts:
        import matplotlib.pyplot as plt

        fig, ax = plt.subplots(figsize=(8, 4.5))
        ax.scatter([t for t, _ in seq_points], [s / 1000 for _, s in seq_points], s=8)
        ax.set_xlabel("Time since SYN (s)")
        ax.set_ylabel("Relative sequence number (KB)")
        ax.set_title("TCP sequence numbers over time - segments are sent in bursts, one per RTT")
        ax.grid(alpha=0.3)
        save_chart(fig, "tcp_sequence_graph.png")

        fig, ax = plt.subplots(figsize=(8, 4.5))
        ax.plot([t for t, _ in rtt_samples], [1000 * r for _, r in rtt_samples],
                "o", ms=3, label="SampleRTT")
        ax.plot([t for t, _ in estimated], [1000 * e for _, e in estimated],
                "-", lw=2, label="EstimatedRTT (alpha = 0.125)")
        ax.set_xlabel("Time since SYN (s)")
        ax.set_ylabel("RTT (ms)")
        ax.set_title("Round-trip time: raw samples vs. TCP's smoothed estimate")
        ax.legend()
        ax.grid(alpha=0.3)
        save_chart(fig, "tcp_rtt.png")


# ---------------------------------------------------------------------------
# 3. DNS - every lookup, how long it took, and what came back
# ---------------------------------------------------------------------------

RECORD_TYPES = {1: "A", 2: "NS", 5: "CNAME", 28: "AAAA", 15: "MX", 16: "TXT"}


def to_text(value):
    return value.decode().rstrip(".") if isinstance(value, bytes) else str(value)


def dns_analysis(packets, make_charts):
    pending = {}   # (transaction id, client port) -> (time, query name, query type)
    lookups = []

    for p in packets:
        # Normal DNS uses port 53. (mDNS on 5353 is local-network chatter; skip it.)
        if not (UDP in p and DNS in p and 53 in (p[UDP].sport, p[UDP].dport)):
            continue
        dns = p[DNS]
        if dns.qr == 0 and dns.qd:          # query
            q = dns.qd[0]
            pending[(dns.id, p[UDP].sport)] = (p.time, to_text(q.qname), q.qtype, p[IP].dst)
        elif dns.qr == 1:                   # response
            key = (dns.id, p[UDP].dport)
            if key not in pending:
                continue
            t_query, name, qtype, server = pending.pop(key)
            answers = []
            for rr in list(dns.an or []) + list(dns.ns or []) + list(dns.ar or []):
                answers.append((RECORD_TYPES.get(rr.type, rr.type), to_text(rr.rrname),
                                to_text(rr.rdata), rr.ttl))
            lookups.append({
                "time": float(t_query - packets[0].time),
                "name": name,
                "qtype": RECORD_TYPES.get(qtype, qtype),
                "server": server,
                "ms": 1000 * float(p.time - t_query),
                "answers": answers,
                "ips": [a[2] for a in answers if a[0] == "A"],
            })

    if not lookups:
        print("No DNS lookups found.")
        return

    # Which answered IPs did the computer actually open a TCP connection to?
    syn_targets = {p[IP].dst for p in packets if TCP in p and IP in p and flags(p) == "S"}

    print(f"DNS lookups: {len(lookups)}  (resolver: {', '.join(sorted({l['server'] for l in lookups}))})\n")
    for l in lookups:
        print(f"[{l['time']:6.3f} s] {l['qtype']:<5} {l['name']}   ({l['ms']:.1f} ms)")
        for rtype, owner, value, ttl in l["answers"]:
            print(f"      {rtype:<5} {owner} -> {value}   (TTL {ttl} s)")
        if l["qtype"] == "A":
            used = any(ip in syn_targets for ip in l["ips"])
            print(f"      TCP connection to this IP in capture? {'yes' if used else 'NO - looked up but never used'}")
        print()

    times = [l["ms"] for l in lookups]
    print(f"Response time: min {min(times):.1f} ms, median {statistics.median(times):.1f} ms, "
          f"max {max(times):.1f} ms")
    cname_count = sum(1 for l in lookups if any(a[0] == "CNAME" for a in l["answers"]))
    print(f"Lookups answered through a CNAME (alias, often a CDN): {cname_count}")

    if make_charts:
        import matplotlib.pyplot as plt

        fig, ax = plt.subplots(figsize=(8, 0.45 * len(lookups) + 1.2))
        names = [f"{l['name']} ({l['qtype']})" for l in lookups]
        ax.barh(names, times)
        ax.invert_yaxis()
        ax.set_xlabel("Response time (ms)")
        ax.set_title("How long each DNS lookup took")
        ax.grid(axis="x", alpha=0.3)
        save_chart(fig, "dns_response_times.png")


# ---------------------------------------------------------------------------
# 4. BGP - parse the messages by hand from the raw TCP bytes
# ---------------------------------------------------------------------------
# Every BGP message starts with a 19-byte header:
#   16 bytes marker (all 0xFF) | 2 bytes length | 1 byte type
# Types: 1 = OPEN, 2 = UPDATE, 3 = NOTIFICATION, 4 = KEEPALIVE

BGP_TYPES = {1: "OPEN", 2: "UPDATE", 3: "NOTIFICATION", 4: "KEEPALIVE"}
ATTR_NAMES = {1: "ORIGIN", 2: "AS_PATH", 3: "NEXT_HOP", 4: "MED", 5: "LOCAL_PREF"}


def parse_prefixes(data):
    """Prefixes are stored as: 1 byte length (e.g. 24) + only the bytes needed."""
    prefixes, i = [], 0
    while i < len(data):
        length = data[i]
        nbytes = (length + 7) // 8
        addr = data[i + 1:i + 1 + nbytes] + bytes(4 - nbytes)
        prefixes.append(f"{'.'.join(map(str, addr))}/{length}")
        i += 1 + nbytes
    return prefixes


def parse_update(body):
    withdrawn_len = struct.unpack("!H", body[0:2])[0]
    withdrawn = parse_prefixes(body[2:2 + withdrawn_len])
    pos = 2 + withdrawn_len
    attr_len = struct.unpack("!H", body[pos:pos + 2])[0]
    attrs_raw = body[pos + 2:pos + 2 + attr_len]
    nlri = parse_prefixes(body[pos + 2 + attr_len:])

    attrs, i = {}, 0
    while i < len(attrs_raw):
        flag, code = attrs_raw[i], attrs_raw[i + 1]
        if flag & 0x10:  # "extended length" bit -> 2-byte length
            length = struct.unpack("!H", attrs_raw[i + 2:i + 4])[0]
            i += 4
        else:
            length = attrs_raw[i + 2]
            i += 3
        value = attrs_raw[i:i + length]
        i += length
        name = ATTR_NAMES.get(code, f"attr{code}")
        if code == 1:
            attrs[name] = {0: "IGP", 1: "EGP", 2: "INCOMPLETE"}.get(value[0])
        elif code == 2 and value:
            count = value[1]
            attrs[name] = list(struct.unpack(f"!{count}H", value[2:2 + 2 * count]))
        elif code == 3:
            attrs[name] = ".".join(map(str, value))
        elif code in (4, 5):
            attrs[name] = struct.unpack("!I", value)[0]
    return withdrawn, attrs, nlri


def bgp_analysis(packets, make_charts):
    messages = []  # (time, sender, type, details)
    t0 = packets[0].time
    for p in packets:
        if not (TCP in p and 179 in (p[TCP].sport, p[TCP].dport)):
            continue
        data = bytes(p[TCP].payload)[:tcp_payload_len(p)]
        i = 0
        while i + 19 <= len(data):          # one TCP segment can hold several messages
            length, mtype = struct.unpack("!HB", data[i + 16:i + 19])
            body = data[i + 19:i + length]
            messages.append((float(p.time - t0), p[IP].src, mtype, body))
            i += length

    if not messages:
        print("No BGP messages found (BGP runs on TCP port 179).")
        return

    routes = {}       # prefix -> attributes (the routing table we learn)
    keepalives = defaultdict(list)
    print("BGP message timeline:")
    for t, sender, mtype, body in messages:
        name = BGP_TYPES.get(mtype, mtype)
        line = f"  [{t:7.3f} s] {sender:<15} {name}"
        if mtype == 1:
            version, my_as, hold, bgp_id = struct.unpack("!BHH4s", body[:9])
            line += f"  AS {my_as}, hold time {hold} s, router ID {'.'.join(map(str, bgp_id))}"
        elif mtype == 2:
            withdrawn, attrs, nlri = parse_update(body)
            for prefix in nlri:
                routes[prefix] = attrs
            for prefix in withdrawn:
                routes.pop(prefix, None)
            if nlri:
                line += f"  announce {', '.join(nlri)}  AS_PATH {attrs.get('AS_PATH')}  LOCAL_PREF {attrs.get('LOCAL_PREF')}"
            if withdrawn:
                line += f"  WITHDRAW {', '.join(withdrawn)}"
        elif mtype == 3:
            line += f"  error code {body[0]}, subcode {body[1]}"
            if body[0] == 6:
                line += "  (Cease - session closed on purpose)"
        elif mtype == 4:
            keepalives[sender].append(t)
        print(line)

    print("\nKeepalive interval per router:")
    for sender, times in keepalives.items():
        gaps = [b - a for a, b in zip(times, times[1:]) if b - a > 1]  # ignore start-up burst
        if gaps:
            print(f"  {sender}: every ~{statistics.mean(gaps):.1f} s")

    print("\nRoutes still valid at the end of the capture:")
    for prefix, attrs in sorted(routes.items()):
        print(f"  {prefix:<18} via {attrs.get('NEXT_HOP')}  AS_PATH {attrs.get('AS_PATH')}  "
              f"LOCAL_PREF {attrs.get('LOCAL_PREF')}")

    if make_charts:
        import matplotlib.pyplot as plt

        fig, ax = plt.subplots(figsize=(8, 3.2))
        senders = sorted({m[1] for m in messages})
        markers = {2: ("s", "UPDATE"), 4: ("|", "KEEPALIVE"), 1: ("o", "OPEN"), 3: ("X", "NOTIFICATION")}
        for mtype, (marker, label) in markers.items():
            pts = [(t, senders.index(s)) for t, s, mt, _ in messages if mt == mtype]
            if pts:
                ax.scatter([x for x, _ in pts], [y for _, y in pts], marker=marker, s=80, label=label)
        ax.set_yticks(range(len(senders)))
        ax.set_yticklabels(senders)
        ax.set_ylim(-0.6, len(senders) - 0.4)
        ax.set_xlabel("Time (s)")
        ax.set_title("BGP session: messages sent by each router")
        ax.legend(loc="upper center", ncol=4, fontsize=8, bbox_to_anchor=(0.5, -0.25))
        ax.grid(axis="x", alpha=0.3)
        save_chart(fig, "bgp_timeline.png")


# ---------------------------------------------------------------------------

def main():
    parser = argparse.ArgumentParser(description="Plain-English reports from .pcap files")
    parser.add_argument("command", choices=["summary", "tcp", "dns", "bgp"])
    parser.add_argument("pcap", help="path to a .pcap file")
    parser.add_argument("--charts", action="store_true", help="save PNG charts to charts/")
    args = parser.parse_args()

    packets = rdpcap(args.pcap)
    print(f"=== {args.command.upper()} report for {os.path.basename(args.pcap)} ===\n")
    if args.command == "summary":
        summary(packets)
    elif args.command == "tcp":
        tcp_analysis(packets, args.charts)
    elif args.command == "dns":
        dns_analysis(packets, args.charts)
    else:
        bgp_analysis(packets, args.charts)


if __name__ == "__main__":
    main()
