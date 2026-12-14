# TCP: uploading a file over HTTP

**Capture:** `tcpUpload.pcap`, 180 packets over 0.215 s
**What happens:** a laptop (`192.168.1.114`) uploads a ~150 KB text file to a web server (`gaia.cs.umass.edu`, `128.119.245.12`) with an HTTP `POST`, and the server replies `200 OK`.

Full tool output: [`sample_output/tcp_tcpUpload.txt`](../sample_output/tcp_tcpUpload.txt)

## Wireshark filters I used

| Filter | Why |
|---|---|
| `tcp.stream == 0` | only this one connection |
| `tcp.flags.syn == 1` | the handshake packets |
| `tcp.analysis.retransmission` | check for lost/resent data (none) |
| `tcp.analysis.ack_rtt` | Wireshark's own RTT measurement, to compare with my tool |
| Statistics → TCP Stream Graphs → Stevens | the sequence-number graph |

## Findings

### 1. The handshake
- SYN → SYN-ACK took **25.0 ms**, which is roughly one round trip to the server.
- In the SYN, the client asked for **MSS 1460** (biggest chunk of data per segment), **window scaling ×64**, and **SACK** (selective ACKs). The server replied with scaling ×128.

### 2. Why segments are 1448 bytes, not 1460
105 of the 106 data segments carry exactly **1448 bytes**. Each one also has a 12-byte **TCP timestamp option**, and that comes out of the 1460-byte budget: 1460 − 12 = 1448.

### 3. Slow start is visible
![sequence graph](../charts/tcp_sequence_graph.png)

The data leaves in **bursts**, about one burst per round trip. The first bursts are **3 → 6 → 12 segments**, doubling each time. That's TCP slow start: the congestion window grows every time ACKs come back. Later the bursts get less regular, because the sender just sends more whenever ACKs arrive ("ACK clocking").

### 4. RTT: raw samples vs. TCP's estimate
![RTT chart](../charts/tcp_rtt.png)

- **69 RTT samples**: min 20.0 ms, median 28.2 ms, max 48.9 ms
- TCP doesn't use each sample directly. It keeps a moving average: `EstimatedRTT = 0.875 × EstimatedRTT + 0.125 × SampleRTT`. The orange line shows it smoothing out the jumpy samples.
- Near the end, the RTT climbs toward 40–49 ms. My guess is that the bigger bursts are starting to queue up somewhere on the path.
- I skip RTT samples from retransmitted segments (**Karn's rule**), because you can't tell which copy an ACK belongs to. There weren't any retransmissions here, but the code handles it.

### 5. Throughput and health
- **153,425 bytes** sent in **0.187 s**, about **6.6 Mbit/s**
- **0 retransmissions, 0 duplicate ACKs.** A clean path.
- The server's advertised receive window grew from **31,872 to 194,816 bytes**, so the receiver never slowed the sender down.
- Most server ACKs (41 of 69) acknowledge one segment. The rest are **cumulative ACKs** that cover 2–4 segments at once, which is one ACK confirming everything up to that byte.

## Checking against Wireshark
Wireshark's `tcp.analysis.ack_rtt` gives a median of 28.19 ms; my tool gives 28.2 ms. Byte counts match the final ACK number (153,426 = 153,425 bytes + 1 for the SYN).
