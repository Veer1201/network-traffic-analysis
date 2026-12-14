# Network Traffic Analysis: TCP, DNS and BGP with Wireshark + Python

I took a close look at four packet captures in Wireshark (a TCP file upload, two DNS sessions and a BGP router session). Then I wrote a small Python tool that reads the same `.pcap` files and reports what's going on, so I could check my Wireshark observations against my own code.

This started with the Wireshark labs in my Data Communications and Networking course (CMPT 371, SFU, Fall 2026). I kept going after the labs: I wrote the analyzer, made the charts and dug into a few things the labs didn't ask about.

## What's in here

| Folder | What it is |
|---|---|
| [`analyzer/pcap_analyzer.py`](analyzer/pcap_analyzer.py) | The Python tool (one file, uses Scapy + Matplotlib) |
| [`analysis/`](analysis/) | My write-up for each protocol: what I found and the Wireshark filters I used |
| [`charts/`](charts/) | Charts made by the tool |
| [`sample_output/`](sample_output/) | The tool's full text output for each capture |
| [`captures/`](captures/) | Where the traces come from (the `.pcap` files aren't committed) |

## Highlights

**TCP (uploading a ~150 KB file over HTTP)**
- Handshake RTT was 25 ms. Across 69 measurements, the median RTT was 28.2 ms.
- You can see **slow start** happen: the sender's bursts grow 3 → 6 → 12 segments, one burst per round trip.
- Each segment carries 1448 bytes, not the 1460-byte MSS. The missing 12 bytes go to the TCP timestamp option.
- No retransmissions. Average throughput was about 6.6 Mbit/s.

![TCP sequence graph](charts/tcp_sequence_graph.png)

**DNS (a web page load and some manual lookups)**
- Lookups took 15–31 ms through a public recursive resolver.
- 3 of 8 lookups went through **CNAME chains to CDNs** (Akamai, CloudFront, Highwinds). The CDN records had very short TTLs (13–65 s), while the university's own server had 6 hours.
- 4 domains were looked up but **never connected to**. Most likely this is the browser pre-resolving links on the page (DNS prefetching).

**BGP (a session between two routers in different autonomous systems)**
- Followed the whole session: TCP handshake on port 179 → OPEN → KEEPALIVE → UPDATEs → a withdrawal → NOTIFICATION (Cease) → close.
- KEEPALIVEs came every 30 s, which is exactly the 90 s hold time ÷ 3.
- I parsed the BGP messages **byte by byte** in Python (no BGP library) and rebuilt the final routing table.

![BGP timeline](charts/bgp_timeline.png)

## Run it yourself

```bash
pip install -r requirements.txt
python analyzer/pcap_analyzer.py summary path/to/capture.pcap
python analyzer/pcap_analyzer.py tcp     path/to/capture.pcap --charts
python analyzer/pcap_analyzer.py dns     path/to/capture.pcap --charts
python analyzer/pcap_analyzer.py bgp     path/to/capture.pcap --charts
```

Charts are saved to `charts/`.

It works on any `.pcap`. Try it on a capture of your own browsing.

## How I checked my work

I compared the tool's numbers with Wireshark (and `tshark`, the command-line version) for every capture. Total bytes, retransmission counts and DNS response times all match. The median RTT matches Wireshark's `tcp.analysis.ack_rtt` to within 0.1 ms. My tool reports a few fewer RTT samples (69 vs. 72) because it only times an ACK that lines up exactly with the end of one segment.

## What I learned

- How a TCP connection actually ramps up, and why the RTT you measure jumps around while TCP's smoothed estimate stays steady.
- How much of DNS is CDNs steering you to a nearby server, and how a browser does lookups you never asked for.
- How BGP keeps a session alive and how routes get added and withdrawn. Also, that a protocol is really just a fixed layout of bytes you can read yourself.

## Tools

Wireshark, tshark, Python 3, Scapy, Matplotlib
