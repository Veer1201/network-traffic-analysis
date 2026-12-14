# Captures

The `.pcap` files are not in this repo on purpose.

| File | What it is | Source |
|---|---|---|
| `tcpUpload.pcap` | HTTP POST upload over TCP | course trace (Wireshark labs that come with Kurose & Ross, *Computer Networking: A Top-Down Approach*) |
| `dnsWeb.pcap` | browser page load with DNS lookups | same as above |
| `dnsLookup.pcap` | manual DNS queries | same as above |
| `bgpSession.pcap` | eBGP session between two lab routers | course-provided trace |

Real captures can include addresses and device names, so I keep them out of public repos.

To try the analyzer, put any `.pcap` here, for example a short capture of your own browsing from Wireshark, and run:

```bash
python analyzer/pcap_analyzer.py summary captures/your_file.pcap
```
