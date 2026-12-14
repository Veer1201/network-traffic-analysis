# DNS: a web page load and some manual lookups

**Captures:**
- `dnsWeb.pcap`: 560 packets, a browser loading a web page
- `dnsLookup.pcap`: 52 packets, manual `nslookup`-style queries plus normal background traffic

Full tool output: [`dns_dnsWeb.txt`](../sample_output/dns_dnsWeb.txt), [`dns_dnsLookup.txt`](../sample_output/dns_dnsLookup.txt)

## Wireshark filters I used

| Filter | Why |
|---|---|
| `udp.port == 53` | real DNS only (plain `dns` also shows mDNS, the local-network chatter) |
| `dns.flags.response == 1` | just the answers |
| `dns.cname` | answers that go through an alias |
| `dns.time` | how long each answer took |
| `tcp.flags.syn == 1 && tcp.flags.ack == 0` | new connections, to see which lookups were actually used |

## Findings

### 1. Lookups are fast and go through one resolver
![DNS response times](../charts/dns_response_times.png)

- All queries went to one public **recursive resolver** (`208.67.222.222`). The laptop asks it, and it does the legwork.
- Response times were **15–31 ms**, with a median of 18 ms on the page load.
- Every query had "recursion desired" set, and every answer said "recursion available". No answer was **authoritative**, because the resolver was answering for someone else's domain.

### 2. CDNs hide behind CNAME chains
3 of the 8 page-load lookups didn't get an IP directly. They got an **alias (CNAME)** first:

| Asked for | Alias chain | Final IP TTL |
|---|---|---|
| `maxcdn.bootstrapcdn.com` | → `…hwcdn.net` (Highwinds CDN) | 65 s |
| `www.pearson.com` | → `…edgekey.net` → `…akamaiedge.net` (Akamai) | 13 s |
| `www.amazon.com` | → `…amazon.com` → `…cloudfront.net` (CloudFront) | 16 s |

The university's own server (`gaia.cs.umass.edu`) has a TTL of **21,600 s (6 hours)**. CDNs keep TTLs tiny so they can quickly send you to a different, closer or less busy server.

### 3. Lookups the browser never used
`www.pearson.com`, `www.vitalsource.com`, `redshelf.com` and `www.amazon.com` were all resolved **within 20 ms of each other**, but the laptop **never opened a connection** to any of them. They're most likely links on the page, and the browser **pre-resolved them (DNS prefetching)** in case I clicked one.

### 4. A connection started *before* its DNS answer arrived
The first TCP SYN to `gaia.cs.umass.edu` went out **1.5 ms before** the DNS query for it. Connections to the two CDNs also started before their DNS answers came back. So the browser must already have had those addresses **cached**. The lookups were most likely background refreshes, not something the page load was waiting on.

### 5. Asking for name servers (the `nslookup` capture)
- An **NS query** for `umass.edu` returned 3 name servers (`ns1`, `ns2`, `ns3`). The answer also included their IP addresses in the "additional" section (**glue records**), which saves a second lookup.
- `ns3` is in a different address block (`128.103.x.x`) from the other two (`128.119.x.x`). Spreading name servers across networks is a common way to avoid one outage taking out the whole domain.
- One lookup (`cc-api-data.adobe.io`) returned **8 IP addresses**: DNS-based load balancing. The laptop connected to one of them about 1 ms after the answer came back.

### 6. Most packets weren't DNS
Only 6 of the 52 packets in `dnsLookup.pcap` were DNS. The rest was background noise: Spanning Tree from a switch, SSDP/UPnP announcements from the router, mDNS from Macs, IGMP, and a TLS connection to Zoom. This is why good filters matter.
