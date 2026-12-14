# BGP: a session between two routers

**Capture:** `bgpSession.pcap`, 20 packets over 90 s
**What happens:** two routers in different **autonomous systems (AS)**, AS 64512 at `198.51.100.1` and AS 64513 at `198.51.100.2`, set up an external BGP (eBGP) session, exchange routes, withdraw one route and then shut down.

The AS numbers are from the private range, and the IPs are from ranges reserved for documentation. So this is a lab-built session, not real internet traffic.

Full tool output: [`sample_output/bgp_bgpSession.txt`](../sample_output/bgp_bgpSession.txt)

## Wireshark filters I used

| Filter | Why |
|---|---|
| `bgp` | all BGP messages |
| `bgp.type == 2` | only UPDATEs (route changes) |
| `bgp.type == 3` | the NOTIFICATION (error / shutdown) |
| `tcp.port == 179` | includes the TCP handshake and close |

## Findings

### 1. The session lifecycle
![BGP timeline](../charts/bgp_timeline.png)

1. **TCP handshake** on port 179. BGP needs reliable delivery, so it runs on TCP.
2. **OPEN** from each side: AS number, hold time **90 s**, router ID, and capabilities (multiprotocol, route refresh, 4-byte AS numbers).
3. **KEEPALIVE** from each side confirms the OPEN, and the session is up.
4. **UPDATEs** from AS 64513 announce 5 prefixes.
5. KEEPALIVEs every **30 s**.
6. At 90 s, one prefix is **withdrawn**. Then AS 64512 sends a **NOTIFICATION: Cease / Administrative Shutdown** (a deliberate, clean shutdown) and TCP closes with FIN.

### 2. Keepalive timing
KEEPALIVEs come every **30.0 s** on both routers. That's the 90 s hold time ÷ 3, the usual rule. If 90 s pass with no message, the neighbor declares the session dead.

### 3. The routes
| Prefix | AS_PATH | LOCAL_PREF |
|---|---|---|
| 203.0.113.0/24 | 64513 64520 | 100 |
| 198.51.100.0/24 | 64513 64521 | 100 |
| 192.0.2.0/24 | 64513 64521 | 100 (withdrawn at 90 s) |
| 203.0.113.128/25 | 64513 64522 | 150 |
| 192.0.2.128/25 | 64513 64523 | 150 |

- Every AS_PATH starts with **64513**, the neighbor that sent it, and ends with the AS where the route **originates**.
- The two **/25s are more specific** than the /24s they sit inside. Routers use **longest prefix match**, so traffic to `203.0.113.200` follows the /25 route, even though the /24 also covers it.
- After the withdrawal of `192.0.2.0/24`, the more specific `192.0.2.128/25` is **still there**. So addresses .128–.255 stay reachable, but .0–.127 don't. I only spotted this by rebuilding the routing table in code.

### 4. TTL = 1
Every packet has an IP **TTL of 1**. eBGP neighbors are normally directly connected, so TTL 1 stops BGP packets from being accepted from further away. (Wireshark flags this as a note.)

### 5. Several BGP messages in one TCP segment
Packet 10 holds **4 BGP messages** back to back (KEEPALIVE, UPDATE, UPDATE, KEEPALIVE). TCP is a byte stream, so my parser reads the 19-byte header, uses its length field to jump to the next message, and repeats.

### 6. Something odd I noticed
The path attributes ORIGIN, AS_PATH and NEXT_HOP have flag byte **0x80** ("optional, non-transitive"). By the BGP spec (RFC 4271), these are **well-known** attributes, which should be marked **0x40** ("transitive"). Wireshark decodes them fine, but a real router would likely reject them. This fits with the trace being generated for the lab rather than captured from real routers.

## How the parser works (short version)
Every BGP message starts with: 16 bytes of `0xFF` (marker) → 2-byte length → 1-byte type. For an UPDATE, the body is: withdrawn-routes length → withdrawn prefixes → attributes length → attributes → announced prefixes. Each prefix is stored as one length byte (like 24) followed by only as many address bytes as needed (3 for a /24). The parser in `pcap_analyzer.py` reads exactly that, using Python's `struct` module.
