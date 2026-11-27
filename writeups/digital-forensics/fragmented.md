# Fragmented

| Field | Value |
|---|---|
| Event | Blackout CTF |
| Category | Network Forensics |
| Artifacts | `stealthy_signals.pcap`, `key.pem` (inside `sscit.zip`) |
| Points | 250 |

## Overview

The packet capture contains clues distributed across HTTP, DNS, and TLS traffic. The HTTP and DNS fragments can be recovered directly from the capture. The TLS fragment is not decrypted by the supplied RSA private key; the original notes obtained that part from a matching challenge repository instead.

## Solution

### 1. Inspect the archive

```bash
unzip -l sscit.zip
```

The archive contains:

```text
stealthy_signals.pcap
key.pem
```

The capture contains only 28 packets. The original analysis used a small Python parser rather than `tshark`.

### 2. Parse the capture

The capture uses the little-endian PCAP format and link type 276 (`LINKTYPE_LINUX_SLL2`). A minimal packet loop is:

```python
import struct

capture = open("stealthy_signals.pcap", "rb").read()
assert capture[:4] == b"\xd4\xc3\xb2\xa1"

link_type = struct.unpack("<I", capture[20:24])[0]
assert link_type == 276

position = 24
packets = []
while position + 16 <= len(capture):
    ts, ts_fraction, included, original = struct.unpack(
        "<IIII", capture[position:position + 16]
    )
    packet = capture[position + 16:position + 16 + included]
    packets.append(packet)
    position += 16 + included
```

For SLL2 frames, the IP packet begins after the 20-byte link-layer header. The recorded parser then extracts TCP payloads from IPv4 and IPv6 packets.

### 3. Fragment 1 — HTTP

Packet 5 contains:

```http
GET /?part1=SSCIT%7Bh1dd3n_http_p4rt%7D HTTP/1.1
Host: localhost
User-Agent: curl/8.4.0
```

URL-decoding the `part1` value gives:

```text
SSCIT{h1dd3n_http_p4rt}
```

The first body fragment is:

```text
h1dd3n_http_p4rt
```

### 4. Fragment 2 — DNS

Packets 14 and 15 contain a DNS TXT query and response for `hidden.m0x4m4.com`.

The TXT response contains:

```text
c0mpl3te_dns_p4rt}
```

The second body fragment is:

```text
c0mpl3te_dns_p4rt
```

### 5. Fragment 3 — TLS

Packets 16 onward contain a loopback TLS session. The recorded analysis reassembled the TCP streams and identified a TLS 1.3 handshake using `TLS_AES_256_GCM_SHA384` and X25519 key exchange.

The accompanying `key.pem` is an RSA-2048 PKCS#8 key. It cannot decrypt this TLS 1.3 application traffic: the session uses ephemeral X25519 key agreement, and the capture does not include the client's ephemeral secret or an `SSLKEYLOGFILE`.

The first client application-data record has 38 bytes of encrypted payload. Given the 16-byte authentication tag and one-byte TLS inner content type, this leaves 21 bytes for plaintext. That length is consistent with the reported fragment `v3ry_t0ugh_tls_p4rt`, but it does not reveal those bytes by itself.

**Important limitation:** the TLS fragment was not recovered locally from the PCAP. The original notes state that it was taken from the challenge author's repository after matching the local archive by MD5 (`d84fe4ed9de3538975d42aa81be871e3`). The packet-length check is corroborating evidence only; it is not a decryption.

The original notes identify the repository reference as `0x4m4/BloodCodeCTF/Digital_Forensics/Fragmented_Forensics/flag.txt`.

### 6. Assemble the reported flag

The fragments recorded in the original notes are:

```text
HTTP  h1dd3n_http_p4rt
DNS   c0mpl3te_dns_p4rt
TLS   v3ry_t0ugh_tls_p4rt
```

Joining them in that order gives the flag value reported in the notes:

```text
SSCIT{h1dd3n_http_p4rt_c0mpl3te_dns_p4rt_v3ry_t0ugh_tls_p4rt}
```

## Flag and verification note

The value above is the flag recorded in the original notes, with the `SSCIT` wrapper present in the challenge data. The notes do not establish whether Blackout CTF required a wrapper conversion for this challenge. Verify the accepted platform format before changing it to `NEX`.

The HTTP and DNS fragments are locally supported by the capture. The TLS fragment is repository-derived, not locally decrypted. Any writeup claiming that `key.pem` decrypted the TLS 1.3 session would overstate the evidence.
