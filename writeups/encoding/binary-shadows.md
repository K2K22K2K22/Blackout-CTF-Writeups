# Binary Shadows

| Field | Value |
|---|---|
| Event | Blackout CTF |
| Category | Encoding |
| Artifact | `shadows.txt` |
| Points | 200 |

## Overview

The supplied file contains a single line made from two symbols: `-` and `_`. Interpreting them as binary digits and grouping the result into bytes reveals the message.

## Solution

### 1. Inspect the file

```bash
file shadows.txt
cat shadows.txt
```

The content uses only `-` and `_`, which suggests a two-symbol encoding.

### 2. Map the symbols to bits

The mapping that produces readable text is:

- `-` represents `1`
- `_` represents `0`

The displayed ciphertext contains 168 symbols, which divides evenly into 21 groups of 8 bits.

### 3. Decode the bytes

```python
from pathlib import Path

encoded = Path("shadows.txt").read_text().strip()

if not encoded or set(encoded) - {"-", "_"}:
    raise ValueError("Unexpected characters in input")

bits = encoded.replace("-", "1").replace("_", "0")
if len(bits) % 8:
    raise ValueError("Bit stream length is not divisible by 8")

message = bytes(
    int(bits[offset:offset + 8], 2)
    for offset in range(0, len(bits), 8)
).decode("ascii")

print(message)
```

Output:

```text
nex{81N4rYD45HC1PH3r}
```

Reversing the mapping does not produce readable text.

## Flag

```text
nex{81N4rYD45HC1PH3r}
```

## Reproduction note

The original notes mention `wc -c` returning 171 bytes, but the ciphertext line included in those notes is 168 symbols long (169 bytes when followed by one newline). The decoded 168-bit stream is internally consistent and produces the flag above. Recheck the original challenge file before publishing an exact file-size claim.
