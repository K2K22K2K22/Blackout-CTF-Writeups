# Hidden Message

| Field | Value |
|---|---|
| Event | Blackout CTF |
| Category | Steganography |
| Artifact | `case.jpg` |
| Points | 80 |

## Overview

The JPEG does not expose useful data through its metadata or appended-file structure. The payload is embedded using Steghide and protected by a passphrase.

## Solution

### 1. Triage the image

```bash
file case.jpg
binwalk case.jpg
strings -n 6 case.jpg | head
```

The image is a standard JFIF JPEG. The recorded inspection found no EXIF data, no appended archive, and no obvious plaintext in the file strings.

A Pillow check also showed an empty EXIF dictionary and only basic JFIF information. The image is grayscale data stored in RGB channels.

### 2. Rule out straightforward image-domain clues

The original analysis checked pixel bit planes and JPEG DCT coefficients. It did not find a readable flag in those scans. The JPEG uses standard-looking quantization tables, and visual adjustments did not reveal a hidden message.

These checks narrowed the likely route to a tool-based payload rather than a visible or simple LSB message.

### 3. Recover the Steghide passphrase

StegSeek was used with the `rockyou.txt` wordlist:

```bash
stegseek --threads 8 case.jpg rockyou.txt
```

The tool reported:

```text
[i] Found passphrase: "sunshine"
[i] Original filename: "new_message.txt".
[i] Extracting to "case.jpg.out".
```

### 4. Read the extracted message

```bash
cat case.jpg.out
```

Literal extracted content:

```text
nex{dnuofgsmneddiH}
```

The text inside the braces is reversed. Reversing that portion gives:

```python
payload = "nex{dnuofgsmneddiH}"
print("nex{" + payload[4:-1][::-1] + "}")
```

Output:

```text
nex{Hiddenmsgfound}
```

## Flag and verification note

The original notes identify the readable interpretation as the intended flag:

```text
nex{Hiddenmsgfound}
```

The extracted bytes, however, literally contain:

```text
nex{dnuofgsmneddiH}
```

These are not identical strings. Confirm which value the event validator accepted before labelling the readable interpretation as the submitted flag.
