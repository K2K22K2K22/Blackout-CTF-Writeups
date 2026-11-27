# Burning Inside

| Field | Value |
|---|---|
| Event | Blackout CTF |
| Category | Steganography / Image Metadata |
| Artifacts | `why.jpg`, `burning.jpg` |
| Points | 100 |

## Overview

The clue suggests that information is hidden in the images. Each JPEG contains an encoded fragment in its EXIF `ImageDescription` field. The fragments use different encodings and must be joined in the correct order.

## Solution

### 1. Inspect both files

```bash
file why.jpg burning.jpg
```

The file output exposes an unusual `ImageDescription` value in each image:

```text
why.jpg:     ImageDescription=L4YW4NJRMQZX2===
burning.jpg: ImageDescription=bmV4e2J1cm4xbjY=
```

### 2. Read the metadata

```bash
exiftool why.jpg burning.jpg
```

The metadata confirms the two values:

```text
why.jpg
Image Description : L4YW4NJRMQZX2===

burning.jpg
Image Description : bmV4e2J1cm4xbjY=
```

### 3. Decode each fragment

The value from `burning.jpg` is Base64:

```bash
echo 'bmV4e2J1cm4xbjY=' | base64 -d
```

Output:

```text
nex{burn1n6
```

The value from `why.jpg` uses the Base32 alphabet:

```python
import base64

value = "L4YW4NJRMQZX2==="
print(base64.b32decode(value).decode())
```

Output:

```text
_1n51d3}
```

### 4. Join the fragments

The first fragment starts the flag and the second closes it:

```text
burning.jpg  -> nex{burn1n6
why.jpg      -> _1n51d3}
```

Combined:

```text
nex{burn1n6_1n51d3}
```

### 5. Check for other embedded data

```bash
binwalk why.jpg burning.jpg
strings -n 6 why.jpg burning.jpg
```

The recorded checks found no appended archive or secondary file payload. The metadata values provide the complete solution path.

## Flag

```text
nex{burn1n6_1n51d3}
```
