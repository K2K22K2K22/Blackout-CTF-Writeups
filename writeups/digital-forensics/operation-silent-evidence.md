# Operation: Silent Evidence

| Field | Value |
|---|---|
| Event | Blackout CTF |
| Category | Digital Forensics / Steganography |
| Artifact | `Details.vhd` |
| Case reference | `BM-2026-0847` |
| Points | Not recorded |

## Overview

The supplied VHD contains a GPT disk with one NTFS partition. Its visible contents are an empty `Readme.txt` and a cat image. The solution uses an NTFS Alternate Data Stream (ADS) to recover a password, then uses that password to extract a hidden OpenStego payload from the image.

The challenge hint was:

> What you see is never what it is.

## Evidence

| Item | Value |
|---|---|
| Container | Fixed VHD |
| File size | 20,972,032 bytes |
| Disk layout | GPT |
| NTFS partition size | 18,874,368 bytes |
| NTFS partition offset | 1,048,576 bytes |
| MD5 | `73a789641dc81a5cf83ecab0377cf042` |
| SHA-256 | `a91e1f124164879d4ce73f29406a0cf231c830b3ef5f6c7c9bde092ed565f3c1` |

Relevant NTFS entries:

```text
Details/Readme.txt              0 bytes logical size
Details/billu_don.png           1,361,730 bytes
Details/Readme.txt:main.txt    13 bytes ADS
Details/billu_don.png:Zone.Identifier  58 bytes ADS
```

## Solution

### 1. Identify the VHD

```bash
file Details.vhd
qemu-img info Details.vhd
7z l Details.vhd
```

The image is a fixed VHD. `7z` can inspect its nested GPT and NTFS structures directly.

### 2. Extract the filesystem

```bash
mkdir -p vhd
cd vhd
7z x -y /path/to/Details.vhd
```

The extraction reports NTFS alternate streams. Most are filesystem metadata; the user-created stream of interest is:

```text
Details/Readme.txt:main.txt
```

### 3. Read the NTFS Alternate Data Stream

A normal listing shows that `Readme.txt` has a logical size of zero:

```bash
ls -l Details/Readme.txt
```

The alternate stream is present as a separate extracted file:

```bash
cat 'Details/Readme.txt:main.txt'
```

Output:

```text
S@h!l_Gupt@
```

The original analysis also checked the NTFS metadata with `ntfsinfo`. MFT record 40 contains two `$DATA` attributes: an unnamed, zero-byte attribute and a named `main.txt` attribute with 13 bytes of data. This confirms that the password is stored in an NTFS ADS.

### 4. Inspect the image

```bash
file Details/billu_don.png
```

The file is a 1170 × 1170 RGB PNG. The recorded checks found no appended data after `IEND`, no unusual PNG chunks, and no useful result from simple row-major LSB extraction.

The image also contains a `Zone.Identifier` stream with a download URL. That metadata was not the flag source; the relevant hidden content is embedded in the image pixels.

### 5. Extract the OpenStego payload

The ADS value is the passphrase for OpenStego's `RandomLSB` algorithm:

```bash
java -jar openstego-0.8.6/lib/openstego.jar extract \
  -a RandomLSB \
  -sf Details/billu_don.png \
  -xd out \
  -p 'S@h!l_Gupt@'
```

OpenStego reports an extracted file named `cover.txt`:

```bash
cat out/cover.txt
```

Output:

```text
nex{meow_meow_meow}
```

The challenge notes specify an uppercase `NEX` wrapper for submission.

## Flag

```text
NEX{meow_meow_meow}
```

## Reproduction checklist

```bash
# Inspect and extract the VHD
file Details.vhd
7z l Details.vhd
mkdir -p vhd && cd vhd
7z x -y ../Details.vhd

# Read the password from the ADS
cat 'Details/Readme.txt:main.txt'

# Extract the steganographic payload
mkdir -p ../out
java -jar ../openstego-0.8.6/lib/openstego.jar extract \
  -a RandomLSB \
  -sf Details/billu_don.png \
  -xd ../out \
  -p 'S@h!l_Gupt@'

# Read the recovered flag
cat ../out/cover.txt
```

## Takeaway

A zero-byte NTFS file can still have named `$DATA` attributes. Inspect alternate streams before dismissing an apparently empty file, and treat a plausible recovered credential as a lead to test against the other challenge artifacts.
