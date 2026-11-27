# Feed Me

| Field | Value |
|---|---|
| Event | Blackout CTF |
| Category | Android / Native Reverse Engineering |
| Artifact | `hungry.apk` |
| Points | 200 |

## Overview

The APK resembles a simple cookie-clicker application. The interesting functionality is not implemented in the visible Kotlin/Java layer: the flag-generation method is exported by a native shared library.

## Solution

### 1. Unpack the APK

```bash
unzip hungry.apk -d ext
```

The extracted package contains the usual Android files, including `AndroidManifest.xml`, `classes.dex`, `resources.arsc`, and ABI-specific native libraries under `lib/`.

### 2. Locate the native method

```bash
find ext/lib -name 'libclickme.so' -print
strings ext/lib/arm64-v8a/libclickme.so | grep Java_
```

The library exports:

```text
Java_com_example_clickme_MainActivity_getFlag
```

This identifies `getFlag` as a JNI method implemented in native code.

### 3. Inspect the function

The original analysis located `getFlag` in the dynamic symbol table at virtual address `0xdf48`, with a reported size of 1260 bytes. Capstone and pyelftools were used to inspect the ARM64 code:

```bash
python -m pip install capstone pyelftools
```

The function combines two byte arrays. Its logic can be expressed as:

```c
for (i = 0; i <= 4; i++)
    out += (b[i] ^ a[i]) + 1;

for (i = 0; i < 16; i++)
    out += sprintf("%02x", b[i + 5] ^ a[i + 5]);

out += '}';
```

The first five output bytes form `flag{`. The remaining 16 bytes are XORed and rendered as 32 lowercase hexadecimal characters.

### 4. Reproduce the calculation

The byte arrays recovered from the binary were:

```python
a = bytes.fromhex(
    "07871704d1f28f49dbbc19660d4f0fed23f83d4d580f"
)
b = bytes.fromhex(
    "62ec7762ab7612d78f9ddcf555a142bba92681172872"
)

prefix = "".join(chr(((b[i] ^ a[i]) + 1) & 0xff) for i in range(5))
body = "".join(f"{b[i + 5] ^ a[i + 5]:02x}" for i in range(16))
recovered = prefix + body + "}"

print(recovered)
```

Output:

```text
flag{849d9e5421c59358ee4d568adebc5a70}
```

The `flag{` prefix is a useful check that the byte arrays and operations have been interpreted correctly.

## Recovered value and flag-format note

The native method reconstructs this value:

```text
flag{849d9e5421c59358ee4d568adebc5a70}
```

The original notes report a mismatch in the copied challenge repository's `flag.txt`: it contains `849e5421...`, which omits `d9` compared with the APK output. The notes also record that the `nex{849e...}` form was rejected. Therefore, do not present that copied value as the APK's output.

The `NEX{...}` wrapper may be required by the event platform, but the supplied notes do not establish which wrapped value was ultimately accepted. Confirm the accepted submission against the event before describing it as verified.

## Artifact provenance

The original analysis identifies this APK as a copy of NahamCon CTF 2022 “Click Me!” and records a byte-for-byte comparison with `0x4m4/BloodCodeCTF/Reverse_Engineering/Feed_Me/hungry.apk`. The APK and reference repository are not part of this writeup bundle, so that comparison is retained as the solver’s recorded provenance rather than independently rechecked here.
