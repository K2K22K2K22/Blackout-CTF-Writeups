# cracked_code

| Field | Value |
|---|---|
| Event | Blackout CTF |
| Category | Reverse Engineering |
| Artifact | `cracked_code` |
| Points | Not recorded |

## Overview

The challenge provides an unstripped 64-bit Linux ELF executable. Its strings include a passcode prompt, a failure message, and a flag-like value. The goal is to identify the expected passcode and confirm the success path.

## Solution

### 1. Identify the binary

```bash
file cracked_code
```

The file is reported as an ELF 64-bit LSB PIE executable for x86-64. It is dynamically linked and not stripped, so useful symbol names remain available.

### 2. Inspect embedded strings

```bash
strings cracked_code
```

Relevant output:

```text
reverseme
Enter the passcode:
sscit{r3v_3ng_pro}
Mujhay bhul gya hai password, kya krun. Ye bhi nai he password! :(
```

The embedded string `reverseme` is a likely passcode. The flag-like string is also present in the binary.

### 3. Confirm the comparison

```bash
objdump -d -M intel cracked_code | sed -n '/<check_flag>:/,/<main>:/p'
```

The `check_flag` function compares the supplied input with the constant `reverseme` using `strcmp`. The return value is converted into a boolean result.

The relevant control flow in `main` is equivalent to:

```c
printf("Enter the passcode: ");
scanf("%s", buf);

if (check_flag(buf))
    puts("sscit{r3v_3ng_pro}");
else
    puts("Mujhay bhul gya hai password ...");
```

There is no hashing or transformation of the passcode; it is a direct string comparison.

### 4. Run the binary

```bash
echo "reverseme" | ./cracked_code
```

The program prints:

```text
Enter the passcode: sscit{r3v_3ng_pro}
```

## Flag

The binary's literal output is:

```text
sscit{r3v_3ng_pro}
```

The original notes report that the Blackout CTF platform accepted the same flag body with its `NEX` wrapper:

```text
NEX{r3v_3ng_pro}
```
