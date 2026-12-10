![Aegis under VMProtect write-up](https://raw.githubusercontent.com/protovisionrun/writeups/main/img/aegis-vmprotect.png)

> [!WARNING]
> **AI-assisted analysis.** This write-up comes from a multi-agent AI analysis run under an automated verification protocol that requires evidence from the recording. It has not been verified line by line by a human, so read it as leads to check rather than as a reference. It stays abstract on purpose, for legal reasons.

# Aegis crackme under VMProtect

The same crackme, protected by VMProtect (loader VM, LZMA restore of the image, inner VM, licence checker), analysed from a single recording (2,117,197,279 instructions).

Same write-up on the site: https://protovisionrun.dev/reports/aegis-vmprotect

Every instant `@N` is an instruction number in the recording; every value was read from the trace.

---

**Vocabulary — read this first.**

| Term | Meaning |
|---|---|
| @N | Instruction number in the trace, from 0 to 2,117,197,278. |
| Loader VM | VMProtect's outer packer VM. It starts the run at `0x140781d9a`, resolves the native API the protector needs, and ends the run at @2,117,197,273. |
| Inner VM | The Aegis protector's own threaded virtual machine, `vm_interpreter` (44,517 blocks), entered by the loader at @160,491,323. |
| Checker | The crackme's own native stack machine (`bytecode_vm_interpreter`), which runs the 324-byte licence program at `0x140017730` over the 8 key bytes. |
| G | The dword `g_license_magic` at `0x140022008`. It starts at `0x5eed1234` and is XORed with `0x2b77e081` on a failed checker result. |
| K | The checker's constant table: `K[0]=0x9e3779b1`, `K[1..8]` one per round. |
| FNV value | `0x18c991cd`, an FNV-1a hash of the 324-byte licence program, computed in stage 8. |

**The run in 10 stages.** The trace records several execution contexts interleaved (the loader, the decoder, the program); stage bounds are the first and last instants read for each activity, so neighbouring stages overlap in time.

| Range | Stage |
|---|---|
| [0..31052237] | Loader start: API resolution, ntdll version scan |
| [31052238..160491320] | Loader table checksums |
| [160491321..609210841] | Inner VM start and protector initialisation |
| [609210842..1270889370] | LZMA restore of the image sections |
| [1270889371..1371817277] | Anti-debug strings and ntdll inline hooks |
| [1371817278..1372066176] | Original entry point and CRT start-up |
| [1372066177..1372558571] | `main` parses the key |
| [1372558572..1375749777] | Licence check |
| [1375749778..2100454012] | Verdict, exit path, decoder finishing |
| [2100454013..2117197278] | Import-table fill and loader exit |

## [0..31052237] Loader start: API resolution, ntdll version scan
> **In one sentence.** VMProtect's loader VM resolves the `ntdll` calls it needs, reads ntdll's version resource, maps and unmaps a second copy of ntdll, and runs two anti-analysis system calls.

**What happens.**
1. The loader VM starts at @0 at `0x140781d9a`: `GetModuleHandleA("kernel32.dll")` (@475084), then `("ntdll.dll")` (@492233).
2. A hand-written export resolver walks ntdll's export directory by comparing encrypted names byte by byte; names are identified by the RVA returned, not read directly.
3. A second ntdll copy is section-mapped at `0x54760000`, scanned for its version resource, then unmapped (`NtUnmapViewOfSection(-1, 0x54760000)`, @27632618).
4. `ZwSetInformationProcess` class `0x28` (@28426605) and `ZwQuerySystemInformation` classes `0x23`/`0x0b` (@30916877, @31290226) run; no debugger was present.

| Instant | Event | Value |
|---|---|---|
| @475084 | `GetModuleHandleA("kernel32.dll")` | Loader VM entry at `0x140781d9a` |
| @13133956 | Resolve `NtQueryVirtualMemory` | RVA `0x161210` |
| @27632618 | Unmap the second ntdll copy | `NtUnmapViewOfSection(-1, 0x54760000)` |
| @28426605 | `ZwSetInformationProcess` | Class `0x28` |
| @30916877 | `ZwQuerySystemInformation` | Class `0x23` |

**Keep in mind.** Nine of the resolved `Nt*` names are inferred from a fixed RVA layout, not read directly; six are confirmed by labelled calls.

## [31052238..160491320] Loader table checksums
> **In one sentence.** VMProtect computes two table-driven CRC-32 checksums over ranges inside its own image and stores the result as VM data; this is the packer protecting itself, not the crackme's licence check.

**What happens.**
1. One region (2,789 blocks) runs once from @31052238, with a rolling-key stack machine.
2. The first checksum covers 141 bytes from `0x140744f4b` (from @150747597); the second covers about 27,274 bytes from about @151316173.
3. Each byte does `edx = (edx >> 8) ^ table[(byte ^ edx) & 0xff]`, then `edx ^= 0x3bb72a94`, table at `0x1408c3480`, then a final `not`.
4. The result is stored at `0x15f5b0` and handed to the next handler as data.

| Instant | Event | Value |
|---|---|---|
| @150747597 | First checksum loop | 141 bytes from `0x140744f4b` |
| @151776526 | Second checksum loop, near its end | `r8 = 0x14069eec2` |

**Why it matters.** This is VMProtect's own self-integrity CRC over its loader image, a packer feature. It is not the crackme's `checkpoint_integrity` — that one runs later, in stage 8, over the licence bytecode and constants.

**Keep in mind.** Which later handler reads the stored result, and what a mismatch would do, was not derived.

## [160491321..609210841] Inner VM start and protector initialisation
> **In one sentence.** The loader calls VMProtect's start-up stub, which enters the Aegis protector's own inner VM for the first time; the inner VM sets a security cookie, runs more CRC loops and enumerates the process's threads.

**What happens.**
1. The loader runs `call rax` at `0x1407a85c8` (@160491321); the inner VM is entered at @160491323, dispatch hub at `0x14033157f`.
2. The security cookie is initialised (@160818119) through obfuscated `GetSystemTimeAsFileTime`/`QueryPerformanceCounter` thunks, masked to 48 bits.
3. CRC #A runs over data at `0x1401559d1` (@163414623, result `0x7cdcefb7`); CRC #B adds a whitening constant `0x61911fea` (@363494965).
4. A thread-enumeration loop starts around @163M: `CreateToolhelp32Snapshot(4, 0)`, then `Thread32Next` runs 7,025 times.

| Instant | Event | Value |
|---|---|---|
| @160491323 | First inner-VM entry | Called from `0x1407a85c8` |
| @160818119 | Security cookie init | Default `0x2b992ddfa233` |
| @163414623 | CRC #A | `0x7cdcefb7` |

**Keep in mind.** The inner VM's CRC results flow into handlers that were not decoded; their consumer and effect are not proven.

## [609210842..1270889370] LZMA restore of the image sections
> **In one sentence.** A native LZMA decoder, running inside the inner VM, decompresses six streams back into the image; every byte checked matches what was already there.

**What happens.**
1. The decoder is entered six times (@609210842 .. @671722981), reading compressed streams between `0x14036b700` and `0x140769d8f`, with an 11-bit probability model in a heap buffer.
2. Output is written back into the image at `bb:0x140780307`; sizes at the exits are `0x15800` (.text), `0xb000` (.rdata), `0xc00`, `0x1400`, `0x200`, and `0x335c00` (the protector section, finishing at @2,100,454,013).
3. The first literal decodes to `0x48`, the byte already held at `0x140001000` (@58384791).

| Instant | Event | Value |
|---|---|---|
| @609211141 | First `DecodeBit` | `range 0x7ffffc00`, `prob 0x400` |
| @609211404 | First output byte | `0x140001000 = 0x48` |
| @649301218 | Stream 1 exit | Size `0x15800` |

**Why it matters.** This restores or verifies the protected image; it does not decrypt new code.

**Keep in mind.** Five of the six destinations were checked against the earlier image at sample addresses only, not byte for byte.

## [1270889371..1371817277] Anti-debug strings and ntdll inline hooks
> **In one sentence.** VMProtect decrypts three API names, freezes its own threads, and writes five-byte patches into ntdll, twice.

**What happens.**
1. `alloc_and_xor_decrypt_blob` runs three times: `dst[i] = src[i] ^ ((rol32(0x4e8e16fd, i) + i) & 0xff)`, decoding `ntdll.dll`, `NtProtectVirtualMemory` and `DbgUiRemoteBreakin`.
2. Two thread handles are suspended, `VirtualAlloc` (RWX) is probed page by page 604 times, then five bytes are written at ntdll+`0x1617b0` and into the newly allocated page.
3. `memmove` copies 3–4 bytes at @1312926560 and @1363190045; the threads are resumed and the handles closed.

| Instant | Event | Value |
|---|---|---|
| @1270889371 | Decrypt 1 | `ntdll.dll` |
| @1272349433 | Decrypt 2 | `NtProtectVirtualMemory` |
| @1316008079 | Decrypt 3 | `DbgUiRemoteBreakin` |

**Why it matters.** The patched entry sits at the resolver's own `NtProtectVirtualMemory` RVA, so this looks like VMProtect inline-hooking that routine for its own memory protection.

**Keep in mind.** Which code consumes the decrypted strings, and what the hooked routines do afterwards, was not derived (forward taint saturated).

## [1371817278..1372066176] Original entry point and CRT start-up
> **In one sentence.** The loader jumps to the program's real entry point, and the CRT start-up initialises locks, the code page, `argv` and the environment before calling `main`.

**What happens.**
1. The loader VM jumps to the original entry point `0x140002090` at @1371817278.
2. The CRT initialises its first critical section (spin count `0xfa0`, @1371817513), sets the multibyte code page (@1371823175), registers the atexit callback (@1371880692) and parses `argv` (@1371881053, argc = 2).
3. It builds the environment block from 53 strings (@1371903723), then calls `main` with `argc=2`, `argv=0x4abe2290` (@1372066177).

| Instant | Event | Value |
|---|---|---|
| @1371817278 | Jump to OEP | `0x140002090` |
| @1371881053 | `argv` parsed | argc = 2 |
| @1372066177 | `main` called | `argv = 0x4abe2290` |

**Why it matters.** This confirms `argv[1]` exists, so the licence path runs instead of a usage error.

## [1372066177..1372558571] `main` parses the key
> **In one sentence.** `main` screens `argv[1]`, decodes it to 8 key bytes and enters the virtualised stub that leads to the licence check.

**What happens.**
1. `argv[1]` fails the dev-checksum option comparison, so the `--dump-checksums` branch is skipped.
2. `parse_hex_key_string` skips a case-insensitive `AEGIS-` prefix, ignores `-`, takes at most 16 hex digits and stores 8 bytes at `0x140023c40` (@1372066486..662).
3. The key is `AEGIS-12345678-ABCD-6321`, i.e. `12 34 56 78 ab cd 63 21`.
4. `vm_protected_entry_stub` runs the virtualised routine, which first calls a key-format check at `0x1400017e0` (@1372450234).

| Instant | Event | Value |
|---|---|---|
| @1372066177 | `main` called | argc = 2 |
| @1372066486 | Key buffer written | `0x140023c40` |
| @1372450234 | Key-format check | Function `0x1400017e0` |

**Keep in mind.** The virtual routine behind `vm_protected_entry_stub` is not decoded; only its native calls and its exit were read.

## [1372558572..1375749777] Licence check
> **In one sentence.** The native wrapper feeds the key to the licence checker; the 8-round Feistel check fails for this key, so the wrapper XORs a poison into G.

**What happens.**
1. The wrapper at `0x140001970` builds a 32-byte scratch (`key[0..4]` at offsets 0..4, `key[5..7]` at 0xc..0xe) and calls the checker, which runs the 324-byte program.
2. Eight Feistel rounds run; the final check value is `0xfe`, the conditional jump is not taken, and the checker returns 0 (@1372564636).
3. The wrapper reads G = `0x5eed1234` (@1372564664) and writes G = `0x5eed1234 ^ 0x2b77e081 = 0x759af2b5` (@1372564666).
4. An FNV-1a hash of the 324-byte licence program runs, ending at `0x18c991cd` (@1372820112); a timing/anti-debug routine is entered at @1372918979.
5. The virtual code exits into `main` (@1375749776).

| Instant | Event | Value |
|---|---|---|
| @1372558872 | Round-1 multiply | `0x331d6bb8` |
| @1372564555 | Final check value | `0xfe`, jump not taken |
| @1372564636 | Checker returns | 0 |
| @1372564666 | G written | `0x759af2b5` |
| @1372820112 | FNV-1a of the licence program | `0x18c991cd` |

**Why it matters.** All of the licence logic is this native checker, not VMProtect's or the inner Aegis VM; the last three key bytes are a checksum of the first five.

**Keep in mind.** `0x18c991cd` equals one of two constants a `--dump-checksums` dev branch compares against; that branch never ran, so what it checks was not confirmed from execution.

## [1375749778..2100454012] Verdict, exit path and the decoder running to its end
> **In one sentence.** The verdict compare fails, `main` prints `Invalid license.`, and the CRT exit path runs while the decoder context finishes its last stream.

**What happens.**
1. The verdict routine reads G and compares with `0x5eed1234`: `0x759af2b5` ≠ `0x5eed1234`, `sete al` gives 0 (@1375749778).
2. `main` calls `printf` with `Invalid license.` (@1375749783..787); the exit code is 1.
3. The CRT exit path runs its onexit tables, decoding atexit pointers with the security cookie.
4. `ExitProcess` is reached through an obfuscated thunk (≈@1375763825).

| Instant | Event | Value |
|---|---|---|
| @1375749778 | Verdict compare | G `0x759af2b5`, fails |
| @1375749787 | `printf` | `Invalid license.` |
| @1375763825 | Exit path | `ExitProcess` via obfuscated thunk |
| @2100454013 | Decoder stream 6 ends | Size `0x335c00` |

**Why it matters.** The verdict depends only on the value G was given in stage 8.

**Keep in mind.** The long stretch after the exit path is the decoder context, recorded after the program context finished; the cause of the context switch is not identified.

## [2100454013..2117197278] Import-table fill and loader exit
> **In one sentence.** The loader resolves about 190 kernel32 exports, following forwarders into ntdll, then pops its saved registers to leave the VM.

`GetModuleHandleA` runs three more times; the resolver runs 190 times over kernel32 (17 forwarders go through a composite resolver unit); the last resolve is @2117077288, and the loader VM pops its saved registers (@2117197241..273) and returns to `0x140781d8c` at @2117197273.

| Instant | Event | Value |
|---|---|---|
| @2100692238 | `GetModuleHandleA` | kernel32 `0x7ffe00bb0000` |
| @2117077288 | Last resolve | — |
| @2117197273 | Loader exit | `ret` to `0x140781d8c` |

**Keep in mind.** Where each resolved address is stored was not identified; it returns into the VM as data.

## The VMProtect loader VM
> **In one sentence.** A re-entry-stub VM with no single dispatch table: each step is a native routine reached through `push imm32 ; call <vm routine>`, the immediate encoding the next instruction pointer.

### Architecture

| Element | Value |
|---|---|
| Context | `rsp 0x15f5c8`, `rbp 0x15f620` at every re-entry stub |
| Entry | @0 at `0x140781d9a`; registers saved there, popped at exit @2,117,197,241..273 |
| Re-entry stubs | `0x140781bd0`..`0x140781d77`: `push imm32 ; call <vm routine>` |
| Native helpers | `GetModuleHandleA` via the IAT, the export resolver, the version scanner, an inline `wcslen` |
| Dispatch table | None identified — each stub is its own routine, not a shared table |

### Record format and how to decode it
Each step is a VM routine reached through a re-entry stub carrying an encoded instruction pointer. No decoder was written for this VM; the steps below were applied by hand.

1. Find the stub's `push imm32`.
2. Take the native target from the popped qword under the stub.
3. Read the target's arguments in `rcx`/`rdx`.
4. Treat the native return as data pushed back into the VM.

### Handlers seen in this run

| Stub group | Native target | Effect | Runs |
|---|---|---|---|
| `0x140781bba`, `bc5` | `GetModuleHandleA` | Module base for kernel32/ntdll | 2 |
| `bd0`, `bf1..c28`, `c49..ca1` | Export resolver | Resolve one `Nt*` export | ≈20 |
| `bdb`, `be6`, `c33`, `c3e` | Version scanner | `FileVersion`/`ProductVersion` | 6 |
| `cac`, `ccd` | Export resolver | `NtSetInformationProcess`, `NtQuerySystemInformation` | 2 |
| `d61`, `d77` | Export resolver | Import-table burst | 191 |

## The Aegis inner VM
> **In one sentence.** A threaded interpreter wrapped inside VMProtect's own virtualization, dispatching through a rotate-and-add formula instead of a flat table.

### Architecture

| Element | Value |
|---|---|
| Unit | `vm_interpreter`, 44,517 blocks, 8 direct calls |
| Dispatch hub | `0x14033157f`: `key = low32(rdi)`; `delta = rol32(dword[rdi] ^ key, 0x16) + 0x68a45297`; jump to `0x14033159c + sext(delta)` |
| Stacks | Data stack at `rdi` (4-byte slots, key = its own pointer); operand stream at `r10`; virtual register file at `[rsp + idx]` |
| Re-entry stubs | 60, at `0x140355bd4`..`0x140356a0f`; hottest one runs 7,025 times |

### Record format and how to decode it
The virtual program is an encoded stack of handler deltas, rebuilt per call; no decoder for the virtual programs was written.

1. Locate the VM data stack pointer (`rdi`) at the hub.
2. Pop the dword below it and XOR it with the low 32 bits of `rdi`.
3. Rotate left by `0x16` and add `0x68a45297`.
4. Add the sign-extended result to `0x14033159c` to get the handler.
5. Read the handler's real effect; the tail pops the next delta the same way.

### Handlers seen in this run

| Handler | Effect | Runs |
|---|---|---|
| LOADIMM | `[rsp+idx] = pop qword from r10` | ≈56.6K per copy |
| STORE | `[rsp+idx] = reg` | ≈56.6K per copy |
| PUSH | Push `[rsp+idx]` | not counted |
| MOVE | Pop qword, XOR with key, fold into key | not counted |
| Dispatch tail | `xor [rsp], delta` (key fold), `add rdi, delta`, `push rdi ; ret` | every handler |
| CRC step | `crc = (crc >> 8) ^ T[(crc ^ b) & 0xff]`, whitened per byte | ≈741K |

**Keep in mind.** Handler registers rotate per instance and the junk differs per copy, so blocks cannot be matched by raw bytes. 30,414 handler blocks (21.6% of the run) were not decoded one by one.

## The licence checker
> **In one sentence.** A native stack machine with 17 opcodes that runs a 324-byte program once over the 8 key bytes: 8 unrolled Feistel-style rounds, then a 3-byte compare.

| Element | Value |
|---|---|
| Program | 324 bytes at `0x140017730` |
| Constants `K` | 11 entries at `0x1400176f8`, right before the program |
| Workspace | 32-byte scratch at `[rsp+0x10]` |
| Stack and limits | 32-slot dword stack, `0x186a0` step fuel |
| Dispatch | Jump table at image+`0x1788`, 17 entries, 12 ever executed |
| Input | `mem[0..4]` = `12 34 56 78 ab`, `mem[0xc..0xe]` = `cd 63 21` |

### Opcodes

| Op | Name | Encoding | Effect | Runs |
|---|---|---|---|---|
| 00 | HALT | `00` | Result = pop, return 0 | 1 |
| 01 | LDK | `01 k` | Push `K[k]` | 17 |
| 02 | LD32 | `02 a` | Push dword `mem[a]` | 48 |
| 03 | ST32 | `03 a` | `mem[a] = pop` | 40 |
| 04 | LD8 | `04 a` | Push byte `mem[a]` | 6 |
| 06 | XOR | `06` | `push(pop ^ pop)` | 27 |
| 08 | MUL | `08` | `push(imul32(pop, pop))` | 8 |
| 09 | OR | `09` | `push(pop OR pop)` | 2 |
| 0a | ROL | `0a n` | `push(rol32(pop, n))` | 8 |
| 0b | SHR | `0b n` | `push(pop >> n)` | 8 |
| 0e | JZ | `0e lo hi` | Jump if popped value is 0 | 1 |
| 0f | JMP | `0f lo hi` | Jump | 1 |
| 10 | PUSH8 | `10 xx vv` | Push `vv` | 8 |

Opcodes `05`, `07`, `0c`, `0d` exist in the jump table but never ran, so they are not decoded by execution.

### The program

Eight rounds of the same shape, then a tail:

```
round r = 1..8:
  decoy push + store to scratch 0x10 (never read)
  XOR with round constant K[r] ; ROL 5 ; MUL by K[0] (0x9e3779b1)
  SHR 15 ; XOR twice (m >> 15) ^ m, then ^ v0
  ST32: v0 = old v1, v1 = new value

tail:
  LD8 (x6) over the final left half and key[5..7], XOR pairwise, OR the three differences
  JZ success (never read) ; else PUSH8 K[9]=0 ; HALT
```

### The algorithm, in pseudo-code

```
L = key[0..3] (little-endian); R = key[4]
for k in K[1..8]:
    t = imul32(rol32(R ^ k, 5), 0x9e3779b1)
    t = t ^ (t >> 15) ^ L
    L, R = R, t
diff = (L.b0 ^ key[5]) | (L.b1 ^ key[6]) | (L.b2 ^ key[7])
result = 1 if diff == 0 else 0
```

### Python verification simulator

Reproduces the trace at the round boundaries; it also evaluates the untested key `12345678ab03c99b`, without this being stated as the fix:

```python
M = 0xFFFFFFFF; C = 0x9E3779B1
K = [0xC0FFEE42, 0x2DD0D69F, 0x9D01D822, 0x5C67E35E,
     0x83C0655E, 0x144BBD51, 0x54907D71, 0x36B882C8]
rol = lambda x, n: ((x << n) | (x >> (32 - n))) & M

def feistel(key):
    L = int.from_bytes(bytes(key[0:4]), "little"); R = key[4]
    for k in K:
        t = (rol(R ^ k, 5) * C) & M
        t = t ^ (t >> 15) ^ L
        L, R = R, t
    return L, R

def diff(key):
    L = feistel(key)[0]
    d = 0
    for i in range(3):
        d |= ((L >> 8 * i) & 0xFF) ^ key[5 + i]
    return d

tk = [0x12, 0x34, 0x56, 0x78, 0xAB, 0xCD, 0x63, 0x21]
print(hex(diff(tk)))                                       # 0xfe, matches the trace
print(diff([0x12, 0x34, 0x56, 0x78, 0xAB, 0x03, 0xC9, 0x9B]))  # 0, not stated as a solve
```

## Key functions
> **In one sentence.** The pseudo-code of the functions that carry the logic.

### `main()`

```
def main(argc=2, argv=0x4abe2290):
    crt_startup(argc, argv)                     # stage 6
    parse_hex_key_string(argv[1], key)           # stage 7: 12 34 56 78 ab cd 63 21
    vm_protected_entry_stub()                    # virtualised, ends in the wrapper below
    #   license_check_wrapper(key):
    #     rc = bytecode_vm_interpreter(program, key)   # 8 rounds, 0
    #     if rc != 1: G ^= 0x2b77e081                  # 0x759af2b5
    if G == 0x5eed1234: accepted path             # not taken
    else: printf("Invalid license.") ; return 1   # taken, @1375749787
```

### `license_check_wrapper`

```
scratch = zeros(32)
scratch[0..4] = key[0..4]; scratch[0xc..0xe] = key[5..7]
rc = bytecode_vm_interpreter(program=0x140017730, len=324, consts=0x1400176f8, mem=scratch)
if rc != 1:
    G ^= 0x2b77e081          # -> 0x759af2b5, written @1372564666
# on success the XOR is skipped and G stays 0x5eed1234
```

### `bytecode_vm_interpreter`

```
def run(program, consts, mem, fuel=0x186a0):
    pc, sp = 0, 0
    while fuel:
        op = program[pc]; pc += 1
        if op > 0x10 or pc > len(program): return FAULT
        dispatch through the 17-entry jump table at image+0x1788
        if op == 0: return 0                      # result = pop
    return FAULT
```

## Decisions

### Licence verdict
- **Guard**: `cmp ecx, 0x5eed1234 ; sete al` on G at @1375749778.
- **Tested**: The dword at `0x140022008` against `0x5eed1234`; it held `0x759af2b5`.
- **Taken**: Rejected; `Invalid license.` and exit code 1.
- **Alternative**: Accepted; the program prints `accepted.` and exits 0 (read from the code; this branch did not run).
- **Flips when**: The wrapper skips the XOR, which happens when the checker returns 1, i.e. the low three bytes of the final left half equal `key[5..7]`.

### Feistel check inside the licence program
- **Guard**: `JZ` on the popped check value at @1372564555.
- **Tested**: `OR` of the three byte differences between the final left half and `key[5..7]`; the value was `0xfe`.
- **Taken**: Not taken; `HALT` returns 0 (@1372564636).
- **Alternative**: Taken; `PUSH8 1` then `HALT`, result 1 (read from the program, not executed).
- **Flips when**: `key[5..7]` equals the low three bytes of the final left half.

### Debugger and timing checks
- **Guard**: Not located as a single compare; observed calls are `CheckRemoteDebuggerPresent`, inline PEB `BeingDebugged`/`NtGlobalFlag` reads, a 200,000-iteration timing loop, and two `Zw*` information-class calls in stage 1.
- **Tested**: Whether a debugger or an instrumentation callback is present; no debugger was attached in this run.
- **Taken**: No reaction was observed; the run continued to the normal verdict.
- **Alternative**: Not shown; the consequence of a detection is not in the trace.
- **Flips when**: A debugger is attached or the timing slips; not shown.

### Integrity checksums
- **Guard**: Not located; the loader stores a CRC at `0x15f5b0` (stage 2) and the inner VM computes three more loops (stage 3); a separate FNV-1a over the licence program runs in stage 8, ending at `0x18c991cd`.
- **Tested**: Unknown for the loader/inner-VM CRCs (consumer handlers undecoded); the FNV-1a value matches one of two constants a dev-only `--dump-checksums` branch compares against.
- **Taken**: No divergence was visible; the run continued.
- **Alternative**: Unknown; the mismatch path is not in the trace.
- **Flips when**: A checksummed range differs from what was recorded.

## Inputs
- **`argv[1]` = `AEGIS-12345678-ABCD-6321`**: consumed by `parse_hex_key_string` at @1372066486..662, which writes the 8 key bytes `12 34 56 78 ab cd 63 21`; read once by the wrapper (@1372558581..601).
- **Environment block (53 strings)**: consumed by the environment builder at @1371903723; no later use was followed.
- **ntdll's version resource**: consumed by the loader's version scanner at @1423385.
- **Image bytes**: consumed by the LZMA decoder (@609211141) and the table-CRC loops (@150747597, @163414623).

## Outputs
- **Console message `Invalid license.`**: printed at @1375749787 from the string at `0x1400176c8`; exit code 1 decided by the failed verdict compare at @1375749778.
- **Restored image sections**: six LZMA streams written back into the image; the first byte written is `0x48` at @609211404.
- **Inline hooks in ntdll**: five-byte writes at ntdll+`0x1617b0` and into `VirtualAlloc`ed pages, between @1312926560 and @1363819330.
- **Filled import table**: kernel32 exports resolved between @2100790726 and @2117077288; storage not followed.

## Limits
- The handlers of the Aegis inner VM are polymorphic per call; 30,414 of its blocks (21.6% of the run) were not decoded one by one.
- Which license passes the checker is not stated as a conclusion, even though the verification simulator computes it.
- No decoder was written for either the loader VM or the inner VM's virtual programs; both were read by hand at chosen instants.
- The success branch of the licence verdict, and of the Feistel check's JZ, were never read.
- Consumers of the loader's and inner VM's CRC results were not found; what a mismatch would do is not known.
- The 795-instruction loop over `0x14012c0b8` inside the inner VM runs 56.6K times; what it computes was not identified.
- API names for nine `Nt*` exports and several thread/allocation calls are inferred from argument shape and call order, not read directly.

## Cost

| Item | Estimate | Basis |
|---|---|---|
| Sonnet 5 API | ≈ €100 | The model's tokens over the 2 h session. |
| Protovision tool calls (MCP) | 1,800 credits ≈ €13.52 | Pro pack rate: 6,000 credits for $49, $1 ≈ €0.92. |
| Opening the trace | 500 credits ≈ €3.76 | Capture and indexing are local; the model never reads the 2.12B instructions, only the answers to its queries. |
| **Total** | **≈ €117.28** | ≈ €58.64 per hour, ≈ €0.06 per million instructions — about 9x cheaper per instruction than the Themida run, despite the ≈16x heavier trace (VMProtect Ultra's two nested VMs vs the free Themida demo edition's single, lighter one), because most of this capture's extra instructions are the loader's own padding (LZMA restore, the inner VM's 200K-iteration-shaped loops) rather than extra tool calls against the trace. |
