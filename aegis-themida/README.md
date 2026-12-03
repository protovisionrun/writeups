![Aegis under Themida write-up](https://raw.githubusercontent.com/protovisionrun/writeups/main/img/aegis-themida.png)

> [!WARNING]
> **AI-assisted analysis.** This write-up comes from a multi-agent AI analysis run under an automated verification protocol that requires evidence from the recording. It has not been verified line by line by a human, so read it as leads to check rather than as a reference. It stays abstract on purpose, for legal reasons.

# Aegis crackme under Themida

A threaded-code VM with a 657-entry handler table and a 17-opcode licence checker, analysed from a single recording (131,692,631 instructions) and reviewed against the source of the crackme ([aegis-crackme](https://github.com/AntoineBlaud/aegis-crackme), public).

Same write-up on the site: https://protovisionrun.dev/reports/aegis-themida

Every instant `@N` is an instruction number in the recording; every value was read from the trace.

---

**Vocabulary — read this first.**

| Term | Meaning |
|---|---|
| @N | Instruction number in the trace, from 0 to 131,692,630. |
| Themida VM | The protector's virtual machine. It runs the protected code as bytecode records stored in the image. |
| ctx | The Themida VM's register file, at `0x7ff68a5c3004`. Its 8-byte slots are the virtual registers. |
| vip | The virtual instruction pointer, at `ctx+0xb2`. |
| License checker | A second, smaller stack machine that runs a 324-byte program over the 8 decoded key bytes. |
| G | An image dword, `0x7ff68a5b2008`, that the VM writes twice (`0x759af2b5`, then `0x64649e26`) and later compares. |
| T | The checker's constant table, at `0x7ff68a5a76d0`. |
| FNV value | `0x18c991cd`, an FNV-1a-style hash of 44 static bytes. |

**The run in 7 stages.**

| Range | Stage |
|---|---|
| [0..86734] | C runtime start-up and command line |
| [86735..283725] | The VM starts: format check, hex decode, license checker |
| [283726..1423232] | Setup: hash of static bytes and PEB tests |
| [1423233..131623232] | The 200,000-iteration loop |
| [131623233..131673466] | The verdict |
| [131673467..131681098] | Output: “Invalid license.” |
| [131681099..131692630] | Exit with code 1 |

## [0..86734] C runtime start-up and command line
> **In one sentence.** The C runtime initialises itself, copies the command line into a heap array (`argv[1]` is the license) and calls the VM entry stub with `argc=2`.

**What happens.**
1. The runtime sets up the security cookie, locks, FLS slots, locale tables and standard handles.
2. `parse_command_line` copies each argument character by character; the license `AEGIS-1234-5678-ABCD-6321` lands in a heap buffer at `0x21f17185126`.
3. At @86734 it calls the VM entry stub with `rcx=2` (argc) and `rdx=0x21f171850f0` (argv).

| Instant | Event | Value |
|---|---|---|
| @0 | Program entry | `rax=0x7ff68a5920c0` |
| @19973 | First byte of the license copied | `al=0x41` (`A`), `rbx=0x21f17185126` |
| @86734 | Call into the VM entry stub | `rcx=2`, `rdx=0x21f171850f0` |

## [86735..283725] The VM starts: format check, hex decode, license checker
> **In one sentence.** The Themida VM rebases its handler table, checks the key's format, decodes it to 8 bytes and runs the license checker, which returns 0.

**What happens.**
1. `themida_vm_entry_with_reloc_init` jumps into the VM and adds the image base to each of the 657 qwords of the handler table (@87587 to @103994). The first record is at `0x7ff68a647e66`, inside the image: the bytecode is static and never decrypted.
2. The VM walks the key: the `AEGIS-` prefix, four groups of four characters and their separators (from @109606), then the length `0x19` = 25 (ZF=1 at @197500).
3. It converts each character (minus `0x30`) and stores the 8 bytes `12 34 56 78 AB CD 63 21` in an image buffer (`0x12` @152236, `0xab` @163506, `0x21` @172326).
4. The bytes go to a 32-byte stack buffer and the license checker runs (@263236 to @269285): 8 rounds of a Feistel-style mixer over `12 34 56 78 AB`, then a comparison of the result with `CD 63 21`. The residue is `0xfe`, so it stores **0**.
5. The VM compares that result with 1 (@271267, ZF=0). The JZ at @271323 falls through, and the next record loads `0x2b77e081`, which is XORed with the seed `0x5eed1234`: `G = 0x759af2b5` (@274536).

| Instant | Event | Value |
|---|---|---|
| @87587 | Handler-table fix-up | 657 qwords, `rcx=0x7ff68a590000` |
| @197500 | Length compare | `0x19`, ZF=1 |
| @263236 | License checker starts | `rdx=0x7ff68a5a7710`, `r9=0xec32d8fd88` |
| @269264 | Checker result stored | `eax=0` |
| @271267 | `cmp [0xec32d8fd70], 1` | 0 vs 1, flags `0x297` |
| @274536 | Store to G | `0x759af2b5` |

**Keep in mind.** Which 8 bytes would make the residue 0 is not derived here: only opcode classes and round outputs were decoded. The success continuation of the JZ is unread bytecode.

## [283726..1423232] Setup: hash of static bytes and PEB tests
> **In one sentence.** The VM hashes 44 static bytes and reads two debugger flags in the PEB; the analysis finds that neither result reaches the verdict.

**What happens.**
1. `themida_vm_license_check_and_200k_mix_loop` starts at @283726 and calls the enter-dispatch stub 374 times (each call saves the native registers, takes a lock and jumps through the handler table).
2. A 44-byte FNV-1a hash of the table at `0x7ff68a5a76d0` runs from the basis `0x811c9dc5` (@1259734) to `0x18c991cd` (@1390591). It is pushed and popped through VM slots and never compared.
3. `PEB+2` (`BeingDebugged`) and `PEB+0xbc` (`NtGlobalFlag`, mask `0x70`) both read 0, so both JZ handlers are taken.
4. No timing source, `int3`, `IsDebuggerPresent`-style call or image hashing was found.

| Instant | Event | Value |
|---|---|---|
| @1259734 | FNV basis stored | `0x811c9dc5` |
| @1390591 | Last hash write | `0x18c991cd` |
| @1413624 | `test` of `PEB+2` | 0, ZF=1 |
| @1416479 | `test` of `PEB+0xbc` with `0x70` | 0, ZF=1 |

## [1423233..131623232] The 200,000-iteration loop
> **In one sentence.** The VM runs 200,000 iterations of 11 operations (651 native instructions each) that compute `acc = 0x9e3779b1·n(n−1)/2` and discard it.

**What happens.**
1. One iteration is: load, `SUB32`, `ADD32I` of `0x61c8864f`, two moves, `STORE32`, `SUB64I` on the counter, `JCC`, `RESET`, two moves. There is no multiply handler: `0x61c8864f` is −`0x9e3779b1`, so `acc −= step; step −= 0x9e3779b1`.
2. The counter (`ctx+0x10`) starts at `0x30d40` = 200,000. The last decrement is at @131622883; the JNE falls through at @131622976.
3. The last accumulator, `0x07e99360`, matches the closed form and is overwritten unread at @131628630.
4. The loop uses no PEB, timing or `cpuid` instruction.

| Instant | Event | Value |
|---|---|---|
| @1423233 | Loop start | 651 native instructions per turn |
| @131622842 | Last store of the accumulator | `0x07e99360` |
| @131622883 | Counter decremented to 0 | `rsi=1` |

**Why it matters.** The loop is pure arithmetic whose result is discarded, so the 130 million instructions are padding for the verdict.

## [131623233..131673466] The verdict
> **In one sentence.** After the loop the VM overwrites the accumulator, compares G with the seed, gets 0 from the failed compare and takes a backward JE to the failure path.

**What happens.**
1. The value `0x907bb4` is converted to a double, multiplied and divided, and `comisd` gives flags `0x202` (@131642011). The JBE after it is not taken (@131643694) and a second jump, JB, is not taken either (@131652167). The analysis finds that neither tests the loop result.
2. The record at `0x7ff68a6338f6` loads the bytecode immediate `0x11fe6c93`, XORed into G at @131646649: `0x759af2b5 ^ 0x11fe6c93 = 0x64649e26`, stored at @131646870.
3. The VM compares G with `0x5eed1234` (@131657899): different, ZF=0. A native `sete al` yields 0 (@131658737).
4. `test vreg0, vreg0` gives ZF=1 and the JE (selector `0x8f`) is taken backward by `0x71b` (@131663080): the failure path.
5. No taint path from the license, `argv` or the loop accumulator reaches an operand of this compare chain.

| Instant | Event | Value |
|---|---|---|
| @131642011 | `comisd` on the converted value | flags `0x202` |
| @131646870 | Store to G | `0x64649e26` |
| @131657899 | G compared with the seed | `0x64649e26` vs `0x5eed1234`, ZF=0 |
| @131663080 | JE taken, vip −= `0x71b` | to the failure path |

**Why it matters.** The analysis concludes that the verdict is fixed by bytecode constants: `0x64649e26` differs from `0x5eed1234` because `0x2b77e081 ^ 0x11fe6c93 = 0x3a898c12` is not 0, and the license text has no visible influence on this compare.

**Keep in mind.** The other side of the JE (records at `0x7ff68a6474b6..bb`) was never read, so what a passing compare would do is not decidable here.

## [131673467..131681098] Output: “Invalid license.”
> **In one sentence.** The VM returns to native code, which prints `Invalid license.` (17 bytes with the newline).

`locked_format_to_stream` is entered at @131673467 with the string at `0x7ff68a5a76b8` and returns `0x11` at @131675387. The VM epilogue then loads the constant 1 as the return value (@131679975).

## [131681099..131692630] Exit with code 1
> **In one sentence.** `main` returns 1, the C runtime runs its exit handlers and closes the streams, and the process ends with exit code 1.

`exit_stub_zero_args` is entered at @131681124 with `ecx=1`; the last instruction of the trace, @131692630, has `rax=rcx=1`.

## The Themida VM
> **In one sentence.** A threaded-code interpreter with no opcode byte: each bytecode record names the next handler by an index and carries a signed delta for `vip`.

### Architecture

| Element | Value |
|---|---|
| Context `ctx` (register `rbp`) | `0x7ff68a5c3004` (image base `0x7ff68a590000` + `0x33004`) |
| Virtual registers | 8-byte slots: +0x0 rax, +0x8 rbx, +0x10 rcx, +0x18 rdx, +0x20 rsi, +0x28 rdi, +0x30 rbp, +0x38 copy of rsp, +0x40 flags, +0x48..+0x80 r8..r15, +0x88 data pointer |
| `vip` | `ctx+0xb2`, an absolute pointer into the image; first value `0x7ff68a647e66` |
| Handler table | `[ctx+0xd7]` = `0x7ff68a5d867c`: 657 relocated qwords, 69 ever dispatched; each entry is a `jmp handler` trampoline |
| Other fields | +0xba "jump taken"; +0xbb image base; +0xd3 reentrancy lock; +0xeb exit hook; +0x107/+0x10b immediate scratch; +0x134 cached next handler |
| Virtual stack | the native stack; PUSH, POP and ADD_RSP mirror ±8 into a slot |

### Record format and how to decode it
A record has no opcode. It holds u16 slot offsets, immediates, the **u16 index of the next handler** and a **signed s32 delta** for `vip`. No automatic decoder was written: the steps below were applied by hand on instants of the trace.

1. Take the current handler: the first one is reached by `jmp [rax]` at @104032, then the index in the previous record.
2. Read the record with that handler's layout (table below). A u16 is a byte offset into `ctx`; immediates are inline.
3. Next handler = `*(table + idx*8)`; `vip += delta` (for JMP and JCC the sign bit of the u32 means backward).
4. If the record's "save" byte is non-zero, the native flags (`pushfq`) go to the named slot, in practice `ctx+0x40`.
5. Ignore the noise: junk arithmetic in every handler, and the RESET handler that zeroes `ctx+0xfb..0x12d` between records.
6. VM exits (`ret` to native code) resume only through an entry stub that re-derives `vip` and the index from the native frame.

### Handlers seen in this run

| Handler | Effect | Record layout | Runs |
|---|---|---|---|
| `SUB32` `5f9c2e` | `vd.d -= vs.d` | +0 dst, +2 src, +4 idx, +6 off | 200,000 |
| `ADD32I` `5fd492` | `vd.d += imm32`, flags saved | +0 dst, +2 imm32, +6 flag slot, +8 idx, +0xa save, +0xb off | 200,000 |
| `SUB64I` `5f4149` | `vd -= imm32`, flags saved | same as `ADD32I` | 200,007 |
| `ADD64I` `60cc42` | `vd += imm32` | +0 dst, +2 imm, +6 idx, +8 off | 400,130 |
| `MOV64` `60b0fe` | `vd = vs` | +0 dst, +2 src, +4 idx, +6 off | 400,644 |
| `LOAD32` `61a386` | `vd.d = *(u32*)vp` | +0 dst, +2 ptr, +4 idx, +6 off | 200,005 |
| `STORE32` `5bc272` | `*(u32*)vp = vv.d` | +0 ptr, +2 val, +4 idx, +6 off | 200,004 |
| `JCC` `5e9c2d` | conditional jump on the saved flags | 17 bytes: taken idx/delta, flag slot, selector, not-taken idx/delta | 200,661 |
| `RESET` `60c490` | clears the scratch slots | +0 idx, +2 off | 200,968 |
| `PUSH64` / `POP64` | push / pop a virtual register | slot ids, idx, off | 6,897 / 6,872 |
| `CMP` / `TEST` families | compare or test, flags saved | +0 a, +2 b or imm, +4 flag slot, +6 idx | 1 to 381 |
| Exit variants (5) | patch the return address, `lock sub [ctx+0xd3],1`, pop 15 registers, `popfq`, `ret` | | 429 |

### Conditional-jump selectors

| Selector | Condition | Selector | Condition |
|---|---|---|---|
| `0x8f`, `0xca` | JE (ZF=1) | `0x21` | JB (CF=1) |
| `0xd2` | JNE (ZF=0) | `0x77` | JBE (CF or ZF) |
| `0x66` | JA | `0x72` | JGE |
| `0xf1` | JAE | `0x8d` | JS |

Eight more selectors (`0x94`, `0xa9`, `0xf3`, `0x67`, `0x17`, `0x4c`, `0x04` and the second `0xca`) never ran, so their conditions are unresolved.

### One loop iteration, decoded

```
op1  SUB32   ctx[0]  = (u32)(ctx[0] - ctx[8])        # acc -= step
op2  ADD32I  ctx[8] += 0x61c8864f                    # step -= 0x9e3779b1, flags -> ctx[0x40]
op3  MOV64   ctx[0x88] = ctx[0x38]                   # frame pointer = native rsp mirror
op4  ADD64I  ctx[0x88] += 0x40
op5  STORE32 *(u32*)ctx[0x88] = ctx[0]               # spill acc
op6  SUB64I  ctx[0x10] -= 1                          # counter, flags -> ctx[0x40]
op7  JCC     selector 0xd2 (JNE), taken: vip -= 0x1b6c
op8  RESET   zero ctx+0xfb..0x12d
op9  MOV64   / op10 ADD64I  (as op3, op4)
op11 LOAD32  ctx[0] = *(u32*)ctx[0x88]               # reload acc, back to op1
```

## The license checker
> **In one sentence.** A native stack machine with 17 opcodes that runs a 324-byte program once over the 8 key bytes: 8 unrolled Feistel-style rounds, then a 3-byte compare.

The Themida VM leaves through a VM exit (`ret 0`, @263235) into this interpreter at `0x7ff68a5912c0`, which runs from @263236 to @269285.

| Element | Value |
|---|---|
| Program | 324 bytes (`0x144`) at `0x7ff68a5a7710`, 175 operations |
| Constants `T` | 11 dwords at `0x7ff68a5a76d0`, right before the program |
| Workspace `B` | 32 bytes on the stack at `0xec32d8fd88` |
| Stack and limits | 32 dwords, 100,000-step cap |
| Dispatch | opcode byte through a jump table at image+`0x17ac` |
| Input in `B` | `B[0..4]` = `12 34 56 78 AB`, `B[0xc..0xe]` = `CD 63 21` |

### Opcodes

| Op | Name | Encoding | Effect | Runs |
|---|---|---|---|---|
| 0 | `POP_OUT` | 1 byte | pop into `*out`, stop | 1 |
| 1 | `PUSH_CONST` | op, idx | push `T[idx]` | 17 |
| 2 | `PUSH_B32` | op, idx | push the little-endian dword `B[idx..]` | 48 |
| 3 | `STORE_B32` | op, idx | pop into `B[idx..]` | 40 |
| 4 | `PUSH_B8` | op, idx | push the byte `B[idx]` | 6 |
| 6 | `XOR` | 1 byte | `a ^= b` | 27 |
| 8 | `MUL` | 1 byte | `a * b mod 2^32` | 8 |
| 9 | `OR` | 1 byte | `a OR b` | 2 |
| 10 | `ROL_IMM` | op, n | `rol32(a, n)` | 8 |
| 11 | `SHR_IMM` | op, n | `a >> n` | 8 |
| 14 | `JZ_ABS16` | op, lo, hi | pop; jump if zero | 1 |
| 15 | `JMP_ABS16` | op, lo, hi | jump | 1 |
| 16 | `PUSH_IMM8` | op, pad, imm | push `imm` (scratch) | 8 |

Opcodes 5, 7, 12 and 13 exist in the jump table but never ran, so they are not decoded. The counts above add up to the 175 dispatches.

### The program

Eight rounds of 20 operations at a `0x25`-byte stride, then a 15-operation tail:

```
round r = 1..8 (offset 0x25*(r-1)):
  PUSH_IMM8 imm_r ; STORE_B32 0x10           # scratch, never read back
  PUSH_B32 4 ; PUSH_CONST r ; XOR ; ROL_IMM 5
  PUSH_CONST 0 ; MUL ; STORE_B32 8           # m = rol32(v1 ^ T[r], 5) * T[0]
  PUSH_B32 8 ; SHR_IMM 15 ; PUSH_B32 8 ; XOR # (m >> 15) ^ m
  PUSH_B32 0 ; XOR ; STORE_B32 8             # ... ^ v0
  PUSH_B32 4 ; STORE_B32 0                   # v0 = old v1
  PUSH_B32 8 ; STORE_B32 4                   # v1 = new value

tail (offset 0x128):
  PUSH_B8 0 ; PUSH_B8 0xc ; XOR
  PUSH_B8 1 ; PUSH_B8 0xd ; XOR ; OR
  PUSH_B8 2 ; PUSH_B8 0xe ; XOR ; OR         # residue over the low 3 bytes
  JZ_ABS16 0x0141                            # residue == 0 -> success stub (never read)
  PUSH_CONST 9 ; JMP_ABS16 0x0143            # residue != 0 -> push T[9] = 0
  POP_OUT                                    # *out = 0
```

The table is `T[0] = 0x9e3779b1` (used every round) and `T[1..8] = 0xc0ffee42, 0x2dd0d69f, 0x9d01d822, 0x5c67e35e, 0x83c0655e, 0x144bbd51, 0x54907d71, 0x36b882c8`, then `T[9] = 0`.

### The algorithm, in pseudo-code

```
v0, v1 = u32le(B[0:4]), B[4]                  # 0x78563412, 0xab
for r in 1..8:
    m = rol32(v1 ^ T[r], 5) * T[0] & 0xffffffff
    v0, v1 = v1, ((m >> 15) ^ m) ^ v0
residue = OR over i < 3 of (byte(v0, i) ^ B[0xc + i])     # 03 c9 9b vs cd 63 21 -> 0xfe
return 1 if residue == 0 else 0
```

### Python verification simulator

A recomputation of the checker that reproduces the trace at the eight round boundaries (`0x4b4b3990`, `0xeb84178c`, …, `0x4639048f`). It does not solve for any input:

```python
M = 0xFFFFFFFF
T = [0x9E3779B1, 0xC0FFEE42, 0x2DD0D69F, 0x9D01D822, 0x5C67E35E,
     0x83C0655E, 0x144BBD51, 0x54907D71, 0x36B882C8, 0x00000000, 0x00000001]

def rol32(x, n):
    return ((x << n) | (x >> (32 - n))) & M

B = bytes.fromhex("12345678ab") + bytes(7) + bytes.fromhex("cd6321")   # the trace's buffer
v0, v1 = int.from_bytes(B[:4], "little"), B[4]
for r in range(1, 9):
    m = (rol32(v1 ^ T[r], 5) * T[0]) & M
    v0, v1 = v1, ((m >> 15) ^ m) ^ v0
    print(r, hex(v1))                       # matches the trace at each round
residue = 0
for i in range(3):
    residue |= ((v0 >> (8 * i)) & 0xFF) ^ B[12 + i]
print(hex(v0 & 0xFFFFFF), hex(residue))     # 0x9bc903 -> low bytes 03 c9 9b, residue 0xfe
```

## Key functions
> **In one sentence.** The pseudo-code of the functions that carry the logic.

### `main()`

```
def main(argc=2, argv=0x21f171850f0, envp=0x21f170e98a0):
    crt_entry_common_main(argc, argv, envp)               # stage 1: argv[1] copied to the heap
    themida_vm_entry_with_reloc_init(argc, argv, envp)    # stage 2: rebase the table, enter the VM
    #   validate the format, hex-decode to 12 34 56 78 AB CD 63 21
    #   checker(B) -> 0 ; cmp [out], 1 -> ZF=0, the JZ falls through   (@271267)
    themida_vm_license_check_and_200k_mix_loop(license=argv[1])        # stages 3-5
    locked_format_to_stream("Invalid license.\n")                      # returns 0x11
    exit_stub_zero_args(1)                                             # exit code 1
```

### `themida_vm_license_check_and_200k_mix_loop`

```
vip = 0x7ff68a647e66                     # first record, static bytecode
assert len(license) == 0x19 and license_format_ok(license)
B = hex_decode(license)                  # 12 34 56 78 AB CD 63 21
out = license_checker(B)                 # 175 ops, 8 rounds, 3-byte compare -> 0
if out == 1: goto unread_bytecode_0x7ff68a65db6a
G = 0x5eed1234 ^ 0x2b77e081              # 0x759af2b5, stored @274536
fnv = fnv1a(44 bytes at 0x7ff68a5a76d0)  # 0x18c991cd, never compared
peb.BeingDebugged == 0 and peb.NtGlobalFlag & 0x70 == 0
acc = step = 0
for _ in range(200000): acc -= step; step -= 0x9e3779b1     # 0x07e99360, unused
G ^= 0x11fe6c93                          # 0x64649e26, bytecode constants only
equal = (G == 0x5eed1234)                # False -> sete al = 0 -> JE taken
locked_format_to_stream("Invalid license.\n") ; return 1
```

### `themida_vm_entry_with_reloc_init`

```
vm_enter(0xc0a14)                        # jmp @86735
table = image_base + 0x48684 ; count = 0x291          # 657 qwords
while count: *(u64*)table += image_base ; table += 8 ; count -= 1     # exits @103994
call themida_vm_license_check_and_200k_mix_loop      # @283725
```

## Decisions

| Decision | Where | Taken here | What would flip it (the analysis) |
|---|---|---|---|
| License checker result | `cmp [out], 1` @271267, JZ `0x8f` @271323 | 0: falls through, loads `0x2b77e081` | The checker stores 1, i.e. the residue over the 3 bytes is 0; which license gives that is not derived |
| Verdict | `cmp G, 0x5eed1234` @131657899, JE `0x8f` @131663080 | Different: “Invalid license.” | G equal to the seed, which the analysis finds impossible with the fixed constants |
| Anti-debug flags | `test` @1413624 and @1416479 | Both 0: two JZ taken | `BeingDebugged` is 1 or `NtGlobalFlag` has a bit of `0x70`; nothing shows either selects the failure path |
| Loop exit | JNE `0xd2` @131622976 | Falls through after 200,000 turns | The counter is non-zero after the decrement |
| Exit code | constant loaded @131679975 | 1 | The verdict compare succeeds |

## Inputs and outputs

| | What | Where it is used |
|---|---|---|
| Input | `argv[1]` = `AEGIS-1234-5678-ABCD-6321` | Copied @19973, format-checked, hex-decoded to 8 bytes, run through the license checker |
| Input | `PEB+2`, `PEB+0xbc` | Two JZ tests @1413624 and @1416479, both 0 |
| Input | Image tables (`T`, program, 44-byte hash input) | The license checker and the FNV hash |
| Input | Bytecode immediates `0x5eed1234`, `0x2b77e081`, `0x11fe6c93` | The XOR chain and the verdict compare |
| Input | Timing sources | None observed |
| Output | `Invalid license.` on stdout | 17 bytes, printed @131673467 |
| Output | Exit code 1 | A constant loaded by the VM @131679975, seen at @131692630 |

## Limits
- The trace only records the path taken: the success side of the JZ (`0x7ff68a65db6a`) and of the JE (`0x7ff68a6474b6`) were never read.
- Which license passes the checker is not derived.
- Eight conditional-jump selectors never ran, and 587 of the 657 handler-table entries were never dispatched.
- The FNV origin of `0x18c991cd` is inferred from the basis and the XOR/multiply pattern; a search for the constants found nothing.
- The doubles of the `comisd` (near `0x7ff68a5a7870`) were not read.
- Forward taint saturates inside the VM's context save, so independence claims rest on state history and register reads at chosen instants.

## Cost

| Item | Estimate | Basis |
|---|---|---|
| Sonnet 5 API | ≈ €55 | The model's tokens over the 1 h 30 session. |
| Protovision tool calls (MCP) | 2,000 credits ≈ €15 | About 4,000 calls at 0.5 credit, i.e. ≈ €0.004 per call (Pro pack: 6,000 credits for $49, $1 ≈ €0.92). |
| Opening the trace | 500 credits ≈ €4 | Capture and indexing are local; the model never reads the 131.7M instructions, only the answers to its queries. |
| **Total** | **≈ €74** | ≈ €49 per hour, ≈ €0.56 per million instructions. |

Prompts: the default analysis protocol, then one follow-up: “analyse the VM in detail”. Estimates.
