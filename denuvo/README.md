![Denuvo write-up](https://raw.githubusercontent.com/protovisionrun/writeups/main/img/denuvo.png)

> [!WARNING]
> **AI-assisted analysis.** This write-up comes from a multi-agent AI analysis run under an automated verification protocol that requires evidence from the recording. It has not been verified line by line by a human, so read it as leads to check rather than as a reference. It stays abstract on purpose, for legal reasons.

# Denuvo: how the protection works

## Scope

- Target: one protected PC title. PE file of about 1.2 GB with 16 sections.
- Data: one full launch, recorded. More than 100 billion instructions.
- Method: dynamic analysis. No source code.
- The protector is attributed to Denuvo. The program shows no product name.
- One run only. "Not seen" does not mean "absent".
- Not published: instants, addresses, handles, identifiers, host names.
- Keys and constants of the protector are written as symbols: K1, K2, K3, TABLE.

## Summary

Three separate parts run in the process:

- **The protector.**
  - It hides its code in four VMs.
  - It calls the kernel directly.
  - It hashes about 100 driver and module files.
  - It builds a masked document that describes the process and the machine.
  - Nothing in the run is decided from this document. It is not found in any request.
- **The online service of the title.**
  - It is the only licence-like exchange.
  - The title sends a platform ticket at login.
  - The answer carries a configuration, account privileges and a gateway token.
  - No licence API, activation token or hardware-bound check was found locally.
- **A third-party anti-cheat analytics SDK.**
  - It posts the machine configuration and input sequences to its own service.
  - It is independent of the protector.

The permission to run seems to rest on the server login. The protector seems to act as an integrity and environment reporter.

Open points:

- Where does the document go?
- Is there a periodic online check?

## Flow

```text
entry stub
 └─► VM A: APIs resolved by name ─► hidden threads run VM C and D
      └─► kernel calls through syscall gateways
           numbers read from clean ntdll / win32u copies
           ├─► debugger probes, sweeps
           ├─► machine identity (HWID)
           ├─► platform ticket and user id
           └─► integrity visits, parent launcher first
                    │  each of these writes members of
                    ▼
           telemetry document, one page
                    │  VM B rewrites each byte with a keystream
                    ▼  the document itself is not seen leaving

game tables ─► serializer ─► report batches ─► OS TLS ─► server
server answer ─► typed tree ─► countdown ─► next batch
login answer ─► gateway token ─► own TLS client ─► WebSocket
analytics SDK ─► its own request
```

| Block | What it is | Gives to |
|---|---|---|
| Entry stub, VM A | Resolves APIs by name. Runs the first SHA-256. Starts the hidden threads. | Every later block |
| Syscall gateways | `syscall ; ret` blocks reused for every kernel call. | All kernel calls |
| Clean copies of `ntdll` and `win32u` | Disk copies mapped only to read `mov eax, N` from each `Nt*` stub. | The gateways |
| Probes and sweeps | Debugger and tool checks. Thread and window lists. | VM stack cells |
| Identity collection | Registry values, firmware table, volume serial, CPU data. | The document |
| Integrity loop | One file per visit: signature check, SHA-256, hex text. | The document and the journal |
| Document | One page of `"key":value` members. | VM B rewrite, page copy, journal |
| Byte program and keystream | The 66-pass VM B program and the ChaCha-family mask. | The masked document |
| Report batches | 16-byte records built by an image serializer from game tables. | The TLS request |
| Server answer | Typed tree, dictionary, countdown. | The next batch |
| Analytics SDK | Machine configuration and input sequences. | Its own HTTPS request |

## 1. Launch structure

| Stage | Behaviour |
|---|---|
| Stub | Sets up the stack. Clears the trap flag (TF). Jumps into the protected code. |
| Imports | VM A resolves them name by name. The code writes each name to memory one character at a time. No import table lists them. |
| Hidden threads | Two threads, created with a direct `ZwCreateThreadEx` and flags `0x44` (hide from debugger). They run VM C and VM D. They run the sweeps of chapter 5. |
| Library loading | `wintrust` loads. `WinVerifyTrust` checks the platform library. Then the platform library loads. |
| Worker threads | The C runtime starts. The title creates many worker threads. |
| Main | The original `WinMain` runs last. |

| Measure | Value |
|---|---|
| Threads | 141 `CreateThread` (78 from the image), 2 `ZwCreateThreadEx`, 4 `_beginthreadex` |
| Allocations | About 7.9 k `VirtualAlloc` from protected code. All are read-write. No allocation makes an executable page. |
| API call forms | Six: slot `call`, relay, register `call`, computed jump, `ret` used as a jump, `jmp` with a forged return |

**Trampolines.** Some image functions are replaced at each call by a body made on the spot.

- An emitter in the image writes a few hundred dwords into a new region.
- It enters the region with push/ret.
- The body re-encodes its argument slots. It loads a pointer from a cell and jumps back into the image.
- Observed bodies: a two-lock handler constructor, an animation easing-curve setter, a 95-entry search loop.
- None reads a response body. No server data selects one.

**The two hidden threads.**

| Thread | Work |
|---|---|
| First | One process list (class 5: size probe, then snapshot). Then one `NtUserBuildHwndList` per thread id. `NtUserGetClassName` and `NtUserInternalGetWindowText` on the handles found. About 45 bursts until near the end of the run. |
| Second | The thread sweep (chapter 5). Then a window scan: window list, class name, title, foreground window, owner process. The scan takes the rest of the run. |

- Neither thread calls delay, wait or yield. The pace is the work itself.
- No exit service is seen from either thread.
- The kernel answers (names, titles, handles) are not in the trace. The match against internal digests stays inside the VM.

## 2. The virtual machines

There are four dispatch loops: A, B, C and D. The VM reads a word. The word is keyed by its own position. The same word at two positions reaches two handlers.

| VM | Role |
|---|---|
| A | Import resolution. First isolated SHA-256. |
| B | Builds and rewrites the document. File reads for the integrity loop. Driver signature checks. |
| C | Hidden thread. |
| D | Hidden thread. D uses an addition where the others use the xor in the keyed index. |

| Register | Role |
|---|---|
| `r15` | Bytecode pointer (ip) |
| `r14` | Bytecode base |
| `r13` | Base of the local-variable frame |
| `rsp` | VM stack = native stack |

| Rule | Value |
|---|---|
| VM pointer | Bit 63 set |
| Handler entry | 21 instructions after the start of the pass |
| `r15` advance | Done by the handler: 2 for a word, 10 for a 64-bit immediate, 0x22 only at three absolute jumps |
| Byte load/store through a pointer | Xored with an 8-bit constant specific to the handler |
| Locals | Encoded cell by cell |

```c
typedef struct {
    const uint8_t *ip;          /* r15 */
    const uint8_t *code_base;   /* r14 */
    uint64_t      *sp;          /* rsp */
    uint8_t       *frame;       /* r13 */
} Vm;
#define VM_POINTER (1ULL << 63)

void run(Vm *vm) {
    for (;;) {
        uint16_t word  = *(const uint16_t *)vm->ip;
        uint64_t pos   = vm->ip - vm->code_base;
        uint16_t index = word - (uint16_t)(K1 ^ pos);   /* only the low 16 bits of K1 */
        uint32_t entry = TABLE[index] ^ K2;             /* 4 bytes per entry */
        ((Handler)(IMAGE_BASE + entry))(vm);            /* the handler moves ip */
    }
}
```

The same operation exists under several code addresses ("copies"). The dispatcher can reach any copy for the same meaning. This is the polymorphism.

| Operation | What it does | Stack effect | Copies |
|---|---|---|---|
| `xor` | a XOR b | pops 2, pushes 1 | 1 |
| `and` | a AND b | pops 2, pushes 1 | 2 |
| `or` | a OR b | pops 2, pushes 1 | 1 |
| `shl` | Shift left. Bit 7 of the count is cleared, then mod 64. | pops 2, pushes 1 | 1 |
| `add` | a + b | pops 2, pushes 1 | 1 |
| `dup` | Copies the top cell. | pushes 1 | 3 |
| `swap` | Exchanges the two top cells. | pops 2, pushes 2 | 3 |
| `drop` | Discards the top cell. | pops 1 | 1 |
| push 64-bit constant | Constant after the word, decrypted by its position. | pushes 1 | 2 |
| push local pointer | Address of a frame variable (`r13 − offset`, bit 63 set). | pushes 1 | at least 6 |
| load 64 bits / 1 byte | Replaces a pointer with the value it points to. | pops 1, pushes 1 | 3 / 2 |
| store 64 bits / 1 byte | Writes a value through a pointer. | pops 2 | 3 / 2 |
| `select` | `A != 0 ? B : C` | pops 3, pushes 1 | 2 |
| absolute jump | `ip = code base + popped value` | pops 1 | 1 |

```c
void op_xor(Vm *vm) { uint64_t a = pop(vm), b = pop(vm); push(vm, a ^ b); vm->ip += 2; }
void op_shl(Vm *vm) {
    uint64_t count = pop(vm) & 0x7F;     /* bit 7 cleared first */
    uint64_t value = pop(vm);
    push(vm, value << (count & 63));     /* hardware shift mod 64 */
    vm->ip += 2;
}
void op_push_imm64(Vm *vm) {
    uint64_t raw = *(const uint64_t *)(vm->ip + 2);
    uint64_t pos = (vm->ip + 2) - vm->code_base;
    push(vm, raw - (K3 ^ pos));          /* immediate encrypted by its position */
    vm->ip += 10;
}
void op_select(Vm *vm) { uint64_t A = pop(vm), B = pop(vm), C = pop(vm); push(vm, A ? B : C); vm->ip += 2; }
void op_jump(Vm *vm)   { vm->ip = vm->code_base + pop(vm); }
```

No conditional jump exists. A test is: push condition, push target-taken, push target-next, `select`, `jump`. The `jae` / `jb` to the same address are noise.

**Reaching the outside.** A VM calls an API through a thunk. The API returns into the VM, not into a native caller.

```text
VM B: load masked slot (xor) ─► caller stub ─► thunk: pop return address, switch stack,
      set a computed continuation ─► jmp API ─► API ret ─► continuation inside the VM
```

**The per-byte program.** One pass is one turn of the loop and one handler. Byte 0 of a member takes 66 passes. Byte 1 takes 68. The operations are the same, the handlers differ.

```c
void process_one_byte(uint8_t *doc_byte, uint8_t *mask_cell, uint64_t *flags_cell) {
    uint8_t mask   = *mask_cell;          /* loaded just before: next keystream byte */
    uint8_t result = *doc_byte ^ mask;    /* pass 1: the XOR */

    /* passes 2..51: rebuild the flags an x86 XOR sets */
    *flags_cell = 0x202;                  /* 2-7:  clear CF|OF */
    /* 8-14:  skip the "set ZF" block if result != 0           (reading: ZF) */
    /* 15-36: mask the cell; skip the "set PF" block if parity is odd (reading: PF) */
    if (result & 0x80) *flags_cell |= 0x80;   /* 37-51 (reading: SF)  0x202 -> 0x282 */

    *mask_cell = result;                  /* pass 52: scratch copy */
    /* 53-61: destination = (V50 << n) + V70;  62-63: push an immediate, drop it (noise) */
    *doc_byte = *mask_cell;               /* 64-66: reload, then store8 */
}
```

This is the EFLAGS image of a virtualised `xor al, mask`. The flags reading fits all observed values. The exact meaning of each of the three tests is not proved.

| Technique | Effect |
|---|---|
| Position-keyed immediates | The same literal has different bytes at different places. |
| Per-handler local encoding | Separate constants for byte load and byte store. |
| Algebraic noise | `a xor b` written as `a + b − 2(a & b)`. Cancelling push/pop pairs. Opaque predicates. |
| Two program copies | Even and odd positions run two copies far apart in the bytecode. |
| Clock-selected store | `rdtsc` picks one of four equivalent stores. The result never depends on it. |

Decoding method:

- Take the handler 21 instructions after the pass start.
- Measure the stack before and after.
- Keep the operation only when the values agree.
- Check the stack depth on every pass.
- Two independent checkers re-derived a sample.

## 3. Platform integration and licence

The title uses the platform client in four ways. All succeed. No licence API is executed.

| Use | Detail |
|---|---|
| Restart gate | Reads the application-id environment variable (7 characters). Converts it. Returns 0. |
| Initialisations | Three. |
| Identity | One read: the 64-bit user id. Then it is written to the document. |
| Signature | Verification of the platform library. |
| Ticket and name | Calls through interface vtables. No export name. |

```text
env: three application / game / overlay id variables are read
pass 1 (VM):       restart-gate ─► 0 ─► InitSafe ─► IsSteamRunning ─► SetBreakpadAppID
pass 2 (loader):   restart-gate ─► 0 ─► InitFlat            (after WinVerifyTrust = 0)
pass 3 (callback): restart-gate ─► 0 ─► SteamInternal_SteamAPI_Init ─► 9 × RegisterCallback ─► RunCallbacks loop
```

**The program does not build the application ticket.** The platform client makes it. The title asks over a local pipe. The title VM only encodes it in base64.

```text
title:   async request (ISteamUser vtable idx 21) ─► completion test (Utils idx 11) ─► read (idx 22)
client:  WriteFile (request) ─► ReadFile 4 bytes ─► ReadFile 149 bytes (pipe)
         ─► memcpy 149 ─► 6 header bytes dropped ─► 143 bytes copied to the caller
title VM: alphabet written, then 192 base64 characters written one at a time
```

- The 143 bytes are a 15-byte header (protobuf-like fields 1 to 4, then field 5) and a 128-byte block.
- The player name takes the same path: a 24-byte reply, 28 base64 characters.
- The title asks for the ticket twice: once for the document, once for the login request.
- The two tickets have the same envelope and different values. The login does not reuse what the document holds.

**Signature check of the platform library.**

```c
LoadLibraryW(L"wintrust");        /* WinVerifyTrust resolved by 64-bit FNV-1a over export names */
verdict = WinVerifyTrust(action = 1);   /* returned 0 */
WinVerifyTrust(action = 2);             /* close */
FreeLibrary(wintrust);
LoadLibraryW(L"steam_api64");
```

Other facts:

- The EOS anti-cheat-client-null variable is absent.
- A vendor DLL launches a companion updater executable 5 times.
- 4 `MoveFileExW` calls rename temporary files.

## 4. Integrity and SHA-256

An import-free SHA-256 routine, called by the VM, runs in two forms.

| Form | Detail |
|---|---|
| Isolated call | The platform library (a few hundred KB), read by direct `NtReadFile`. |
| 108 visits | The parent launcher (visit 1) and 107 driver and module files. About 290 MB in total (35 KB to 120 MB per file). |
| Before visits 2 to 108 | A `WinVerifyTrust` call. |
| Digest | 32 bytes, re-read one by one by the VM. 64 uppercase hex characters go into the document. |

- The isolated digest is an exception. The VM reads its 32 bytes, finds no comparison and drops the result.
- Counting calls rather than visits, the routine returns 239 times and `WinVerifyTrust` is entered 489 times. How this relates to the 108 visits is not established.

```c
sha256_isolated(platform_lib);
for (int visit = 1; visit <= 108; visit++) {
    if (visit >= 2) WinVerifyTrust(file[visit], open_file_handle);

    hour        = utc_hour(*(uint64_t *)KUSER_SHARED_DATA_SYSTEMTIME);   /* 0x7ffe0014 */
    branch_case = hour & 3;                    /* only case 3 runs */

    digest = sha256(buffer[visit], length[visit]);

    if (*guard_cell == GUARD) raise_alarm();         /* never taken */

    hex64 = vm_read_bytes(digest);
    write_report_member(hex64);                      /* parentProcessSHA256 or sha256 */
}
```

**Visit 1: the parent launcher.**

```text
NtQueryInformationProcess(process handle, class 0x2b): size probe (0x62 bytes)
  ─► launcher path typed into a page ─► NtCreateFile ─► NtQueryInformationFile (size)
  ─► NtReadFile in one call into a fresh buffer ─► SHA-256
  ─► 64 uppercase hex ─► member parentProcessSHA256 ─► path ─► member parentProcessPath
```

- An off-trace SHA-256 of the launcher file gives the value read from the page.
- No comparator of that digest exists in the trace. Any verdict is outside the trace.

| Measure | Value |
|---|---|
| UTC hour reads | 83, all in the same hour. The visits span about 20 minutes. |
| Cadence | Median 4.8 s between visits. |
| `BCryptHashData` | About 21 k entries, all from Windows DLLs. |
| `BCryptVerifySignature` | About 480 entries, from `CRYPT32.dll` and `rsaenh.dll`. |

**Journal record.** One record per visit goes to the document copy (chapter 9).

```json
{ "path": "<path>", "size": 0, "sha256": "<hex 64>", "impHash": "<...>", "signature": "<...>",
  "internalName": "<...>", "image": "<...>", "name": "<...>" }
```

## 5. Process protections and anti-debug

The protected code calls the kernel itself. It does not use the ntdll exports.

| Element | Value |
|---|---|
| Service number | In `rax` |
| Arguments | `r10`, `rdx`, `r8`, `r9` |
| Target | A two-instruction `syscall ; ret` gateway, or a block made at run time |
| Service names | From the local `ntdll.dll` (same build, same numbering as the trace) |
| Loaded DLLs (Steam overlay, NVIDIA, Windows) | Install hooks and test for a debugger on their own |

```text
gateway:   pop rax (number) ─► r10, rdx, r8, r9 ─► jmp ─► syscall ; ret ─► back into the VM
           about 230 gateway blocks in the image; about 18 000 passes through them
generated block (outside the image):
           gs:[0x60] ─► PEB+0x18 ─► Ldr+0x30 ─► module list (53 or 146 turns)
           number rebuilt by arithmetic ─► syscall ─► ret     (14 calls: 0x36 ×7, 0x152 ×7)
```

Direct system calls, by number:

| No. | Name | Use |
|---|---|---|
| `0xd` | `NtSetInformationThread` | Class `0x11`: hide a thread from the debugger (6 threads). |
| `0x19` | `NtQueryInformationProcess` | Debug port (7), debug flags (`0x1f`), debug object (`0x1e`). Class `0x2b`: image path of the parent launcher. |
| `0x10` | `NtQueryObject` | Class 3, two calls: size probe, then a walk of the list of 73 types. |
| `0x50` | `NtProtectVirtualMemory` | Make three places of the loaded `ntdll.dll` writable, then restore. |
| `0x55 0x11 0x18 0x6 0x1e 0xf` | open, size, buffer, read, free, close | File reads from disk. The debugger-evasion driver device (fails). |
| `0x4a 0x28 0x2a` | section, map, unmap | Clean copies of `ntdll.dll` and `win32u.dll`, read for their service numbers. |
| `0x23` | `NtQueryVirtualMemory` | Name of the module containing an address. |
| `0x12 0x17` | `NtOpenKey`, `NtQueryValueKey` | Identity values from the registry, plus two display EDIDs. |
| `0x36` | `NtQuerySystemInformation` | Process list (class 5). |
| `0x13a 0x25 0xf` | `NtOpenThread`, `NtQueryInformationThread`, `NtClose` | Thread sweep, 4 687 turns. |
| `0x101 0xfb` | `NtGetNextThread`, `NtGetContextThread` | Enumerate own threads. Read a thread context. |
| `0xba 0x4 0x20 0xc9` | mutant, wait, release, create thread | Three anonymous mutexes. A thread created with flags `0x44`. |
| `0x152` | `NtQueryFullAttributesFile` | Attributes of `ntdll.dll` on disk. |
| `0x100e`–`0x1074` | graphics services | Enumeration and description of windows. |

| Mechanism | Count |
|---|---|
| Direct `syscall` through gateway or isolated block | About 18 000 passes and about 190 blocks (VM code) |
| Direct `syscall` from generated blocks | 14 (7 + 7) |
| `cpuid` | 38 |
| `DeviceIoControl` | 36, from 11 sites: USB hubs, codes `0x220408`, `0x220410`, `0x220448` |
| `IsDebuggerPresent` | 6, from DLLs only. Returns 0. |
| `NtSetInformationThread` through ntdll | About 126 k, class `0x38`, current thread |
| `VirtualProtect` | 111, from DLLs (Steam overlay, SETUPAPI, D3D12Core) |
| `WriteProcessMemory` | 27, from the Steam overlay: a 5-byte `E9` jump |
| `EnumerateLoadedModules` | 88, on the title's module |
| `FindWindowA` | About 14 k, from a screen-capture DLL |

The Steam overlay hook pattern is `VirtualProtect(addr, 1, 0x40); WriteProcessMemory(addr, E9+rel32, 5); VirtualProtect(addr, 1, 0x20)`. No call reads another process's memory.

**Anti-debug actions.**

| Action | Detail |
|---|---|
| Current thread hidden | `ThreadHideFromDebugger`. It is the first system call of the run. |
| Five other threads hidden | Through thread handles, later. |
| Debug port read | Process, early. |
| Debug flags and debug object read | Process. |
| Object types asked | 73 types, two calls, walked one by one. |
| `DbgBreakPoint`, `DbgUiRemoteBreakin` | Made to return in the loaded `ntdll.dll`, one byte each. |
| Exception callback | An 8-byte cell of `.mrdata`, called by `KiUserExceptionDispatcher` before any handler. |
| Thread context | Read with the debug-register flag. |
| Debugger-evasion driver | Direct `NtCreateFile` on its device name. The handle stays 0. |

| Probe | Answer | What the code does next |
|---|---|---|
| Debug port (class 7) | 0 | Value loaded 7 times onto the VM stack. |
| Debug flags (`0x1f`) | 1 (no debugger) | Mixed into a VM stack cell. |
| Debug object (`0x1e`) | 0 | Loaded, back to the dispatcher. |
| Dr0 to Dr3 | All 0 | Read by the VM loader. |
| `ThreadHideFromDebugger` | Status not tested | `rax` overwritten with a constant. |
| Object types (class 3) | 73 types | List walked. Name of the debug type read. |

- No real jump depends on these values. The test is VM bytecode.
- Only the "no debugger" path ran, to the end of the run.

**Process and thread sweep.** The second hidden thread runs it.

```c
NtQuerySystemInformation(class = 5, size_probe);
NtQuerySystemInformation(class = 5, buffer);

for (entry = first; entry; entry += entry->NextEntryOffset) {
    for (i = 0; i < entry->name_length; i++)
        compare_with_internal_digests(hash_char(name[i]));    /* VM hash block */

    for (each (pid, tid) pair read) {                         /* 4 687 rounds */
        thread = NtOpenThread(access = 0x800, pid, tid);
        length = NtQueryInformationThread(thread, class = 0x26, buffer16);
        if (length != 0x10) read_and_hash_name(thread, length);   /* 0x10 = unnamed thread */
        NtClose(thread);                                      /* about 60 ms per round */
    }
}
```

- No plaintext tool list exists in this code.
- The name digest is a 64-bit value. The VM computes it character by character. It compares it there with internal reference values.
- One window is searched by name: `PROCMON_WINDOW_CLASS`, through `NtUserFindWindowEx`. The code types the name right after the debug-port probe.
- Window sweeps by thread id: 1 699 calls, then 712. Class name and text reads: 124 pairs.
- A match has no visible effect. The run goes on to its end.

**Clean copies of system libraries.**

```text
ntdll.dll  : NtCreateFile ─► NtCreateSection ─► NtMapViewOfSection ─► NtUnmapViewOfSection
win32u.dll : NtCreateFile ─► NtCreateSection ─► NtMapViewOfSection  (view kept until the last reads)
files      : NtCreateFile ─► NtQueryInformationFile (size) ─► NtAllocateVirtualMemory ─► NtReadFile
             ─► NtFreeVirtualMemory ─► NtClose
```

- The code walks the PE header, then the export names.
- For each `Nt*` function it reads the first dword of the stub (`4c8bd1b8`), then the immediate of `mov eax, N`.
- The numbers `0x152` and `0x13a` come only from the clean copy.
- The two copies serve only to read service numbers. Nothing is compared or restored.

## 6. Environment and hypervisor probing

The code runs 38 `cpuid` instructions.

| Origin | Count |
|---|---|
| `cpuid ; ret` blocks | 25 (23 addresses) |
| Generated blocks | 9 |
| In clear in one image function | 4 |

| Leaf | Reads |
|---|---|
| 0 | 1 |
| 1 | 9 |
| 7 | 1 |
| `0x80000000` | 1 |
| `0x80000002`–`0x80000004` | 26 |
| `0xb`, `0x4000000x`, `0x80000001`, `0x8000001F` | Never |

- Only the CRT ISA initialisation branches on a result (vendor, SSE4.2, AVX/OSXSAVE, ERMS).
- The hypervisor bit of `ecx` (leaf 1) is present at all 9 reads. No code tests it.
- The code masks it at one site, or mixes it into VM state.
- The text `CheckHypervisorType` is data in a graphics-driver file. The SHA-256 reads it. No code of that region runs.
- The member `cpuid_8000001F_EAX` is made by a VM loop. No matching `cpuid` exists in the trace.
- No `cpuid` is timed. No `QueryPerformanceCounter` runs within 9 000 instructions of one.

```c
ecx = cpuid(leaf = 1).ecx;      /* bit 31 = 1 */
ecx &= MASK;                    /* bit 31 cleared */
ecx ^= CONSTANT;
vm_context = mix(ecx);          /* add, imul */
/* no bt, test or cmp on the bit */
```

A value mixed into the VM state can change later behaviour. "No branch" does not mean "no effect".

## 7. Hardware ID

The code collects the identity in three passes. Values are not published.

| Pass | Content |
|---|---|
| 1 | `GetUserNameW`, `GetVolumeInformationW`, `GetComputerNameW` read into one scratch buffer. Nothing reaches the document. The same three calls repeat later with other buffers. |
| 2 | VM B writes the identity fields: names, volume serial (`GetVolumeInformationA`), four CRC-64 fingerprints from the NT registry, install date, `cpuHWID`. |
| 3 | `GetSystemFirmwareTable('RSMB')` twice. A receiver fills the hardware object. |

| Value | Source | Document field |
|---|---|---|
| Volume serial | `GetVolumeInformationA` | `volumeSerial` (9 digits) |
| `DigitalProductId` | NT registry | `windowsProductIdCRC64` |
| `ClientHWID` | NT registry | `msLicensingHwidCRC64` (value name only) |
| `SMBiosData` | NT registry | `smBiosDataCRC64` |
| `MachineGuid` | NT registry | `cryptMachineGuidCRC64` |
| `InstallDate` | NT registry | `windowsInstallDate` (10 digits) |
| Two display EDIDs | NT registry, relative opens, before the identifiers | `displayEDIDs` |
| Name decoded by an internal routine | Protected code | `cpuHWID` (9 digits) |

- Registry access is direct, by raw `syscall`. The reads have the shape of a value query: a key handle and a value name.
- The two display-EDID queries pass a null data pointer.
- The value names form one after another in a work buffer. A later name overlays the tail of the previous one.
- The VM computes the fingerprints as CRC-64 values over the raw registry values. The common CRC-64 constants do not appear as immediates. The polynomial is not identified.
- `cpuHWID` is the one identifier whose source name is hidden. An internal routine decodes its registry or API name before use.

```c
struct hw_object {                 /* filled in pass 3 */
    char s0[36];                   /* built after the SMBIOS table read    */
    char s1[23];                   /* built after a registry string read   */
    char s2[26];                   /* built after the RtlGetVersion call   */
    int  cpu_count;                /* GetSystemInfo                        */
    int  registry_dword;
    char cpu_brand[47];            /* processor brand string               */
    int  last_dword;
};
```

- The SMBIOS table is about 5.9 KB, with an 8-byte header. The code parses the baseboard (type 2) and chassis (type 3) records.
- The code reads USB state with `DeviceIoControl` on hubs: 8 calls, then 28 later, then about 12 more. At least 48 are visible.
- The walk is by hand. The code keeps only two structures. A jump table dispatches the chassis type byte.
- The consumers of the resulting object are not identified.

## 8. The document

The document is JSON-like. VM B reads and rewrites it in place. It fits in one memory page.

| Item | Value |
|---|---|
| Size | About 8 KB (8 169 bytes) |
| Member | One head byte, written once. Then `"key":value`. |
| Layout | Contiguous members, no separator |
| Rewrite | VM B, member by member, byte by byte, in place |
| Final sweep | Reads the whole 8 192-byte page |

```text
[head]"eventID":0[head]"eventSubID":0 ... [head]"field":"value"[head]"field":"value" ...
 1 byte, written once                    contiguous members, no separator
```

**Member life cycle.**

```text
1. head byte written (traced store)        2. member text appears (no traced write)
3. read A: each byte read once
4. rewrite B: read, 66 to 68 passes of the VM B byte program, write back to the same place
5. sweep C: re-reads everything, writes nothing in the page
```

- Writes come in two bursts: a long first one, a shorter second one.
- For identity members, only the head byte is a traced store. The rest appears at its first read.

```json
{
  "eventID": 0, "eventSubID": 0, "eventIndex": 0, "eventSum": 0,
  "steamAppTicket": "<base64 192>", "steamPersonaName": "<base64 28>",
  "parentProcessSHA256": "<hex 64>", "parentProcessPath": "<path>",
  "runningOnWine": 0, "runningOnARM64": 0, "utcTimezone": "<1 digit>",
  "cpuMakeModel": "<make>", "processorFeatures": "<64 bits 0/1>", "cpuid_8000001F_EAX": "<32 bits 0/1>",
  "computerName": "<name>", "userName": "<name>", "displayEDIDs": ["<19 digits>", "<18 digits>"],
  "isForeground": 0, "processId": "<5 digits>", "startupTime": "<10 digits>",
  "steamUserId": "<17 digits>", "steamAppId": "<7 digits>", "volumeSerial": "<9 digits>",
  "windowsProductIdCRC64": "<19>", "msLicensingHwidCRC64": "<signed 20>", "smBiosDataCRC64": "<signed 20>",
  "cryptMachineGuidCRC64": "<19>", "windowsInstallDate": "<10>", "gameDataCRC64": "<signed 20>",
  "cpuHWID": "<9 digits>", "memScanCount": 0,
  "usbControllers": [ { "productName": "", "manufacturer": "", "serialNumber": "<hex>", "speed": 0,
      "usbClass": 0, "usbSubClass": 0, "vendorId": 0, "productId": 0, "bcdDevice": 0,
      "config": { "totalLength": 0, "attributes": 0, "maxPower": 0,
        "interfaces": [ { "interfaceNumber": 0, "alternateSetting": 0, "interfaceClass": 0,
          "interfaceSubClass": 0, "protocol": 0,
          "endpoints": [ { "address": 0, "attributes": 0, "maxPacketSize": 0, "interval": 0 } ] } ] } } ],
  "handleCount": "<6 digits>",
  "services": [ { "name": "", "signature": "", "image": { "path": "", "sha256": "<hex 64>" }, "internalName": "" } ],
  "impHash": "<...>", "path": "<...>"
}
```

Notes on the members:

- `steamAppTicket`: 192 base64 characters. The code spells the ticket in a separate work buffer first, then copies it into the page.
- `msLicensingHwidCRC64`: the key name is spelled in a table of image data before the member is written.
- `gameDataCRC64`: signed CRC-64. Its input was not identified.
- `memScanCount`: a counter. It is `0` when written.
- `usbControllers`: the list read by `DeviceIoControl` on the hubs.
- `services`: name, signature, image path and SHA-256, internal name.
- `impHash` and `path`: closing members.

**Copies.**

- The members sit at fixed positions. The `usbControllers` entries are written device by device.
- The code forms values in place, digit by digit.
- The code builds the page over the first part of the run. A first sequential read of the whole page ends the construction. This is well before most of the title requests.
- Each member is complete in clear for a short time after the code deposits it. The rewrite then masks it from the left. The whole document is never readable in clear at one instant.
- Late in the run, a sweep reads the whole page again. It copies the page byte by byte into a second heap buffer of the same size.
- The code then deposits `impHash` and `path` in clear after the copied bytes. The same VM B loop masks them. The second buffer is the document being completed, not an inert copy.
- A journal of module records goes to a further copy (chapter 9).

**Where the document goes.**

- No request body read carries the document.
- No `BCryptEncrypt`, `WSASend` or `WinHttpWriteData` takes the page or its copies as input.
- The destination is not established. This does not exclude a send by a path that was not recorded.

## 9. The mask: a stream cipher, and the journal

VM B rewrites each byte of the document by xor with the keystream of a ChaCha-family cipher.

| Element | Value |
|---|---|
| Mask | A byte of the cipher output block |
| Sweep | Copies the page into another heap buffer |
| Journal | The copy grows past 20 000 bytes. One module record per integrity visit. |
| Report batches | Built by an image serializer from a typed tree, not from the document |

The buffer holds the context and the output block of the cipher. Words are 32-bit.

```c
struct stream_context {              /* 16 words */
    uint32_t constants[4];           /* the 4 constants of "expand 32-byte k" */
    uint32_t key[8];                 /* set once; values not copied */
    uint64_t counter;                /* block number, +1 per block */
    uint64_t nonce;                  /* fixed for the whole trace; value not copied */
};
uint8_t output_block[64];            /* word i = work word i + context word i (final addition) */
```

```c
struct cipher_params {               /* ChaCha family */
    int      rounds;                 /* 20: 10 iterations of a double round */
    uint32_t key[8];                 /* computed once by the VM: ARX sequence over program constants and handler immediates */
    uint64_t nonce;                  /* computed the same way, copied through a VM local */
    uint64_t block_index;            /* page offset / 64, block computed on demand */
    /* sources: an image dword + immediates; never identity, digest, API, ticket or registry */
};
```

```c
/* pass B, member position i */
clear = *a;                          /* read through the byte-load block */
mask  = output_block[offset_in_page % 64];   /* new block at every multiple of 64 page bytes */
out   = clear ^ mask;                /* pass 1 of the 66-pass program */
/* the mask depends on the block rank only: not on the member, the time or the previous output */
```

- The key and nonce come from program constants. They never come from identity, digest, API, ticket or registry data.
- Whether the key and nonce repeat across runs is untested. There is one run only.
- **Journal.** The code appends one module record per integrity visit (about 109). The copy is made by a copy the index does not see. The record is then read (A), re-read and rewritten masked in place (B), in the same pass as the document. No indexed reader and no send is traced.

## 10. Network

There are five channels.

| Channel | Volume | Chain |
|---|---|---|
| Title, HTTPS | 21 requests in a full session | `WinHttpWriteData`, Schannel encrypts, `webio.dll` sends with `WSASend` (26 sends, 10 `WSARecv`). |
| Title, WebSocket | 4 raw `connect` to port 443 | The game's own TLS 1.2 client over its own sockets. Plain upgrade request, then records encrypted and decrypted by game code, not by Schannel. |
| Epic SDK | 3 `connect`, 8 `InitializeSecurityContextA`, 11 `recv`, 22 `DecryptMessage` | `socket`, `connect`, Schannel (TLS 1.3). |
| Windows | 76 certificate-status retrievals | `cryptnet.dll`, plain HTTP to OCSP responders. |
| Analytics SDK | One request, about 1.5 KB | `WinHttpSendRequest` with the body as optional data. TLS by Schannel. The host belongs to a third-party cheat-detection service. |

```text
title:  WinHttpWriteData ─► webio ─► SealMessage ─► SslEncryptPacket ─► BCryptEncrypt (AES-GCM) ─► WSASend
        three server classes (session, services, telemetry), one connection per request
gateway: socket/connect ─► game HTTP client ─► upgrade request ─► 101 ─► records
EOSSDK: socket/connect ─► InitializeSecurityContextA ×8 ─► EncryptMessage / DecryptMessage
cryptnet: CryptRetrieveObjectByUrlW ─► plain HTTP (OCSP request in the path) ─► response
```

**Title requests.** All are POSTs (`application/octet-stream`), one connection each, from one game function.

| Request | Purpose | Plaintext |
|---|---|---|
| 1 | Session login (session server) | 728 bytes |
| 2 | Report batch (services) | 822 bytes |
| 3 | Account fetch (services) | 336 bytes |
| 4 | Debug-log push | 804 bytes |
| 5 | Telemetry event | 399 bytes |
| 6 | Report batch | 738 bytes |
| 7 and after | Session updates, more batches | About 340 bytes and up |

- Each service has its own high port. Only the telemetry server uses port 443.
- Every request after the login carries a query parameter `x`. The game does not compute it. It is a 64-bit session id. The server returns it in the first record of the login answer. The game prints it in decimal (20 digits).
- Each body starts with the same 8-byte tag. Then 32-bit words follow, separated by a constant dword.
- The login answer is 24 868 bytes. The answer to request 5 is 32 bytes.

**Epic SDK.**

- Its requests go through the platform TLS. `BCryptEncrypt` encrypts the records. The plaintext is in place.
- `GET /sdk/v1/default?platformId=WIN` fetches the configuration.
- `POST /auth/v1/oauth/token` sends `grant_type=client_credentials` and a deployment id. The `Authorization: Basic` line holds the SDK client credentials of the title. They are not a player credential.
- Two `POST /telemetry/data/datarouter/...` requests send JSON `SessionStart` and `SessionEnd` events. The user id is empty.
- `NCryptSignHash` and `BCryptSignHash` never run.

**The third-party analytics request.**

- It is `POST /v1/record`. The host belongs to an analytics SDK linked into the title.
- The vendor says the service detects cheating from device and sensor data: scripts, emulators, input devices, hotkeys, shared accounts.
- The body is JSON, 1 525 bytes. It goes directly to `WinHttpSendRequest`.
- The `payload` field is base64 of a gzip member (855 bytes, 1 490 bytes inflated). It holds a JSON document of 34 members.

| Group | Members (values not published) |
|---|---|
| Application | Token, version name, device id, file version, window and screen size, flavor, mode, platform, wrapper |
| `meta_windows.system_info` | Board manufacturer, number, product and version. Device type. **Machine GUID.** Operating system and family. Processor count, frequency and type. **Windows product id.** System memory size. |
| `meta_windows.graphics` | The active GPU names |
| Session | Session id, segment id and name, start, end and SDK-init times, uptimes, resolution, window position |
| Input sequences (all empty) | Keyboard, mouse, gamepad, life, resolution |

- The SDK code builds this document. The protected image does not.
- It is **not** the document of chapter 8. It carries the raw machine GUID and the raw Windows product id. The document carries CRC-64 values of the same registry entries.
- None of the members of chapter 8 appears in it: platform ticket, process hashes, USB list, services.
- The two collections are independent. The analytics request leaves the machine as a normal HTTPS request.

**Records sent by the game's own record layer.**

Not every send goes through `WSASend`. After the first six title requests, the main thread sends through `send` of the Winsock library directly. The game builds a TLS 1.2 record itself. Every send ends in the same block of the Winsock helper library, with the AFD control code `0x1201f`. There are 36 sends in all: 30 through `send`, 5 through `WSASend`.

```c
/* 31-byte record, main thread, one every ~40 s */
struct game_record {
    uint8_t  header[5];          /* 17 03 03 00 1a                            */
    uint64_t explicit_nonce_be;  /* 6, then 7 to 11 on the five later records */
    uint8_t  ciphertext[2];      /* 2 plaintext bytes                         */
    uint8_t  tag[16];
};
/* WSABUF size = 2 + 29 = 31 */
for (i = 0; i < n; i++)
    out[i] = plain[i] ^ stream[i];   /* byte loop in the image */
```

- A byte loop of the image makes the ciphertext. `BCryptEncrypt` does not.
- Six such records are sent. The first has nonce 6. Five more follow about 40 s apart, with nonces 7 to 11.
- The plaintext is two bytes: the constant `8a 00`. It is a WebSocket **Pong** (FIN set, opcode 10, length 0).
- The answers the game decrypts just before each send start with `89 00`. This is a WebSocket **Ping**. Each record replies to a server ping.
- The record carries no document, no page data and no identifier.
- AES-128 rounds of the image make the stream. The image writes the S-box and round constants at run time, just before the first key schedule.
- The key comes from a SHA-256 based expansion keyed by a 32-byte secret. The label is `key expansion` and the seed is 19 bytes. This is the shape of the TLS 1.2 pseudo-random function.
- No link to the document was found. The root of the 32-byte secret was not reached.

**The game's own TLS 1.2 client and its WebSocket.**

| Record | Size on the wire | Content |
|---|---|---|
| 1 | 318 | ClientHello. Version 0x0303. Suites with ChaCha20, GCM and CCM. |
| 2 | 75 | ClientKeyExchange. A 65-byte uncompressed EC point. |
| 3 | 6 | Change cipher spec. |
| 4 | 45 | Finished (explicit nonce 0). |
| 5 | 840 | Application data, nonce 1: an HTTP request. |
| 6 to 8 | 55 each | Application data, nonces 2 to 4: a masked WebSocket binary frame (payload 20). |
| 9 | 147 | Application data, nonce 5: a masked binary frame (payload 112). |
| 10 and later | 31 each | WebSocket pongs, nonces 6 to 11. |

- The 811-byte plaintext of record 5 is a WebSocket upgrade: `GET /<title path>/gateway/edge/api/<opaque token of 552 characters>` with `Upgrade: websocket`, `Sec-WebSocket-Version: 13`, a gateway host name and the studio's site as `Origin`.
- The server gives the token. It comes from the 24 868-byte login answer:
  - A gzip member starts 777 bytes into the body (12 162 bytes). The code copies it.
  - A table-driven bit-stream decoder writes a 616-byte template: a 37-byte prefix, a 27-byte path and the 552-byte token.
  - Five buffer-to-buffer copies follow. The last builds the request text.
  - No byte of the document is read in that chain.
- Server frames start with `89 00` (ping) or `82 xx` (binary frame of `xx` bytes).
- The game decrypts each answer with the same XOR loop, one call per 16-byte block. It compares a 16-byte tag. It dispatches on the low nibble of the first plaintext byte through a jump table.

| Direction | Frames |
|---|---|
| Client to server | Four masked binary frames (nonces 2 to 5): payloads of 20, 20, 20 and 112 bytes. Each begins with a 4-byte value, then a little-endian counter 1, 2, 3, 4. |
| Server to client | 13 records in the window: the `101` answer, six pings, five binary frames (64, 48, 50, 32 and 32 bytes), one record of unread type. |
| Client to server, later | Six pongs, one per ping. The pong goes out unmasked. |

- A binary frame triggers no client reply. The code hands it to code behind a critical section. The payload was not followed further.
- A last send of one raw byte (the literal `1`) leaves from the platform SDK library on another thread. It happens just before the process kills itself (chapter 12). What sets the field that allows it was not established.

**Reading the plaintext.**

- The body is readable just before encryption. `memcpy` calls of the C runtime assemble it from staging bytes of the serializer. One `memmove` then copies the body into the input buffer of `BCryptEncrypt`.
- The binary bodies start with the 16-byte records of chapter 11. The 8-byte prefix is a constant of the serializer, not a machine value.
- The compressed bodies are a binary header of 144 or 160 bytes, then a gzip stream.
- The login body (728 bytes) holds constants, zero records, the platform user id, the display name as text, a 143-byte ticket envelope and a few time-like values.
- No hardware value of chapter 7 appears in any request body read. This covers the volume serial, install date, CRC-64 fingerprints and `cpuHWID`. The computer name and user name are also absent. The check covers text and integers in both byte orders.
- The report batches and the debug-log push inflate to JSON log records: build id, boot id, device type, call stacks, assertion names, a table of overrides keyed by CRC-32. The telemetry event inflates to a small JSON object: identity provider, session key, product id, device type.
- These bodies carry no integrity verdict, signature or anti-cheat term.

## 11. Report batches, answers, countdown

**Batch cycle.**

```c
trigger();
batch = batch_constructor();         /* reads a QPC and stores it in the batch */
task  = run_task();
worker_thread();                     /* send only */
EnumerateLoadedModules();
report_batch_dispatch();             /* status gate, caller, send driver */
report_post_wrapper();               /* -> WinHttpSendRequest */
serialize();                         /* memcpy(dst_WriteData, src, n) just before the send */
WinHttpWriteData(request, dst, n);   /* ... -> WSASend */
WinHttpQueryHeaders(...);            /* x3 */
WinHttpReadData(...);
check_status(request);               /* status 2xx? -> log; frees the body */
/* body copied into a sink -> format test -> deserializer -> typed tree -> virtual call by request type */
```

Batches 1, 6, 7 and 8 come from the timer pass. Batches 2 to 5 each have their own constructor caller.

```c
struct batch_record {              /* one source record of a batch, 16 bytes */
    uint32_t item_big_endian;      /* big-endian dword (bswap), image key */
    uint32_t marker;               /* image immediate */
    uint64_t value_big_endian;     /* big-endian value; next record at +0x10 */
};
/* source: a tagged tree (5 type bits, 26 count bits) -> 16-byte records */
```

- Batch 1 is 728 bytes: a 16-byte header and 712 bytes written as dword stores by a serializer loop (18 descriptors).
- Two byte blobs have no indexed writer (240 and 143 bytes). The 143-byte blob equals the decoded ticket.
- The body holds game-mode setting names, a version string and asset names.
- The only document member in it is the platform user id.

**Answer handling.**

```c
status = WinHttpQueryHeaders(numeric_status_code);     /* 200 */
WinHttpQueryHeaders(all_headers);                      /* x2: size, then copy */
n = WinHttpReadData(buffer, 0x8000);                   /* body read by the system API */
sink_append(sink, buffer, n);                          /* body appended to a heap stream */
check_status(request);                                 /* 200 <= status <= 299; does not read the body */
raw = !(dword(sink) == 'ZLIB' || byte0(sink) == 0x1f); /* format test */
tree = deserialize(sink, n);                           /* items with 5 type bits, 26 count bits */
call [vtable(task + 0x78) + 0x88];                     /* handler set by the request type (image table) */
walk(tree);                                            /* jmp table[type & 0x1f], 21 image entries */
```

| Answer data | Value |
|---|---|
| Bodies received (bytes) | 24 868 (login), 919, 32, 297, 297, ... |
| Parses | 11: 8 answers, one local, two extra in cycle 1 |
| Choice of code | Fixed before the send by image addresses. Only the answer data (item types, values) vary. |
| Executable page created after the first read | None among the allocations read. About 350 allocation calls and 216 inline `syscall` sites were not read. The bytecode words of B do not change. |

| Cycle | Handling |
|---|---|
| 1, 3, 6, 7, 8 | The tree is copied into a dictionary sorted by key, then logged. |
| 1 (login, 28 entries) | Observer callback. The polling thread reads the dictionary by binary search. |
| 2, 5 | The code frees the request object. The values are unused. |
| 3 | A consumer looks up account fields by key. |
| 4 | Logged. A result code picks the request entry. A counter goes down by one. `SetEvent` wakes the waiting thread. |

```c
/* cycle 1: the polling thread applies the dictionary */
delay          = clamp(B - A, minimum, maximum);
manager.fields = int64_values;
copy_string_to_heap();
verify_record_by_fingerprint();
apply_blob_to_records(decoded_blob, 450, 14);      /* applied to 450 records through 14 fixed targets */
```

**The login answer** (24 868 bytes):

- It starts with a table of 29 records of 16 bytes (an id, a 4-byte tag, two values), ended by a zero record.
- The first record carries the session id used in the `x` parameter.
- Eight compressed members follow (14 bytes to about 12 KB, all with the gzip magic).
- One member inflates to a table of about 30 settings (timers of 50 to 1 800 s, limits).
- Another inflates to a table of 450 rows of 14 items, and to about 50 request descriptors. These are the URLs, hosts and ports of the title services, and the gateway entries.
- Nothing in the part read is a key, a mask, a jump target or code. No licence name, expiry or duration was found.
- The title keeps a plain-JSON server configuration in its local data folder. It holds content seasons, team-mode settings, logging filters, a list of telemetry events to drop, and account privileges by age group. It holds no licence, ticket, token or expiry field.
- No licence state is written to the disk or the registry by the recorded threads.

**Countdown (batches 1, 6, 7, 8).**

```c
/* polling thread, about 60 times per second */
Sleep(16 /* ms, approx. */);
now = QPC();
countdown[manager + OFFSET] -= (now - last_pass);
if (countdown > 0) { /* waiting */ }
else {
    run_pass();                           /* reads 20 fields of the manager object */
    batch_constructor(); send(); receive_response();
}
/* answer (297 bytes): A, B = two big-endian 64-bit integers (ms) */
countdown = (B - A + 500) / 1000;         /* = 308.0 */
```

- Measured intervals: batch 1 to 6, 307.97 s. Batch 6 to 7, 307.95 s. Batch 7 to 8, 307.99 s.
- Batches 2 to 5 have intervals of 14 s, 18 s, 2 s, 29 s. Then 245 s before batch 6.

**Code from the server?** Three checks. All are negative on the traced accesses:

- No VM reads a body.
- No executable allocation or protection change follows the first answer.
- No write to bytecode words.

System code makes copies that the index cannot see. This statement covers what the trace shows. A `rep movsb` in the C runtime `memcpy` appends the first answer body. The stored bytes of a `rep` copy are not recorded.

## 12. Recurrence and timing

The run covers about 1 240 s after the title main starts.

| Action | Nature | Measure |
|---|---|---|
| Thread sweep (4 687 opens) | Bounded | Median 60 ms (8 to 226 ms), about 15 per second, about 280 s |
| Second window loop (712 + 362 + 128 calls) | Bounded | Median 66 ms. Starts about 5 s after the thread sweep. |
| `NtUserBuildHwndList`, first series (1 699 calls) | Bursts then isolated calls, to the end | 142 bursts. Median 1.2 s mid-run, 2 s at the end. |
| `GetClassName` / `GetWindowText` (124 + 124) | Unbounded | Median 1.9 s. Gaps over 100 s. |
| Syscalls of the integrity visits | Once per visit | Median 4.9 s |
| SHA-256 visits (108) | List loop | Gate: UTC hour mod 4. Median 4.8 s. |
| Batches 1, 6, 7, 8 | 308 s countdown set by the answer | Chapter 11 |
| Batches 2 to 5 | Own caller each | Chapter 11 |
| Game loop | Periodic | About 14 500 passes (`GetKeyboardState`, `FindWindowA`) |
| Main-thread wait loop | Periodic | 7 956 passes after the last title request |
| Game-side WebSocket pong | Periodic | About 40 s between two records |
| USB `DeviceIoControl` | Occasional | 8 calls, then 28 |
| Debug probes, thread hiding, process list, parent launcher | Single, early | One pass each |

**Time sources.** The title reads the clock very often: about 208 000 `RtlQueryPerformanceCounter` calls and about 2.3 M `rdtsc`. Almost none of these reads is a measurement compared with a limit.

| Source | What reads it | What the code does with the value |
|---|---|---|
| `RtlQueryPerformanceCounter`, one helper | Half of the calls come from a one-hour cache. It refreshes only when the counter moves by one hour. This happens once. Every other call returns the cached value (3 600 000, supplied by a protector stub). | Cache. About 94 000 calls compute an elapsed value that is discarded. |
| `rdtsc` and `QueryPerformanceCounter` together | A calibration: 100 rounds around a 50 000-iteration loop give the TSC frequency (about 3.29 GHz). | No reader of the result was found. |
| `rdtsc` in two VM handlers (about 1.2 M and 1.1 M runs) | The low 3 or 4 bits select one of a few VM paths. No difference of two readings. No threshold. | Dispatch randomisation. |
| `rdtscp` | Only the processor number, to index a per-CPU table. | None. |
| `GetSystemTimeAsFileTime` | System DLLs only (certificate and signature time checks). | None. |
| `Date` header of the answers | Not requested. | None. |

- No elapsed time is compared with a small threshold around a system call, a `cpuid` or a `rdtsc` pair.
- No reaction to time (flag, counter, exit) is visible.
- This covers the recorded threads. The hidden threads and the VM bytecode are not readable here.
- The session timers in the login answer (50 to 1 800 s) have no matching constant in the image.
- The 60 s and 30 s values found are WinHTTP timeouts.

**The wait loop of the main thread.**

```c
for (;;) {
    Sleep(16666 / 1000);                       /* 16 ms: a thunk divides the argument by 1000 */
    now     = QPC();                           /* returns ticks */
    elapsed = (float)((now - start) * 1e-7);   /* the counter runs at 10 MHz */
    if (elapsed < limit) { service_callbacks(); continue; }   /* taken at every pass read */
    break;
}
```

The loop never leaves through the timeout path in the 7 956 passes. The limit itself was not read.

**End of the recording.**

- The title calls `TerminateProcess` on its own process (handle −1, exit code 0) from image code.
- The next instruction is in the image, not in `kernel32`. The call is redirected there.
- A short tail follows. The recording ends on a worker thread of the certificate library, in `FreeLibraryAndExitThread`.
- What runs in that tail was not read.
