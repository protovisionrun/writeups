![Easy Anti-Cheat write-up](https://raw.githubusercontent.com/protovisionrun/writeups/main/img/easy-anti-cheat.png)

> [!WARNING]
> **AI-assisted analysis.** This write-up comes from a multi-agent AI analysis run under an automated verification protocol that requires evidence from the recording. It has not been verified line by line by a human, so read it as leads to check rather than as a reference. It stays abstract on purpose, for legal reasons.

Same report on the site: https://protovisionrun.dev/reports/easy-anti-cheat

---

# Easy Anti-Cheat: analysis of the launcher

Dynamic analysis of one traced run of the Easy Anti-Cheat (EAC) bootstrapper that starts a protected PC title, completed by static work on the files it uses. Audience: reverse engineers who already know PE loading, Windows services and kernel-driver basics. The report states mechanisms and measurements. Trace-specific positions (instants, addresses, process ids, product identifiers, hostnames) are not reproduced, and keys and constants are written as symbols (K, KEY, TABLE).

## 1. Overview

The recorded file is a launcher. It starts the protected process once, unsuspended, polls it, waits for its window, and exits after the anti-cheat log line "Terminating with: 0".

| Stage | Behaviour |
|---|---|
| Local verification | SHA-1 of a ~33 MB module compared with the line of a local catalogue |
| Update check | conditional request for the module; the server answers "304 Not Modified" with no body |
| Decode | the module is decoded in place by a keyless recurrence into a complete PE image |
| Driver delivery | the image carries a kernel driver; it is encoded into a shared section and handed to a service |
| Device handshake | two control requests to the driver's device |
| Launch | `CreateProcessW` of the protected title, then window polling |
| Display | a splash screen (91 % of the executed instructions) |
| Exit | log line, handles closed, `FreeLibraryAndExitThread(0)` |

| Measure | Value |
|---|---|
| Executed-instruction index | ~24.7 G instructions |
| Download | none: the module comes from local files |
| Process creation | one, `CreateProcessW`, flags without `CREATE_SUSPENDED` |
| Remote writes | none: no `WriteProcessMemory`, no `CreateRemoteThread`, no `ResumeThread` |
| Outgoing channels | four TLS 1.2 sessions to the vendor, 24 sends, one JSON telemetry, one final 2-byte alert; two control requests to the driver device |

## 2. Local verification and conditional update

```c
expected = read_line(local_catalogue, "sha1=");          /* 40 hex characters */
actual   = sha1(read_whole_file(module, 33_445_816));    /* hashed in memory */
verdict  = equal_ignore_case(expected, actual);          /* 1 on equality */
store(control_record + 0x20, verdict);
```

The comparison is a text equality against a local catalogue, not a server-side check. The verdict is stored in a control record and no later memory read of that byte is traced; a register read happens at the end of the routine. Identified outside the trace: the hashed file is the module file in the roaming-profile cache, the catalogue is its `.metadata` companion, and the catalogue's entity tag is the one sent in the request.

| Step | Detail |
|---|---|
| Request | carries the local ETag in `If-None-Match`, copied byte by byte into the request buffer |
| Response | `HTTP/1.1 304 Not Modified`, no body; the bootstrapper logs "No update needed" |
| Method | not readable in the trace; the log confirms the destination is the module CDN |
| Cache file | a GUID-named file is created under the profile cache, filled with the 33 MB block read from the local module file, decoded, reopened, header-checked, deleted |

A later second SHA-1 is computed after a control file is written; it is not followed by any visible comparison.

## 3. Layer 1: the keyless decode

The 33 MB block is decoded in place by a backward recurrence with no key and no external input. Each byte gets a value that depends only on its position plus the already-decoded byte after it.

```c
for (j = n - 2; j >= 1; j--) {                 /* 33 445 813 passes */
    k = (j * 0xFD) & 0xFF;                     /* 0xFD == -3 mod 256 */
    buf[j] = buf[j] + k - buf[j + 1];          /* in place, no key */
}
buf[0] = buf[0] - buf[1];                      /* first byte last */
/* before the loop: the last byte receives + (3 - 3*n) mod 256 */
```

The product is a complete PE: `MZ` magic and `e_lfanew = 0x78`. A memory-index read earlier showed other bytes at these two places; redoing the decode off-trace on the source file gives the header the check reads, so the index read was wrong, not the decode.

| Header check | Value |
|---|---|
| Magic compare | `0x5A4D`, branch taken |
| `e_lfanew` | `0x78`, then PE signature and machine type |
| Image reservation | `VirtualAlloc` of ~33.7 MB, sections copied, then `protect_one_section` × 7 |
| Entry | through the CFG gate |

| Section | Size | Rights | Remark |
|---|---|---|---|
| 1 | ~944 KB | RX | code |
| 2 | ~99 KB | R | export table, error messages, communication names |
| 3 | ~31.9 MB | RW | `.data`: carries the kernel-driver stream |
| 4–6 | small | R | relocation entries (DIR64) in 6 |
| 7 | ~790 KB | RX | last code section, state-machine handler |

The image is `a.dll` with five exports named `a` to `e`. The launcher resolves the export-by-index routine four times (indices 0, 1, 2, 4): indices 0 and 1 run, 2 is resolved but never executed, 3 is never resolved.

## 4. Layer 2: runtime imports and masked calls

The image resolves its imports one at a time, from ASCII names written on the stack. The resolver pointer is stored encrypted and decrypted at each call (`sub rax, key_per_call`).

```text
mov rax, [rip + encrypted_resolver]
sub rax, rsi                      ; per-call key
lea r8, [rsp + ascii_name]        ; "WSAStartup", "RegOpenKeyExW", "GetDC", ...
call rax
```

API calls of the image go through a table of masked pointers: the code loads `[rip + table]`, subtracts a product `constant × function_key`, then calls the register. No direct API call exists in the image.

| API named by the tracer | Executions |
|---|---|
| `LdrLoadDll` | 9 |
| `NtOpenFile` | 2 |
| `ZwCreateSection` | 1 |
| `NtProtectVirtualMemory` | 12 |
| `SetWindowsHookExW` | 31 |

No `NtLoadDriver` is called: the service loads the driver. Memory protection changes total 48 (36 `VirtualProtect`, 12 `NtProtectVirtualMemory`); CFG validates ~900 000 indirect calls against ~540 targets, all accepted, the reject branch never taken. `SetUnhandledExceptionFilter` is installed at startup and never reached.

## 5. The keyed state machine

The image contains what looks like a virtual machine. It is a 64-bit keyed state machine with no bytecode stream.

```c
turn(ctx) {
    S = ctx.S;  K = ctx.K;                    /* state and key */
    f1 = K > T1;  f2 = K > T2;                /* two thresholds */
    G  = f1 && (is_zero(mix(S)) || (K & 1));  /* gate */
    if (G) { S, M, T, B = mix(K, S, P); }     /* only on gated turns */
    K  = recompute(K);                        /* every turn */
    work = f1 ? stack_word : (P + c) ^ K;     /* one write per turn */
    jump (d == 1 ? save_context : restore_context);   /* computed: ip + constant */
}
```

| Fact | Value |
|---|---|
| Entries | three (A, B, C), each loading its own 64-bit key, through one common handler of 225 instructions |
| Executions | ~1.3 M handler passes, three per turn; a replay of the handler on two passes reproduces the outputs |
| Exit | A jumps to a computed target outside the trace; the visible continuation returns 0 |
| Callers | six routines test the status, then reuse the final key to build the next call |
| Result | status 0 and the success path |

> **Correction.** An earlier reading took three routines executed ~440 000 times each for a 64-bit hash of ntdll export names. Read in the trace, they are the state machine's context save / restore, once per turn from ~550 call sites. The same order of magnitude appears for `RtlAllocateHeap` / `RtlSizeHeap` / `RtlFreeHeap` called from one loop: a C++ vector growth at each turn, not name hashing.

## 6. Layer 3: the kernel driver

The `.data` section of the image carries the vendor's kernel driver, encoded by the same recurrence as layer 1 (multiplier `0xFD`) and then compressed with Oodle Kraken. After decode and decompression it is byte-identical to the driver file installed on disk.

| Property | Value |
|---|---|
| Format | PE64 AMD64, native subsystem, nine sections, ~44 MB image |
| Signature | valid Authenticode, vendor certificate (extended validation) |
| Build | LLD toolchain; the loading image links with MSVC |
| Imports | one: `FltRegisterFilter` (file-system minifilter); everything else resolved at load |
| Readable strings | kernel and secure-kernel image names, the Windows Intel and AMD hypervisor image names, a measured-boot log marker, a table of kernel pool tags, and Oodle messages (the driver embeds a decompressor) |
| Code | one executable section of ~41 MB; its first bytes disassemble as `mov`, `xor`, `imul`, shifts, consistent with obfuscated code but not proved |

The driver's behaviour is not analysed. The launcher never loads it itself.

## 7. The service and the delivery handshake

A short explanation of the service, without digging.

The launcher starts a Windows service (own process, manual start, LocalSystem, a 32-bit non-obfuscated executable with libcurl and SChannel statically linked). The service is given the launcher's process id as its argument and waits for that process to end. Its job is to decode the driver the launcher hands over, write it to disk, verify its signature, create and start the kernel-driver service, and clean up afterwards. It does not read the protected process's memory, enumerate its modules, snapshot processes or create processes. The kernel-driver service exists only while the title runs: it is created at each launch and deleted at the end.

```text
launcher: OpenSCManagerW ─► OpenServiceW (first name: absent) ─► OpenServiceW (service) ─► QueryServiceStatus (stopped)
          ─► StartServiceW(argument = launcher process id)
          ─► OpenEventW × 3 ─► OpenFileMappingW(shared section) ─► MapViewOfFile
          ─► copy the driver into the view + in-place encoding (a cumulative-sum pass, ~4 G instructions)
          ─► SetEvent(module) ─► WaitForSingleObject(driver, 60 s)
service:  decode in place, end to start (inverse of the launcher pass) ─► write the .sys ─► WinVerifyTrust
          ─► check signer name ─► CreateServiceW(kernel driver) ─► StartServiceW
          ─► write result in the view ─► SetEvent(driver)
launcher: CreateFile(device) ─► IOCTL 1 (4-byte output) ─► IOCTL 2 (~10.9 MB buffer)
```

The encoding pass rewrites a 44 MB buffer: each byte becomes the sum of itself, the previous byte and a counter. It runs once, weighs ~5.4 % of the run and is the exact inverse of the service's decode.

**Shared section** (named, ~96 MiB, plus three named events: module, driver, game):

| Offset | Writer | Reader | Content |
|---|---|---|---|
| +0x00 | service (1) | launcher, which requires the masked value | state flag |
| +0x04 | service | launcher | section capacity |
| +0x10 | launcher (zeroed after reading the result) | service | process-id slot of the "game" branch |
| +0x14 | service: 1 success, 0 failure | launcher, which requires 1 | result code |
| +0x18 | launcher | service (refused if 0 or too large) | payload size |
| +0x1C… | launcher | service | encoded driver; on failure the service writes an ASCII error text here |

The header is 28 bytes. `EventModule` is the request, `EventDriver` the reply, `EventGame` serves another operation (tracking the process in +0x10). The service never receives the id of the protected process.

**Checks by the service.**

| Check | Detail |
|---|---|
| Signature | `WinVerifyTrust` (generic verify v2) on the written file, then the signer's displayed name compared with five hard-coded strings; no thumbprint |
| Telemetry | exactly one event type is sent (a bugcheck detail), by libcurl, JSON, success on 2xx, result ignored |
| Crash lookup | reads the system event log (up to 24 h) to find a bugcheck |
| TPM | far less than the imports suggest: the only TPM 2.0 command built is an evict-control at uninstall; no quote, no PCR read, nothing sent |

Security observations: the service object grants "Everyone" read-descriptor, start and stop; the section and events grant full access to guests and anonymous users and read-write-execute to authenticated users; a fixed 16-byte buffer overflows if a registry value is longer (needs write access to the machine-wide hive); trust rests on the signer name and revocation checking is disabled.

## 8. Device control and the large buffer

| Request | Input | Output | Condition |
|---|---|---|---|
| IOCTL 1 | none | 4 bytes, must read `0x451` | prerequisite of the second |
| IOCTL 2 | one buffer of ~10.9 MB (method "neither") | same buffer | sent only after the first succeeds |

The return codes are not read, but the output of the first and the reply of the second are.

**Layout of the buffer.**

| Offset | Size | Content |
|---|---|---|
| +0x000 | 568 bytes | header encrypted with XXTEA (142 words, 6 rounds, delta `0x9E3779B9`) |
| +0x238 | ~10.9 MB | a block of the image's `.data`, copied with `memcpy` |
| end | 64 bytes | static tail of the image, random-looking (not a hash of the block, the compressed stream or the decompressed DLL) |

XXTEA key (128 bits): `ptr_low ^ KEY0`, `ptr_high ^ KEY1`, `pid ^ KEY2`, `KEY3`, where `ptr` is the buffer address and `pid` the launcher's process id read from the TEB. The key is recovered by brute force on the pid: a single value gives the expected product id at the right offset.

The header holds a fixed call id, four strings of up to 64 bytes, integers from the launcher's context object, two user-mode pointers (a code address of the image and the launcher's C++ object), sizes, and three identifiers (product, sandbox, deployment). **No executable name, path or digest of the protected process is sent to the driver.**

**The block is the vendor's client module.** It starts with its decompressed size (~24 MB) followed by an Oodle Kraken stream of 92 chunks whose chaining lands exactly on its end. Decompressed in memory with the Oodle library from the title's folder (nothing written to disk), it yields a PE64 DLL.

**The driver's reply** is decrypted with the same key. First word = code (switch on 0 to 0xB); if the word at +4 is `0x16`, or the first is `0xA` and the second at least `0x1F4`, the string at +8 is copied into the launcher's result structure as an error message. In the observed run the code is 0. The reply echoes the header (product, sandbox, deployment ids, a constant, the block size, the tail size) with three pointers and one integer that change per launch.

What the driver does with the module (mapping into the title's process, writing, return) is not read.

## 9. Launching and watching the protected process

```c
CreateProcessW(title, flags = 0x04000400);          /* not suspended */
OpenProcess(0x101001, pid);                         /* SYNCHRONIZE | QUERY_LIMITED | TERMINATE */
repeat (151 times, every ~70 M instructions) {
    code = GetExitCodeProcess(child);               /* 0x103 = still active */
    EnumWindows(cb);                                /* callback not traced */
    if (window_of_title_visible) { flag = 1; break; }
}
```

The launcher duplicates the process handle twice, probes state and windows, and never writes into another process.

**Window and hook cycle.** The bootstrapper creates its own window (800 × 450, `WS_POPUP`), installs a `WH_CALLWNDPROC` hook on its own thread, probes the window with `SendMessageTimeoutW` (a private message), then removes the hook; the cycle repeats 31 times. The owner of the window is the traced process, by pid comparison.

**Splash screen.** 329 frames of 800 × 450 are copied with `BitBlt` (SRCCOPY). Each frame gets a veil toward white on all three channels, applied to a fraction of the pixels:

```c
out = floor(c * k / 255) + b;            /* k = 0x8D, b = 114 for R, G, B; division by 255 via 0x80808081 */
/* last frame: k = 0, b = plain blue, just before the cut */
```

About 91 % of the executed instructions are this four-channel blend, in the launcher's own code (hot blocks of 77 instructions executed ~25 M times, with per-channel lookup tables). It is a compositing loop, not protection logic.

**Exit.** The anti-cheat log ends with "Terminating with: 0"; the launcher closes its handles, waits one handle, and calls `FreeLibraryAndExitThread(0)`. No `ExitProcess` or `TerminateProcess` is seen.

## 10. Does the driver refuse a different child?

The bootstrapper was redirected to create another process instead of the title (a patch rule rewriting the arguments of `CreateProcessW` after the `cmova` that selects them). The creation call itself succeeds; the bootstrapper still refuses.

| Point | Real child | Redirected child |
|---|---|---|
| Launcher result | success code (module loaded into the title) | failure code ("failed to execute the game process") |
| IOCTLs | same two, before `CreateProcessW` | exactly the same, same order |
| Driver reply to the second | code 0, echo of the identifiers | identical byte for byte, except three pointers and one integer |
| After `CreateProcessW` | `OpenProcess`, `AllowSetForegroundWindow`, `CloseHandle` × 2, `DuplicateHandle`, 151 polls | same calls up to the handle copies; then the pid is never read again, no `GetExitCodeProcess`, an error window is flashed |
| Module thread | same | same: 99 % identical first 30 000 calls, same blocks, same waits |

| Finding | Detail |
|---|---|
| The child is created but runs nothing | a script child never executed its first line |
| No call targets the child | no image-name query, `ReadProcessMemory`, `GetExitCodeProcess` before the result in either run |
| Result slot | `[r15 + 0x590]` has no addressable writer in either run: written by an untraced copy or a string instruction |
| Early divergence | a failed cache-file open leaves one byte at 0 in the redirected run: no effect on the result |
| Bootstrapper | has no failure path of its own; relays a value |

Hypothesis (not established): the driver, told of the child's creation by the kernel (the launcher's pid is registered), refuses a child that is not the title before its first instruction, and the verdict reaches the launcher by a path the trace does not see (a Windows pool thread, or the service). Candidate mechanisms: a process-creation notify routine, or the minifilter (`FltRegisterFilter`, the driver's only import) refusing the image. No patch rule in the bootstrapper can make it accept another child: there is no check to neutralise and no decision to force inside the process. The `QueryFullProcessImageNameW` call seen before the launch belongs to CRYPT32 (a registry-driven diagnostic filter on the current process), not to the child.

## 11. Launch environment gate

Started outside the platform client, the title re-launches itself through the platform (a `steam://run/<appid>` URL) about 9 s after starting, then exits with code -1; the bootstrapper logs "Fatal error, game process handle … exit code: 4294967295". The platform then starts a new bootstrapper natively.

| Condition | Result |
|---|---|
| application-id and game-id environment variables missing from the title's environment | re-launch through the platform |
| both set | window shown, EAC success, no re-launch |

The title inherits the bootstrapper's environment (`lpEnvironment = NULL`), which inherits its launcher's. There is no application-id file next to the executable. Patch rules in the bootstrapper do not cause the re-launch. The launcher also passes the title a launcher-directory variable (set by the image) and an overlay variable (set by the bootstrapper ~500 instructions before the call), the creation path and the command line.

## 12. Protection summary

| Protection | Observed | Result |
|---|---|---|
| Conditional update | ETag in `If-None-Match` | 304, local copy kept |
| Local SHA-1 | 33 MB hashed, compared with the catalogue text | equal; verdict stored, no traced memory read |
| Authenticode | chain policy returns 0; chain key compared with three trust keys | none matches; the stored 0 has no reader |
| Keyless decode | backward recurrence over 33 MB | complete PE |
| CFG | ~900 k indirect calls, ~540 targets | all accepted |
| Function pointers | `EncodePointer` on a stack of ten slots | one pointer stored; cookie key not established |
| Keyed state machine | ~1.3 M handler passes | status 0, success path |
| Masked calls | pointer tables minus `constant × function_key` | names not readable statically |
| Anti-debug | no debugging API named; the message "Debugger has been detected" is read in `.rdata` and used only for a status returned by the service or driver | never triggered; the test is in the driver (not analysed) |
| Anti-VM | hypervisor bit set (leaf 1, ECX bit 31); a "cannot run under a virtual machine" message exists; the driver holds the hypervisor image names | never tested by the launcher; the check is in the driver |
| Clock | 16 ms countdown, `GetTickCount` ~370 times | expires at each pass (329), no exit |
| Injection | no code, mapping or DLL written into another process | one window hook on its own thread, installed 31 times |
