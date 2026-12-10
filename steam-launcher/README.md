![Steam launcher write-up](https://raw.githubusercontent.com/protovisionrun/writeups/main/img/steam-launcher.png)

> [!WARNING]
> **AI-assisted analysis.** This write-up comes from a multi-agent AI analysis run under an automated verification protocol that requires evidence from the recording. It has not been verified line by line by a human, so read it as leads to check rather than as a reference. It stays abstract on purpose, for legal reasons.

Same report on the site: https://protovisionrun.dev/reports/steam-launcher

---

# A packed launcher that talks to Steam

Dynamic analysis of one traced run of a small packed launcher executable. Audience: reverse engineers who already know PE packers, Winsock internals and inter-process handles. The report states mechanisms and measurements. Trace-specific positions (instants, addresses, process ids) are not reproduced, and keys and constants are written as symbols (K, KEY, CRC_POLY).

## 1. Overview

The executable decrypts and maps its real launcher image, hides its thread from debuggers, checks that a Steam client is running, verifies a ~26 MB module with an RSA-signed SHA-1, probes the Winsock provider (a name check and a byte-pattern scan, no hit), and then talks to the running Steam process over named shared memory, two events and two pipes: ten request/answer messages. No packet is sent on the network and no process is started. The trace ends in the wait for the answer to the tenth message.

| # | Stage | Weight |
|---|---|---|
| 1 | Packer stub: descriptor decrypt, XTEA unpack, CRC check, image mapping | small |
| 2 | Launcher C runtime start-up | small |
| 3 | Stub tail: work-buffer wipe and hand-off | small |
| 4 | Anti-debug gate and Steam client probe | small |
| 5 | Integrity check: file read, header zeroing, RSA recovery, SHA-1 of ~26 MB | 92 % of the run |
| 6 | Steam client library init: named slots, allocator, environment | small |
| 7 | Winsock start-up and UDP socket creation | small |
| 8 | Provider hook: name check and pattern scan (no hit) | small |
| 9 | Winsock provider start-up, probe sockets, import-slot patching | small |
| 10 | Method-name registry of the Steam client library (54 names) | small |
| 11 | Steam IPC hand-shake: named shared memory, events, pipes | small |
| 12 | Steam exchange: 10 messages, then wait; trace cut | small |

| Term | Meaning |
|---|---|
| Packer stub | the outer code that decrypts and maps the real launcher |
| Launch descriptor | a 240-byte block the stub decrypts by chained XOR: magic, flags, XTEA key, CRC |
| Launcher | the mapped image that runs after the stub |
| Steam client library | the ~26 MB module whose on-disk file the integrity check hashes (identified by inference as the Steam client DLL: it holds the `CreateInterface` entry the probe resolves, registers Steam unified-service method names, contains `SteamNetworkingSockets` code and runs the client side of Steam's IPC) |
| Steam IPC | the private channel to the running Steam process: a named event and a named file mapping, two events and two anonymous pipes, carrying framed request/answer messages |

## 2. Packer stub

The stub decrypts its own launch descriptor, XTEA-decrypts a ~215 KB PE, verifies a CRC32 over it and maps it as the launcher image.

```c
/* 1. chained XOR over the descriptor blob: each cipher dword is XORed with the previous one */
magic, length, flags, expected_crc, key[4] = descriptor_decode(blob);   /* flags fixed by the file */

/* 2. XTEA over the payload */
for (blk = 0; blk < length / 8; blk++)           /* ~26 900 blocks */
    xtea_decrypt(&buf[blk * 8], key, 32 /* rounds */);

/* 3. CRC32 with the descriptor's CRC field zeroed */
saved = desc.crc;  desc.crc = 0;
crc = crc32_bitwise(buf, length, CRC_POLY);      /* custom polynomial */
desc.crc = saved;
if (crc != expected_crc) fail();                 /* never taken; behaviour unread */

/* 4. map headers, copy the single code section, wipe the plaintext */
map_headers(); copy_section(); 
```

| Fact | Detail |
|---|---|
| Descriptor | magic, payload length, flags byte (written once, fixed by the file), expected CRC, four XTEA key words |
| Compare input | only bytes inside the stub image (blob, key words, CRC dword): no time, registry, environment or flags reach it, so the same executable always passes |
| Mapping | the single code section is copied into place; later sections, relocations and imports are not read |
| After return | the stub wipes the whole decrypted buffer byte by byte (~11 instructions per byte): the plaintext PE copy does not stay in memory, only the mapped image |

After mapping, the stub calls the launcher entry with the image base and mode 1: the Microsoft C runtime initialises (`init_security_cookie`, `crt_scrt_initialize`, `init_cpu_features`, lock and FLS set-up, lazy API resolvers, a CFG dispatch trampoline, locale tables, command line, environment, low-level I/O table, init tables, atexit tables) and returns 1. No launcher logic runs there.

## 3. Anti-debug gate

```c
if (desc.magic == MAGIC && !(desc.flags & 0x20)) {   /* bit 0x20 = skip switch, not a detection path */
    IsDebuggerPresent();                              /* untraced import: verdict is the next branch only */
    ZwSetInformationThread(current, ThreadHideFromDebugger);   /* status unread */
    t = GetTickCount();                               /* captured, never used */
}
if (desc.flags & 2) goto launcher_main_stage;
```

Flags value 6: bit `0x20` clear, bit 2 set. Bit `0x20` would skip both `IsDebuggerPresent` and the thread hiding. The debugger verdict is carried by a branch only; no memory cell stores it. The debugger fall-through and the block right after it never ran.

## 4. Steam client probe

```c
pid  = RegQueryDword(HKCU, "Software\\Valve\\Steam\\ActiveProcess", "pid");
proc = OpenProcess(pid);
GetExitCodeProcess(proc, &code);          /* STILL_ACTIVE inferred from the branch that follows */
dll  = RegQuery(..., "SteamClientDll");
steamclient_CreateInterface();            /* returns a SteamClient017 and a SteamClient014 pointer */
```

| Fact | Detail |
|---|---|
| Alive check | the exit code is never visible; the Steam-alive verdict decides whether the `SteamClientDll` read and `CreateInterface` are reached at all |
| Pointers | the SteamClient017 cell is never read later; the SteamClient014 pointer is the one handed to the library in stage 6 and to the final call |
| Nature | live machine state (registry value, process state), not a property of the file |
| Confirmation | that the registry pid really is Steam is confirmed in stage 12: Steam's own answer to the first message carries the same pid |

## 5. Integrity check

The launcher re-reads the on-disk file of the ~26 MB module, zeroes three header fields, recovers a digest from an RSA signature, hashes ~26 MB with SHA-1 and passes when both digests are equal. This stage is 92 % of the run.

```c
buf = map_file(module_on_disk);                       /* ~26 MB into a heap buffer */
len = header.hash_length;                             /* ~26 MB, read from a custom header */
save_and_zero(signature /*128 bytes*/, pe_checksum, security_directory_entry);

ok = sha1_verify_buffer(buf, len, signature, 0x80) {
    digest = rsa_pkcs1_sha1_digest_recover(embedded_der_key /* RSA-1024, e = 17 */, signature);
    if (!digest) return 0;                            /* a failed recovery skips the whole hash */
    for (i = 0; i < len / 64 + 1; i++) sha1_compress_block(ctx);   /* ~411 200 blocks + 1 for padding */
    for (w = 0; w < 5; w++) if (ctx.h[w] != digest[w]) return 0;   /* exits at the first unequal dword */
    return 1;                                         /* verdict register = 1 */
}
restore the three fields;
return ok ? 0 : error;
```

| Fact | Detail |
|---|---|
| Verdict | a register boolean; no memory cell |
| Inputs | hashed file bytes (with the three zeroed fields), embedded signature, public key, length field; nothing else |
| Not hashed | the tail after the hashed range (the security directory content) |
| Never ran | RSA-failure path, hash-mismatch path |
| Key table | count 2, first entry empty: whether a second key could be supplied is not proved |

## 6. Steam client library init

Control enters the Steam client library, which registers named slots, sets up an snmalloc-style allocator and reads the environment. A TLS-gated init thunk calls the module init; `register_named_slot` runs 46 times with allocation, realloc, span and page-map routines; no memory error path is entered. A `getenv` search runs over the environment block (the variable is not established). The stage ends with a stream-flag test just before the first socket open. The 46 slots are probably the entries of the id-indexed table that the request-object factories of stage 12 look up by id (inference).

## 7. Winsock start-up and the hook trigger

The module opens a UDP socket, which makes WS2_32 start up, read its catalogs (provider, 14-entry protocol, namespace) from the registry and load the MSWSOCK.dll provider.

```text
ws2_probe_open_socket ─► WSAStartup ─► read catalogs ─► socket(AF_INET, SOCK_DGRAM, UDP) ─► WSASocketW
  ─► catalog walk ─► ws2_provider_entry_module_check ─► load provider ─► its GetProcAddress import slot  ◄── trigger of the hook scan
```

Winsock initialisation spans ~13.6 thousand traced instants with no `GetTickCount` or `QueryPerformanceCounter` call. The program triggers the hook scan by creating the socket.

## 8. Provider hook: name check and pattern scan

A `GetProcAddress` hook for MSWSOCK.dll checks the DLL file name against a static 25-entry table, then scans the DLL image for four fixed strings. The scan runs to its end and finds nothing.

```c
module_name_match_then_register(m) {
    if (export_name_qword_matches(m)) { ... }          /* rejects the plain export */
    else check_module_name_and_scan(m);
}
check_module_name_and_scan(m) {
    GetProcAddress(m, "WSPStartup");                   /* non-zero, check continues */
    GetModuleFileNameA(m);                             /* "MSWSOCK.dll" */
    for (i = 0; i < 25; i++) if (strcasecmp(base, names[i]) == 0) { /* never */ }
    K32GetModuleInformation(m);                        /* image size */
    scan_region_for_patterns(base, size);              /* 3 committed regions, 4 patterns */
}
scan(base, size) {
    for (region in VirtualQuery(base .. base + size))
        for (off = 0; off < region.size; off++)         /* one-byte slide */
            for (p in patterns[0..3])
                if (memcmp_sign(region + off, p, len(p)) == 0) return 1;
    return 0;
}
```

| Fact | Detail |
|---|---|
| Compares | ~2 million signed compares, every observed result non-zero; the 25 name compares never match (only entry 0 is actually read) |
| Strings | four fixed strings: SSL-hijack log text of a known family and an RTTI name (Komodia-style; attribution is an inference) |
| Meaning | a check of the Winsock provider, not a tracer detector (inference) |
| Dependence | the provider file name and the loaded DLL bytes; here it passes and the run continues into the Steam stages |
| Never ran | the hit path and the name-match path; the text of 24 of the 25 table entries is unread |

## 9. Provider start-up, probe sockets, import-slot patching

After the scan the hook returns and MSWSOCK's provider start-up runs: TLS get/set, product-type query, handle-context table, a named event, heap allocation, a critical-section-guarded list insert; four functions read the registry (the usual Winsock catalog configuration, inferred); one queries the process token. Per socket creation the AFD device is opened with `ZwCreateFile`, driven with `NtDeviceIoControlFile` and waited on.

| Action | Detail |
|---|---|
| Probe sockets | two `socket(AF_INET, SOCK_STREAM, IPPROTO_TCP)` and two `closesocket` |
| Import-slot patching | the hooking module resolves imports by name and uses `find_import_iat_slot` plus `VirtualProtect` to patch one pointer inside WS2_32 and one inside MSWSOCK (import-slot hooking, inferred; values not read) |
| Extension functions | `SetHandleInformation`, then two `WSAIoctl(SIO_GET_EXTENSION_FUNCTION_POINTER)` calls with 16-byte GUIDs; MSWSOCK searches its extension table (ConnectEx, AcceptEx and similar, inferred) and returns the matching pointer |
| Not present anywhere | no `send`, `sendto`, `recv`, `connect`, `WSASend` or HTTP code: the only networking calls are `socket`, `closesocket`, `WSAIoctl` |

## 10. Method-name registry of the Steam client library

The library registers 54 Steam unified-service method names (`Service.Method#1`) in a case-insensitive hash map, each with an init callback; nothing is sent.

```c
for (e in descriptor_array) {                  /* {descriptor pointer, init thunk pointer} */
    len  = strlen(e.name);
    h    = murmur3_32_ci(e.name, len, SEED);   /* standard murmur3 constants, bytes masked to upper case */
    rec  = alloc();  copy_descriptor(rec, e);
    e.init_thunk(rec);
    map_insert(h, rec);                        /* 54 inserts; the map grows 1.5x during the stage */
}
```

| Fact | Detail |
|---|---|
| Names | five of 54 read: chat-room, friend-message, notification and broadcast client notifications |
| Init thunks | 5–6 instructions each; type A sets a flag and registers one handler (notification-like), type B clears a flag and registers two handlers (request/response-like), inferred |
| Imports in range | only `GetLastError`, `TlsGetValue`, `SetLastError`: no networking, process, file or registry call |

## 11. Steam IPC hand-shake

The client connects to the running Steam process through the named event `Steam3Master_SharedMemLock` and the named file mapping `Steam3Master_SharedMemFile` (names formatted with the CRT `snprintf`, no `Global\` prefix), creates two events and two pipes, gives their handles to Steam with `DuplicateHandle`, and Steam answers by writing its own pipe handles into the shared view.

```c
handshake(client, steam_pid_from_view) {
    lock = OpenEventA("Steam3Master_SharedMemLock");
    map  = OpenFileMappingA("Steam3Master_SharedMemFile");
    WaitForSingleObject(lock, 5000) == 0;
    view = MapViewOfFile(map);
    view.our_pid = GetCurrentProcessId(); view.state = 1;
    steam = OpenProcess(PROCESS_DUP_HANDLE, view.steam_pid);
    for (ev in (reply_ready, request_ready)) view.ev = DuplicateHandle(self, ev, steam);
    for ((pipe, access) in (pipe1 write end, pipe2 read end)) {
        CreatePipe(8 KB);  view.pipe = DuplicateHandle(self, end, steam, access);
    }
    while (view.state != 2) Sleep(25);          /* Steam answers, up to 5000 ms */
    client.read_pipe  = view.pipe_read;         /* values written by Steam */
    client.write_pipe = view.pipe_write;
    close local pipe handles;  view.state = 3;  client.connected = 1;
    UnmapViewOfFile(view); CloseHandle(map); CloseHandle(lock);
}
```

| Field of the view | Content |
|---|---|
| state | we write 1; Steam writes 2 (read in a 25 ms sleep loop, up to 5 s); we write 3 |
| steam pid | written by Steam |
| our pid | `GetCurrentProcessId` |
| pipe slot 1 | we write our second pipe's read end; Steam overwrites it with its own value |
| pipe slot 2 | we write our first pipe's write end; Steam overwrites it with its own value |
| event slots | Steam-side duplicates of the reply-ready and request-ready events |
| flag | 1 = all duplications succeeded |

The request-ready and reply-ready events are unnamed and manual-reset; the client object is built with two critical sections. The local pipe handles are closed and replaced by the values Steam wrote back. The values Steam writes are untraced (Steam's process), so those rows are read from the later reads. The pid equals the value the probe read from the registry, and answer 1 returns it: the peer is the running Steam client, not a new process.

## 12. The exchange: ten messages

**Framing.** Each message is written to the write pipe in two chunks: a 5-byte header (u32 total length + 1-byte type), then the body (chunks of at most 1 MB, or 1 KB when a flag is set). Then `SetEvent` on request-ready, a wait on reply-ready (timeout halved by a wrapper: 90 s), `ResetEvent`, and a read from the read pipe (4-byte length, then the body in 1 KB chunks).

```c
call(client, type, body) {                     /* runs ten times */
    header = u32(1 + len(body)); type;         /* 5 bytes */
    WriteFile(client.write_pipe, header); WriteFile(client.write_pipe, body);
    SetEvent(client.request_ready);
    WaitForSingleObject(client.reply_ready, timeout / 2);   /* 90 s */
    ResetEvent(client.reply_ready);
    len = ReadFile(client.read_pipe, 4); answer = ReadFile(client.read_pipe, len);
    return answer;                             /* message 10: not returned, the trace ends in its wait */
}
```

Serializers: `write_byte`, `write_bytes`, `write_u32`; strings are a length byte counting the NUL, then the text. Readers: `read_byte`, `read_u32`.

| # | Type + body | Content | Answer |
|---|---|---|---|
| 1 | `0x09`, 12 bytes | hello: protocol 1, our pid, our thread id | Steam's pid and two more ids |
| 2 | `0x01`, 13 | method call: two 32-bit ids | ok (u32 1) |
| 3 | `0x01`, 13 | method call | the Steam install path (31 bytes) |
| 4 | `0x01`, 13 | method call | ok |
| 5 | `0x01`, 13 | method call | a u32 whose bytes read as a two-letter country code (inference) |
| 6 | `0x01`, 13 | method call | a u32 that decodes to a UTC timestamp: Steam server time (inference; the code right after subtracts the local clock, a clock-offset computation) |
| 7 | `0x03`, 1 byte | the only type-3 message, no method id | a non-zero handle: matches `ConnectToGlobalUser(HSteamPipe)` (inference) |
| 8 | `0x01`, 18 | method call with one extra field | ok (0); triggers the environment fallback below |
| 9 | `0x01`, 13 | method call | ok (0), masked and tested as a status (inference) |
| 10 | `0x01`, 35 | method call asking for the `SteamUtils007` / `Utils` interface | not read |

The type bytes (`0x09` hello, `0x01` method call, `0x03` session control) and the 32-bit ids are not defined by any read protocol; the ids are immediates in each generated stub, i.e. per-method identifiers, not tokens, counters or handles. Message 10 goes through a wrapper matching `GetISteamUtils(pipe, "SteamUtils007")` (strong inference: the interface name is in the message). The answer would be read as type + handle and returned to the launcher.

**Side effects.**

- After message 8, a failed config lookup leads to a full `getenv` scan of the environment block (nothing found) and `SetEnvironmentVariableA` sets a default variable (name index 3 of a 5-entry table; names and values not readable).
- After message 7, the library registers the new session: a small object is stored in a map, then ~46 per-method request-object factories run; each looks up its id in the slot table of stage 6 and allocates a request object.
- A `SteamNetworkingSockets` lock-wait warning is formatted and sanitised character by character, but the final branch skips its emission.

The reply to message 1 carries Steam's pid, which differs from ours; the code compares them and takes the not-equal branch, then continues normally (what the branch decides is inference only).

## 13. Decision points

| Decision | Guard | Taken | Flips when |
|---|---|---|---|
| Stub CRC32 compare | computed CRC32 vs descriptor CRC field | equal: map the launcher image | any byte of the blob, any key word or the CRC dword differs; no run-time input reaches it |
| Flags and `IsDebuggerPresent` gate | flags bit `0x20`, then the verdict, then flags bit 2 | bit clear, no debugger (branch only), thread hidden, bit 2 routes to the main stage | the flags byte differs in the file, or a debugger is attached |
| Steam alive check | `GetExitCodeProcess` of the registry pid vs `STILL_ACTIVE` | alive (inferred) | Steam closed, registry pid absent or stale, process exited: live machine state |
| RSA / SHA-1 compare | RSA recovery success, then 5 digest dwords | recovery ok, all equal, verdict 1 | any hashed file byte (except the three zeroed fields), the signature, the public key or the length field differs |
| Module name check and hit test | provider basename vs 25-entry table; each pattern compare vs 0 | no name match, no hit, the hook returns | provider name equals a table entry, or the image holds one of the 4 patterns |
| Hand-shake gate | lock wait must succeed; view state must reach 2 within 5 s | both succeed | Steam not running or not set up in time: live machine state |
| Answer 1 vs our pid | first u32 of Steam's answer vs our pid | not equal | the first answer field equals our own pid |
| Message 8 answer and fallback | u32 answer (0), then a config lookup returning null | `getenv` scan finds nothing, default variable set | Steam answers differently, or the environment already holds the variable |

## 14. Inputs and outputs

| Inputs | Consumed by |
|---|---|
| Encrypted launch descriptor (stub image data) | the stub: chained-XOR decode into magic, flags, key words; the CRC compare depends only on these bytes |
| Registry `HKCU\Software\Valve\Steam` (`ActiveProcess` pid, `SteamClientDll`) | the Steam probe |
| Steam process state | the alive check |
| On-disk file of the ~26 MB module | the integrity check |
| Embedded DER public key, image-header signature | the RSA recovery |
| Winsock registry catalogs, MSWSOCK.dll path and loaded bytes | the provider check and pattern scan |
| Named shared memory, event, Steam's process and the handles it writes | the IPC hand-shake |
| Steam's answers (pid, install path, server time, status words) | the readers of messages 1 to 9 |
| Environment block | `getenv` scan after message 8 |

| Outputs | Detail |
|---|---|
| Mapped launcher image | written by the unpack stage; everything later runs from it |
| Steam interface pointers | SteamClient017 stored but never read; SteamClient014 passed to the library and to the message-10 call |
| Integrity verdict | register boolean; no memory cell |
| Network stack | one UDP socket request, two probe TCP sockets, two extension-function lookups, import-slot patches in WS2_32 and MSWSOCK |
| Registered names | 54 Steam method names in a hash map |
| IPC channel | two events and two pipe ends duplicated into Steam's process |
| Messages | 10 framed messages to Steam and a final wait |
| Environment | one variable set |
| Exit | none: there is no exit call; the trace stops right after the Steam wait |
