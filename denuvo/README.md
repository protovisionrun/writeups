![Denuvo write-up](https://raw.githubusercontent.com/protovisionrun/writeups/main/img/denuvo.png)

> [!WARNING]
> **AI-assisted analysis**, not verified line by line by a human. Abstract on purpose, for legal reasons.

# Denuvo: how the protection works

## Verdict

### Five questions

| Question | Answer from the recordings |
|---|---|
| What is the protector? | Four bytecode VMs, direct system calls, anti-debug, file hashing, machine inventory |
| Does it decide locally whether the title may run? | **No such decision was seen** |
| What gates the title? | The platform client at initialisation, then the title's **online login** with a platform ticket |
| Does the machine inventory leave the PC? | **Not seen.** It is built, masked, copied, never passed to a send |
| What does leave? | Title requests, and a third-party analytics SDK that sends raw machine identifiers |

### Scope

| Item | Value |
|---|---|
| Target | One protected PC title: PE of about 1.2 GB, 16 sections |
| Data | Two full launches (over 100 billion instructions each) and two launches refused by the platform client |
| Method | Dynamic analysis of recordings, no source |
| Not published | Addresses, instants, identifiers, hosts, keys and protector constants (written K1, K2, K3, TABLE) |
| Reading | "Not seen" means not seen in these recordings, not absent |

![Who talks to whom](../img/denuvo/overview.svg)

## 1. Timeline

![Timeline of a normal run](../img/denuvo/timeline.svg)

### Network exchanges, in order

Times are seconds after the login request.

| When | Between | Sent | Received, and what the game does with it |
|---|---|---|---|
| before main | title and platform client (local pipe) | initialisation messages, application number | the application number, or **0: everything stops** |
| once | title and platform client | ticket request | ticket of 143 bytes |
| 0 s | login, session server | user id, display name, ticket (728 B) | 24 868 B: settings, service addresses, gateway token |
| +14 s | report batch, services | 822 B | values unused |
| +32 s | account fetch, services | 336 B | account fields looked up by key |
| +34 s | debug-log push | 804 B | logged, a waiting thread is woken |
| +63 s | telemetry event | 399 B | values unused |
| +308 s | report batch | 738 B | stored, sets the countdown to the next one |
| +616 s, +924 s | session updates, report batches | about 340 B and up | same |
| after the first six requests | WebSocket gateway, the game's own TLS 1.2 | upgrade request with the token, binary frames, a pong every 40 s | pings and binary frames |
| not timed | analytics SDK to its vendor | device identifiers, about 1.5 KB | not examined |
| not timed | Epic SDK | configuration fetch, client token, two telemetry events | configuration, token |
| not timed | Windows to certificate servers | 76 status requests | status |
| late | engine component | one datagram of 85 B | not examined |
| before exit | platform SDK | one raw byte | not examined |

### What repeats, and how often

| Activity | Period |
|---|---|
| Report batches 6, 7, 8 | 308 s (measured 307.95 to 307.99) |
| WebSocket pong | about 40 s |
| SHA-256 file visits | median 4.8 s |
| Thread sweep (4 687 opens) | median 60 ms, about 280 s in all, once |
| Window enumeration bursts | 1.2 s mid-run, 2 s at the end |
| `cpuid` bursts | 17, from early to near the end |
| OS field re-reads | about every 10 million instructions near the end |

## 2. Launch

### Start-up, step by step

```text
stub:      set the stack, clear the trap flag, enter protected code
VM A:      resolve every import by name, the name written one character at a time
threads:   two, created by direct system call, flags 0x44 (hidden from debugger)
loader:    WinVerifyTrust(platform library), then load it
then:      C runtime, worker threads, original WinMain
```

### Measures

| Measure | Value |
|---|---|
| Threads | 141 `CreateThread` (78 from the image), 2 `ZwCreateThreadEx`, 4 `_beginthreadex` |
| Allocations | about 7 900 from protected code, all read-write, none executable |
| API call forms | slot call, relay, register call, computed jump, `ret` as jump, `jmp` with forged return |
| Run-time code | some functions get a fresh body at each call: a lock-handler constructor, an animation easing setter, a 95-entry search loop. None depends on server data |

### Image layout

The section names are not the usual ones. The entry point is the first byte of the last and largest section.

| Section | Size | Rights | Holds |
|---|---|---|---|
| `.data` | 840 MB | read, write, execute | entry point, VM bytecode and tables |
| `.impdata` | 197 MB | read, write, execute | |
| `.sxdata` | 64 MB | read, execute | title code |
| `.link` | 67 MB (28 MB on disk) | read, write | |
| `.edata` | 32 MB | read | |
| 11 others | under 3 MB each | read, or read and write | |

## 3. Virtual machines

A dispatch is one **VM** instruction. It costs many native instructions, so these counts do not compare with the run's native instruction count.

![Anatomy of one VM dispatch](../img/denuvo/dispatch.svg)

### The four machines

| VM | Role | Handed to it | Dispatches | Handler entries | Opcode un-masking |
|---|---|---|---|---|---|
| A | imports, first SHA-256 | API names | 188.4 M | 813 | word − (K ^ pos) |
| B | document, mask, file reads | `"key":value` text | 172.3 M | 669 | word − (K ^ pos) |
| C | hidden thread | window titles and classes | 163.5 M | 188 | word ^ (K + pos) |
| D | hidden thread | window classes, process names | 138.8 M | 301 | word + (K + pos) |

- About 100 distinct handler tails per VM: **many copies of a few operations**.
- About 90 % of a handler is junk around one stack operation.
- VM A is a stack machine: 14 operations cover about 90 % of its dispatches. VM B is only partly decoded.
- A fifth large unit is not a VM: an unrolled SHA-256 compression run 2.58 M times.

### Obfuscation layers

| Layer | Detail |
|---|---|
| Constants | immediates encrypted by their own position |
| Memory | byte loads and stores xored per handler, locals encoded cell by cell |
| Arithmetic | `a xor b` written as `a + b − 2(a & b)` |
| Noise | cancelling push/pop pairs, opaque predicates |
| Layout | two copies of the byte program, far apart in the bytecode |
| Clock | `rdtsc` picks one of four equivalent stores, the result never changes |

### The signature

The image holds no text of the product name. It appears once, as data: protected code writes an 8-byte value (`DO` followed by the name) to the stack in one store, and its complement about 150 instructions later.

Full pseudocode: Annex A.

## 4. System calls and anti-debug

![Direct system calls](../img/denuvo/syscalls.svg)

### What the direct calls do

| Use | System calls |
|---|---|
| Probes | `NtQueryInformationProcess` (debug port, flags, object), `NtQueryObject` (73 types) |
| Hide threads | `NtSetInformationThread` class `0x11`, 6 threads. It is the first system call of the run |
| Sweeps | `NtQuerySystemInformation`, `NtOpenThread`, `NtQueryInformationThread`, window services |
| Own threads | `NtGetNextThread`, `NtGetContextThread` |
| `ntdll` patching | `NtProtectVirtualMemory`: three places made writable, then restored |
| Files, registry | open, read, close, `NtOpenKey`, `NtQueryValueKey` |

### Anti-debug actions

| Action | Outcome in the runs |
|---|---|
| Debug port, flags, object | no debugger, no real jump depends on them |
| Debug registers Dr0 to Dr3 | all 0 |
| `DbgBreakPoint`, `DbgUiRemoteBreakin` | patched to return, one byte each |
| Exception callback | installed in `.mrdata`, runs before any handler |
| Debugger-evasion driver device | open fails |
| `PROCMON_WINDOW_CLASS` | searched, no visible reaction |

Full system call table and sweep pseudocode: Annex B.

## 5. Integrity

### The visit loop

```python
sha256(platform_library)                          # result read, then dropped
for visit, file in enumerate(files, start=1):     # 1 = parent launcher, then 107 drivers and modules
    if visit >= 2:
        WinVerifyTrust(file)
    branch = utc_hour() & 3                       # only case 3 ran
    digest = sha256(read_whole(file))             # about 290 MB in total, over about 20 minutes
    document.add(sha256=hex(digest), path=file)   # no comparison anywhere in the recordings
```

No CRC over handler code was found. Details: Annex C.

## 6. Processor, system and identity

### Processor probing

| `cpuid` | Value |
|---|---|
| Executions | 155 in the second run (132 in the image, 119 sites) |
| Leaves | 0, 1, 7, `0x80000000` to `0x80000004`, `0x8000001F` |
| Hypervisor bit | set at every read: **the recording machine runs under a hypervisor**. The bit is never tested, but it is mixed into VM state, which could still matter |
| Timing | no timer around a protected `cpuid` |
| `rdrand`, `rdseed` | never executed |

### Machine identity

| Value | Source | In the document |
|---|---|---|
| User, computer name | Windows API | `userName`, `computerName` |
| Volume serial | `GetVolumeInformationA` | `volumeSerial` |
| Windows product id | registry `DigitalProductId` | CRC-64 |
| Machine GUID | registry `MachineGuid` | CRC-64 |
| SMBIOS data | registry `SMBiosData` | CRC-64 |
| Licensing hardware id | registry `ClientHWID` | CRC-64 |
| Install date, display EDIDs | registry | raw |
| Baseboard, chassis | `GetSystemFirmwareTable` | hardware object |
| USB devices | `DeviceIoControl` on hubs | full descriptors |
| One processor id | source name hidden | `cpuHWID` |

The four fingerprints are **CRC-64/ECMA-182** of raw registry bytes. Recomputed from the recording machine's registry, they match. Details: Annex C.

## 7. The document

![Life of the document](../img/denuvo/document.svg)

### The mask

```python
block = chacha_family(key, nonce)                  # both are program constants
for i, byte in enumerate(page):                    # about 8 KB
    if i % 64 == 0:
        mask = block.next()                        # 64-byte keystream block
    page[i] = byte ^ mask[i % 64]                  # 66 to 68 VM passes per byte
second = copy(page)                                # late in the run, still masked
second.append(module_records)                      # grows to 27 668 bytes
# no BCryptEncrypt, WSASend or WinHttpWriteData ever takes it as input
```

### What is in it

| Group | Members |
|---|---|
| Event | `eventID`, `eventSubID`, `eventIndex`, `eventSum` |
| Platform | `steamAppTicket`, `steamPersonaName`, `steamUserId`, `steamAppId` |
| Process | `parentProcessSHA256`, `parentProcessPath`, `processId`, `startupTime`, `isForeground`, `handleCount`, `memScanCount` |
| System | `runningOnWine`, `runningOnARM64`, `utcTimezone`, `cpuMakeModel`, `processorFeatures`, `cpuid_8000001F_EAX` |
| Identity | `computerName`, `userName`, `volumeSerial`, `displayEDIDs`, `windowsInstallDate`, `cpuHWID`, five `CRC64` values |
| Inventory | `usbControllers`, `services` (name, signature, path, SHA-256) |

Full template and byte life cycle: Annex D.

## 8. Platform and ticket

![Journey of the platform ticket](../img/denuvo/ticket.svg)

![Platform check, accepted or refused](../img/denuvo/refusal.svg)

### The gate

```python
if restart_gate() != 0 or not platform_init():     # the client decides here
    show_error()                                   # no ticket, no login, no network
else:
    ticket = client.request_encrypted_ticket()     # built by the client, 143 bytes, once
    document.add(steamAppTicket=base64(ticket))
    login(ticket, user_id, display_name)
```

- No licence API is executed.
- Refused runs stop after about 19.6 billion instructions. The client's log shows "no subscription".

Initialisation passes, ticket fields and pipe protocol: Annex E.

## 9. Network

### Channels

| Channel | Volume | Transport |
|---|---|---|
| Title, HTTPS | 21 requests in a full session | Schannel |
| Title, WebSocket | 4 connections, port 443 | the game's own TLS 1.2 |
| Analytics SDK | 1 request, about 1.5 KB | Schannel |
| Epic SDK | 3 connections | Schannel, TLS 1.3 |
| Windows | 76 certificate status checks | plain HTTP (OCSP) |
| Engine component | 1 datagram, 85 bytes | build and host descriptor |

### What the requests carry

- **No hardware value of section 6 appears in any request body read**, and no integrity verdict.
- The login answer holds no key, code, licence name or expiry in the part read.
- No server data is executed: no VM reads a body, and no executable allocation follows the first answer.
- The exchanges themselves are listed in section 1.

### The analytics SDK

`POST /v1/record`, a third-party cheat detection service: board and processor description, **raw machine GUID**, **raw Windows product id**, memory size, GPU names, screen and session data. Input sequence fields are present and empty. The protector does not build this request.

Request list, batch cycle and TLS details: Annex F.

## 10. Looked for and not seen

| Looked for | Result |
|---|---|
| Connection to a protector server | not seen |
| Licence file read or written by protected threads | not seen (this was not the first launch on the machine) |
| Periodic online check by the protector | not seen (recordings last about 20 minutes) |
| Local decision from account or hardware | not seen |
| Randomness from `rdrand` or an API | none: the clock supplies the choices |
| CRC check of handler code | not found: code is hashed with SHA-256 |
| Timing check around system calls or `cpuid` | not seen, although the clock is read millions of times |
| Reaction to debugger probes | not seen, only the "no debugger" path ran |
| Wrong hardware value giving a wrong constant, then a crash | **not tested**: it needs altered values and would leave no branch |

## Annex A. Virtual machine

### State

| Register | Role |
|---|---|
| `r15` | bytecode pointer (ip) |
| `r14` | bytecode base |
| `r13` | base of the local-variable frame |
| `rsp` | VM stack = native stack |

Registers change from one VM to another: the bytecode pointer is `rax` in A, `r15` in B, `rdi` in C, `r13` in D.

### Dispatcher

```python
def run(vm):
    while True:
        word  = u16(vm.ip)
        pos   = vm.ip - vm.code_base
        index = word - low16(K1 ^ pos)             # only the low 16 bits of K1
        entry = TABLE[index] ^ K2                  # 4 bytes per entry
        call(IMAGE_BASE + entry, vm)               # the handler moves ip
```

### Handlers

```python
def op_xor(vm):
    a, b = vm.pop(), vm.pop()
    vm.push(a ^ b)
    vm.ip += 2

def op_shl(vm):
    count = vm.pop() & 0x7F                        # bit 7 cleared first
    value = vm.pop()
    vm.push(value << (count & 63))                 # hardware shift mod 64
    vm.ip += 2

def op_push_imm64(vm):
    raw = u64(vm.ip + 2)
    pos = (vm.ip + 2) - vm.code_base
    vm.push(raw - (K3 ^ pos))                      # immediate encrypted by its position
    vm.ip += 10

def op_select(vm):
    a, b, c = vm.pop(), vm.pop(), vm.pop()
    vm.push(b if a else c)
    vm.ip += 2

def op_jump(vm):
    vm.ip = vm.code_base + vm.pop()
```

### Branches without conditional jumps

```python
push(condition)
push(target_if_true)
push(target_if_false)
select()
jump()                                             # jae and jb to one address are noise
```

### Operations of VM A

| Operation | Effect | Copies |
|---|---|---|
| push 64-bit immediate | constant after the word, decrypted by its position | 3 |
| push frame address | tagged pointer to a virtual register (bit 63 set) | 9 |
| load 64 bits, load byte | pointer replaced by the value | 3, 1 |
| `and`, `or`, `xor`, `add` | pop 2, push 1 | 2, 1, 1, 1 |
| shift | bit 7 of the count picks left or right | 2 |
| `dup`, `swap` | stack shuffles | 2, 3 |
| `select` | conditional move | 4 |
| `jmp`, `nop` | set ip, nothing | 1, 1 |

Not decoded: two handlers (3.13 M and 3.62 M runs, the second holds the `rdtsc`) and about 770 entries (about 18 M dispatches).

### Calling an API from the VM

```text
VM B: load masked slot (xor)
  -> caller stub
  -> thunk: pop return address, switch stack, set a computed continuation
  -> jmp API
  -> API ret
  -> continuation inside the VM
```

### Masking one byte: a virtualised `xor al, mask`

One pass is one turn of the loop and one handler. Byte 0 of a member takes 66 passes, byte 1 takes 68.

```python
def process_one_byte(doc_byte, mask_cell, flags_cell):
    mask = mask_cell.value                         # next keystream byte
    result = doc_byte.value ^ mask                 # pass 1: the XOR

    flags_cell.value = 0x202                       # passes 2 to 7: clear CF and OF
    skip_unless(result == 0, set_ZF)               # passes 8 to 14
    skip_unless(parity_even(result), set_PF)       # passes 15 to 36
    if result & 0x80:                              # passes 37 to 51: SF
        flags_cell.value |= 0x80

    mask_cell.value = result                       # pass 52: scratch copy
    noise()                                        # passes 53 to 63
    doc_byte.value = mask_cell.value               # passes 64 to 66: reload, store
```

Forty-odd passes rebuild the flags that one native `xor` sets for free.

## Annex B. System calls, sweeps, hidden threads

### Service numbers from clean copies

```python
for module in ("ntdll.dll", "win32u.dll"):
    view = map_clean_copy_from_disk(module)        # NtCreateFile, NtCreateSection, NtMapViewOfSection
    for stub in nt_stubs(view):
        read(stub, 4)                              # bytes 4c 8b d1 b8: mov r10, rcx then mov eax
        number[stub.name] = stub.mov_eax_immediate # nothing compared, nothing restored
```

### Generated blocks

```text
gs:[0x60] -> PEB+0x18 -> Ldr+0x30 -> walk the module list (53 or 146 turns)
rebuild the service number by arithmetic -> syscall -> ret
14 calls: NtQuerySystemInformation x 7, NtQueryFullAttributesFile x 7
```

### Direct system calls, by number

| Number | Name | Use |
|---|---|---|
| `0xd` | `NtSetInformationThread` | hide a thread (class `0x11`) |
| `0x19` | `NtQueryInformationProcess` | debug port, flags, object, parent image path (`0x2b`) |
| `0x10` | `NtQueryObject` | 73 object types |
| `0x50` | `NtProtectVirtualMemory` | three places of `ntdll` |
| `0x55 0x11 0x18 0x6 0x1e 0xf` | open, size, allocate, read, free, close | files, evasion driver device |
| `0x4a 0x28 0x2a` | section, map, unmap | clean library copies |
| `0x23` | `NtQueryVirtualMemory` | module name of an address |
| `0x12 0x17` | `NtOpenKey`, `NtQueryValueKey` | identity values, display EDIDs |
| `0x36` | `NtQuerySystemInformation` | process list |
| `0x13a 0x25 0xf` | `NtOpenThread`, `NtQueryInformationThread`, `NtClose` | thread sweep |
| `0x101 0xfb` | `NtGetNextThread`, `NtGetContextThread` | own threads |
| `0xba 0x4 0x20 0xc9` | mutant, wait, release, create thread | three anonymous mutexes, hidden thread |
| `0x152` | `NtQueryFullAttributesFile` | `ntdll.dll` on disk |
| `0x100e` to `0x1074` | graphics services | windows |

### Thread and process sweep

```python
processes = NtQuerySystemInformation(5)                    # size probe, then snapshot
for process in processes:
    for ch in process.name:
        compare_with_internal_values(vm_hash(ch))

for pid, tid in thread_pairs:                              # 4 687 rounds, about 60 ms each
    thread = NtOpenThread(0x800, pid, tid)
    length = NtQueryInformationThread(thread, 0x26)
    if length != 0x10:                                     # 0x10 = unnamed thread
        compare_with_internal_values(vm_hash(thread.name))
    NtClose(thread)
# a match has no visible effect: the run goes on
```

### The two hidden threads

| Thread | Work |
|---|---|
| First | one process list, then one `NtUserBuildHwndList` per thread id, class names and titles, about 45 bursts |
| Second | the thread sweep, then a window scan for the rest of the run |

Neither calls delay, wait or yield: **the pace is the work itself**.

### Noise from other modules

| Mechanism | Count | From |
|---|---|---|
| `NtSetInformationThread` through ntdll | about 126 000 | class `0x38`, current thread |
| `FindWindowA` | about 14 000 | a screen-capture DLL |
| `VirtualProtect` | 111 | platform overlay, setup and D3D DLLs |
| `WriteProcessMemory` | 27 | overlay: 5-byte `E9` jumps |
| `EnumerateLoadedModules` | 88 | on the title module |
| `DeviceIoControl` | 36 from 11 sites | USB hubs |
| `IsDebuggerPresent` | 6 | DLLs only, returns 0 |

## Annex C. Integrity and identity

### First visit: the parent launcher

```text
NtQueryInformationProcess(class 0x2b): size probe
 -> launcher path typed into a page -> NtCreateFile -> size
 -> NtReadFile in one call -> SHA-256
 -> 64 uppercase hex -> member parentProcessSHA256, then parentProcessPath
```

### Guarded loop

```python
hour = utc_hour(shared_user_data.system_time)      # 83 reads, all in the same hour
digest = sha256(buffer, length)
if guard_cell == GUARD:
    raise_alarm()                                  # never taken
```

The isolated hash of the platform library is the odd one: the VM reads its 32 bytes, compares nothing and drops them.

### Journal record, one per visit

```json
{ "path": "", "size": 0, "sha256": "", "impHash": "", "signature": "",
  "internalName": "", "image": "", "name": "" }
```

### CRC-64 fingerprints

```python
def crc64_ecma_182(data):                          # polynomial 0x42F0E1EBA9EA3693
    crc = 0                                        # no reflection, no final xor
    for byte in data:
        crc ^= byte << 56
        for _ in range(8):
            carry = crc >> 63
            crc = (crc << 1) & 0xFFFFFFFFFFFFFFFF
            if carry:
                crc ^= 0x42F0E1EBA9EA3693
    return crc                                     # printed as a signed decimal
```

| Member | Input bytes |
|---|---|
| `windowsProductIdCRC64` | raw binary `DigitalProductId` |
| `cryptMachineGuidCRC64` | `MachineGuid` as stored: UTF-16LE with the final NUL |
| `smBiosDataCRC64` | raw `SMBiosData`, 5 882 bytes |
| `msLicensingHwidCRC64` | raw `ClientHWID`, 20 bytes |
| `gameDataCRC64` | **unknown** |

All four are built from identifiers any program can read, and can be recomputed off-line.

### Collection in three passes

```text
pass 1: user name, volume information, computer name -> scratch buffer, nothing kept
pass 2: VM B writes names, volume serial, four CRC-64, install date, cpuHWID
pass 3: GetSystemFirmwareTable('RSMB') twice -> hardware object
```

```text
struct hw_object
    s0              36 chars    built after the SMBIOS read
    s1              23 chars    built after a registry string
    s2              26 chars    built after RtlGetVersion
    cpu_count       int
    registry_dword  int
    cpu_brand       47 chars
    last_dword      int
```

### `cpuid` by leaf

| Leaf | First run | Image, second run |
|---|---|---|
| 0 | 1 | 3 |
| 1 | 9 | 31 |
| 7 | 1 | 2 |
| `0x80000000` | 1 | 2 |
| `0x80000001` | never | 1 |
| `0x80000002` to `0x80000004` | 26 | 92 |
| `0x8000001F` | never | 1 |
| hypervisor leaves `0x4000000x` | never | never |

### How a protected `cpuid` looks

```python
# 119 sites in the image, 108 of them run once
return_address = rebuild_by_arithmetic()           # add, xchg, sub
ret_into(cpuid_stub)                               # cpuid then ret, one stub per use
ecx = leaf1.ecx                                    # bit 31 = hypervisor present
ecx = (ecx & MASK) ^ CONSTANT                      # bit cleared, never tested
vm_context = mix(ecx)
```

### Operating system fields re-read

| Page | Fields |
|---|---|
| Shared user data | build, product type, version, processor features, suite mask, physical pages, processor count |
| Process block | OS major, minor, build, image subsystem version, global flags, debugger flag |

A text `CheckHypervisorType` exists only as data inside a driver file being hashed: no code there runs.

## Annex D. The document

### Layout

```text
[head]"eventID":0[head]"eventSubID":0 ... [head]"field":"value"
one head byte written once, then contiguous members with no separator
```

### Life of a member

```text
1. head byte written
2. member text appears (no traced write)
3. read A: each byte read once
4. rewrite B: 66 to 68 VM passes per byte, written back in place
5. sweep C: everything read again, nothing written
```

Each member is in clear only for a short time. **The whole document is never readable at one instant.**

### Cipher context

```text
struct stream_context                  16 words of 32 bits
    constants   4 words                "expand 32-byte k"
    key         8 words                set once
    counter     64 bits                +1 per block
    nonce       64 bits                fixed for the whole run
```

The mask depends on the block rank only: not on the member, the time or the previous output.

### Template

```json
{
  "eventID": 0, "eventSubID": 0, "eventIndex": 0, "eventSum": 0,
  "steamAppTicket": "<base64 192>", "steamPersonaName": "<base64 28>",
  "parentProcessSHA256": "<hex 64>", "parentProcessPath": "<path>",
  "runningOnWine": 0, "runningOnARM64": 0, "utcTimezone": "<1 digit>",
  "cpuMakeModel": "<make>", "processorFeatures": "<64 bits>", "cpuid_8000001F_EAX": "<32 bits>",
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

## Annex E. Platform protocol

### Three initialisation passes

```text
env: application id, game id and overlay id variables are read
pass 1 (VM):       restart gate -> 0 -> InitSafe -> IsSteamRunning -> SetBreakpadAppID
pass 2 (loader):   restart gate -> 0 -> InitFlat            (after WinVerifyTrust = 0)
pass 3 (callback): restart gate -> 0 -> SteamInternal_SteamAPI_Init -> 9 x RegisterCallback -> RunCallbacks loop
```

### Checking the platform library

```python
wintrust = LoadLibraryW("wintrust")
verify = resolve_by_fnv1a_64(wintrust, WINVERIFYTRUST_HASH)   # export found by hash, not by name
assert verify(action=1) == 0
verify(action=2)                                              # close
FreeLibrary(wintrust)
LoadLibraryW("steam_api64")
```

### Fetching the ticket

```text
title:   request (ISteamUser vtable 21) -> completion test (Utils 11) -> read (22)
client:  pipe write -> read 4 bytes -> read 149 bytes -> drop 6 header bytes -> 143 bytes to the caller
title VM: writes the base64 alphabet, then 192 characters one at a time
```

### Ticket fields

| Field | Value | Meaning |
|---|---|---|
| 1 | 2 | ticket version |
| 2 | 32-bit | check value, **not** the CRC-32 of the encrypted block |
| 3 | 0 | user data size |
| 4 | 84 | ownership ticket size inside the block |
| 5 | 128 bytes | encrypted block, opaque to the title |

### Pipe protocol, accepted against refused

A frame is a 4-byte length, a type byte and a body. A call (type 1) carries an interface byte, a user handle, a method number, the arguments and a constant. Before it: a shared-memory handshake (`Steam3Master_SharedMemFile`), two pipes, four `DuplicateHandle` calls.

| Messages | Step | Accepted | Refused |
|---|---|---|---|
| 1 | hello: protocol, process, thread | reply | same |
| 2 to 6 | `CreateSteamPipe`: realm, install path, server time | pipe 1 | same |
| 7 | `ConnectToGlobalUser`: session | reply | same |
| 8 | `SetAppIDForCurrentPipe` | notice, then the application number | one reply: **0** |
| 9, 10 | closing | traffic goes on | two short frames, nothing after |

After the refusal the VM writes a 27-character error title within about 33 000 instructions. No message box or exit call runs. Network: only a Winsock probe, nothing connected.

The same frames are documented by an open-source Wine bridge ([protocol notes](https://github.com/metalsharp/MetalSharp-Wine/blob/main/tools/steambridge/PROTOCOL.md)).

## Annex F. Network

### Title requests

All are POSTs, one connection each, from one game function. Each body starts with the same 8-byte tag. Every request after the login carries a session id returned by the server.

### Batch cycle

```python
batch = Batch(timestamp=QueryPerformanceCounter())
records = serialize(typed_tree)                    # 16-byte records
status = http_post(batch)
if 200 <= status <= 299:
    body = read_body(max=0x8000)
    if body[:4] == "ZLIB" or body[0] == 0x1f:
        body = decompress(body)
    tree = deserialize(body)                       # 5 type bits, 26 count bits
    handler_for(request_type)(tree)
```

### Countdown

```python
while True:                                        # polling thread, about 60 times a second
    sleep_ms(16)
    countdown -= elapsed()
    if countdown <= 0:
        answer = send(report_batch())              # answer carries two timestamps A and B
        countdown = (answer.B - answer.A + 500) / 1000     # 308 s
```

### Login answer

| Part | Content |
|---|---|
| Table | 29 records of 16 bytes, the first gives the session id |
| 8 compressed members | about 30 settings (timers of 50 to 1 800 s), a 450-row table, about 50 service descriptors |
| Gateway entry | template with a 552-character token |

### The game's own TLS 1.2

| Record | Wire size | Content |
|---|---|---|
| 1 | 318 | ClientHello (ChaCha20, GCM, CCM suites) |
| 2 | 75 | ClientKeyExchange |
| 3 | 6 | change cipher spec |
| 4 | 45 | Finished |
| 5 | 840 | WebSocket upgrade request |
| 6 to 9 | 55, 55, 55, 147 | masked binary frames |
| 10 and later | 31 | pongs |

```text
struct game_record                     31 bytes, one every 40 s
    header           5 bytes           17 03 03 00 1a
    explicit_nonce   64 bits, big endian
    ciphertext       2 bytes           plaintext 8a 00: a WebSocket pong
    tag              16 bytes
```

The game encrypts with its own byte loop (AES-128 rounds), not with the system library.

### Other senders

| Sender | Detail |
|---|---|
| Epic SDK | configuration fetch, client-credentials token, two telemetry events with an empty user id |
| Engine component | 85 bytes: magic `#HVDB`, host name, `WinAPI_Intel_64`, `MSVC:1940` |
| Platform SDK | one raw byte, just before the process ends |

## Annex G. Time

### Who reads the clock

| Source | Reads | What is done with it |
|---|---|---|
| `RtlQueryPerformanceCounter` | about 208 000 | a one-hour cache, about 94 000 results discarded |
| `rdtsc` (first run) | about 2.3 M | VM path selection |
| `rdtsc` (second run) | 10.2 M, 10.05 M from the image | VM path selection |
| `rdtscp` | 0.49 M, one site | only the processor number |
| Calibration | 100 rounds of a 50 000-turn loop, about 3.29 GHz | no reader found |

No elapsed time is compared with a small threshold, and no reaction to time is visible in the recorded threads.

### The main thread's wait loop

```python
while True:
    Sleep(16666 // 1000)                           # a thunk divides the argument by 1000
    elapsed = (QueryPerformanceCounter() - start) * 1e-7   # 10 MHz counter
    if elapsed < limit:
        service_callbacks()
        continue                                   # taken at all 7 956 passes
    break
```

### The end

The title calls `TerminateProcess` on itself, exit code 0, from image code.
