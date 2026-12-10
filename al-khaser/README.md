> [!WARNING]
> **AI-assisted analysis.** This write-up comes from a multi-agent AI analysis run under an automated verification protocol that requires evidence from the recording. It has not been verified line by line by a human, so read it as leads to check rather than as a reference. It stays abstract on purpose, for legal reasons.

# al-khaser, run under ProtoTTD

[al-khaser](https://github.com/LordNoteworthy/al-khaser) (GPL-2.0) is a public, open-source test suite of anti-debug, anti-VM and analysis-tool detection techniques, built so anti-malware and sandbox authors can check what their own system misses. We ran it natively, then under `ProtoTTD.exe launch --no-trace` (QBDI on, nothing recorded), and compared the two runs check by check. Build: al-khaser v0.82, Windows 11, ProtoTTD core commit `cb982128`.

## What ran

Eight categories relevant to a tracer (`--check DEBUG`, `INJECTION`, `CODE_INJECTIONS`, `TIMING_ATTACKS`, `DUMPING_CHECK`, `ANALYSIS_TOOLS`, `ANTI_DISASSM`, `TLS`), each run to completion, natively and under `ProtoTTD.exe launch`, with the printed verdict compared line by line. Left out: the hypervisor/VM-brand categories (VBOX, VMWARE, QEMU, Hyper-V, …) and the generic-sandbox category, which fingerprint virtual machines and cloud hosts, not a recorder running on real hardware.

## Compatibility table

| Category | Check | Native | Under ProtoTTD |
|---|---|---|---|
| TLS | TLS process attach callback | GOOD | GOOD |
| TLS | TLS thread attach callback | GOOD | GOOD |
| DEBUG | IsDebuggerPresent API | GOOD | GOOD |
| DEBUG | PEB.BeingDebugged | GOOD | GOOD |
| DEBUG | CheckRemoteDebuggerPresent API | GOOD | GOOD |
| DEBUG | PEB.NtGlobalFlag | GOOD | GOOD |
| DEBUG | ProcessHeap.Flags | GOOD | GOOD |
| DEBUG | ProcessHeap.ForceFlags | GOOD | GOOD |
| DEBUG | Low Fragmentation Heap | GOOD | GOOD |
| DEBUG | NtQueryInformationProcess, ProcessDebugPort | GOOD | GOOD |
| DEBUG | NtQueryInformationProcess, ProcessDebugFlags | GOOD | GOOD |
| DEBUG | NtQueryInformationProcess, ProcessDebugObject | GOOD | GOOD |
| DEBUG | WudfIsAnyDebuggerPresent API | GOOD | GOOD |
| DEBUG | WudfIsKernelDebuggerPresent API | GOOD | GOOD |
| DEBUG | WudfIsUserDebuggerPresent API | GOOD | GOOD |
| DEBUG | NtSetInformationThread, ThreadHideFromDebugger | GOOD | GOOD |
| DEBUG | CloseHandle with an invalid handle | GOOD | GOOD |
| DEBUG | NtSystemDebugControl | GOOD | GOOD |
| DEBUG | UnhandledExceptionFilter test | GOOD | GOOD |
| DEBUG | OutputDebugString | GOOD | GOOD |
| DEBUG | **Hardware Breakpoints** | GOOD | **GOOD** |
| DEBUG | Software Breakpoints | GOOD | GOOD |
| DEBUG | Interrupt 0x2d | GOOD | GOOD |
| DEBUG | Interrupt 1 (int3) | GOOD | GOOD |
| DEBUG | Trap flag | GOOD | GOOD |
| DEBUG | Memory Breakpoints PAGE GUARD | GOOD | BAD |
| DEBUG | Parent process is explorer.exe [^1] | BAD | BAD |
| DEBUG | SeDebugPrivilege | GOOD | GOOD |
| DEBUG | NtQueryObject, ObjectTypeInformation | GOOD | GOOD |
| DEBUG | NtQueryObject, ObjectAllTypesInformation | GOOD | GOOD |
| DEBUG | NtYieldExecution [^1] | BAD | BAD |
| DEBUG | CloseHandle protected-handle trick | GOOD | GOOD |
| DEBUG | NtQuerySystemInformation, SystemKernelDebuggerInformation | GOOD | GOOD |
| DEBUG | SharedUserData->KdDebuggerEnabled | GOOD | GOOD |
| DEBUG | VirtualAlloc write watch (buffer only) | GOOD | GOOD |
| DEBUG | VirtualAlloc write watch (API calls) | GOOD | GOOD |
| DEBUG | VirtualAlloc write watch (IsDebuggerPresent) | GOOD | GOOD |
| DEBUG | VirtualAlloc write watch (code write) | GOOD | GOOD |
| DEBUG | Page exception breakpoints | GOOD | GOOD |
| DEBUG | API hooks outside module bounds | GOOD | GOOD |
| INJECTION | **EnumProcessModulesEx [32-bit]** | GOOD | **GOOD** |
| INJECTION | **EnumProcessModulesEx [64-bit]** | GOOD | **GOOD** |
| INJECTION | **EnumProcessModulesEx [ALL]** | GOOD | **GOOD** |
| INJECTION | **ToolHelp32 (Module32First/Next)** | GOOD | **GOOD** |
| INJECTION | **LdrEnumerateLoadedModules** | GOOD | **GOOD** |
| INJECTION | **Direct PEB/LDR walk** | GOOD | **GOOD** |
| INJECTION | Memory walk (GetModuleInformation) | GOOD | BAD |
| INJECTION | Memory walk for "hidden" modules | GOOD | BAD |
| INJECTION | Memory walk for .NET module structures | GOOD | GOOD |
| CODE_INJECTIONS | CreateRemoteThread / SetWindowsHooksEx / NtCreateThreadEx / RtlCreateUserThread / QueueUserAPC / GetSetThreadContext [^2] | inconclusive | inconclusive |
| TIMING_ATTACKS | Sleep via NtDelayExecution | GOOD | GOOD |
| TIMING_ATTACKS | sleep() loop | GOOD | GOOD |
| TIMING_ATTACKS | SetTimer | GOOD | GOOD |
| TIMING_ATTACKS | timeSetEvent | GOOD | GOOD |
| TIMING_ATTACKS | WaitForSingleObject | GOOD | GOOD |
| TIMING_ATTACKS | WaitForMultipleObjects | GOOD | GOOD |
| TIMING_ATTACKS | IcmpSendEcho | GOOD | GOOD |
| TIMING_ATTACKS | CreateWaitableTimer | GOOD | GOOD |
| TIMING_ATTACKS | CreateTimerQueueTimer | GOOD | GOOD |
| TIMING_ATTACKS | RDTSC Locky trick | GOOD | GOOD |
| TIMING_ATTACKS | RDTSC forcing a VM exit (cpuid) [^1] | BAD | BAD |
| ANALYSIS_TOOLS | 48 known analysis-tool process names (ollydbg, x64dbg, Wireshark, ghidra, Cheat Engine, …) | GOOD (48/48) | GOOD (48/48) |
| ANTI_DISASSM | 5 anti-disassembly tricks [^3] | no verdict | no verdict |
| DUMPING_CHECK | Erase PE header / grow SizeOfImage [^3] | no verdict | no verdict |

[^1]: Reads the same, BAD, on bare metal: an artefact of how this suite was launched (a build/test harness, not Explorer; `NtYieldExecution`'s own heuristic), not something ProtoTTD does.
[^2]: `GetProcessIdFromName` found no running victim process in our environment; these checks never got far enough to produce a verdict, native or traced.
[^3]: Anti-disassembly tricks and PE-header mutation have no detected/not-detected signal to read — both ran to completion without a crash, native and traced.

---

Full timestamped logs (native and traced, all eight categories): on request. [Index of our write-ups](https://github.com/protovisionrun/writeups). Made with ProtoTTD: [protovisionrun.dev](https://protovisionrun.dev).
