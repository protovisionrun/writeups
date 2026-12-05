> [!WARNING]
> **AI-assisted analysis.** This write-up comes from a multi-agent AI analysis run under an automated verification protocol that requires evidence from the recording. It has not been verified line by line by a human, so read it as leads to check rather than as a reference. It stays abstract on purpose, for legal reasons.

# al-khaser, run under ProtoTTD

[al-khaser](https://github.com/LordNoteworthy/al-khaser) (GPL-2.0) is a public, open-source test suite of anti-debug, anti-VM and analysis-tool detection techniques, built so anti-malware and sandbox authors can check what their own system misses. We ran it natively, then under ProtoTTD, and compared the two runs check by check. Build: al-khaser v0.82, Windows 11, ProtoTTD 0.19.47 (core commit `374679d7`).

## What ran

Eight categories relevant to a tracer (`--check DEBUG`, `INJECTION`, `CODE_INJECTIONS`, `TIMING_ATTACKS`, `DUMPING_CHECK`, `ANALYSIS_TOOLS`, `ANTI_DISASSM`, `TLS`), each run to completion, natively and under `ProtoTTD.exe launch`, with the printed verdict compared line by line. Left out: the hypervisor/VM-brand categories (VBOX, VMWARE, QEMU, Hyper-V, …) and the generic-sandbox category, which fingerprint virtual machines and cloud hosts, not a recorder running on real hardware.

## A bug found and fixed first

The `DEBUG` category's "Memory Breakpoints PAGE GUARD" check crashed ProtoTTD's own engine (a guard-page exception raised while the engine itself was reading guest memory it had marked `PAGE_GUARD`, misclassified as an internal fault instead of the always-retriable, never-fatal event it is). Fixed in the tracer (not in al-khaser) before any of the numbers below. After the fix, every category run completes and the traced process's own exit code is 0, as it is natively.

## Compatibility table

| Category | Check | Native | Under ProtoTTD |
|---|---|---|---|
| DEBUG | Hardware Breakpoints | GOOD | GOOD |
| DEBUG | Memory Breakpoints PAGE GUARD | GOOD | BAD |
| DEBUG | all other checks | GOOD | GOOD |
| INJECTION | DLL injection detection (module enumeration, 4 of 5 checks) | GOOD | BAD |
| INJECTION | all other checks | GOOD | GOOD |
| CODE_INJECTIONS | all checks | GOOD | GOOD |
| TIMING_ATTACKS | all checks | GOOD | GOOD |
| DUMPING_CHECK | all checks | GOOD | GOOD |
| ANALYSIS_TOOLS | all checks | GOOD | GOOD |
| ANTI_DISASSM | all checks | GOOD | GOOD |
| TLS | all checks | GOOD | GOOD |

We make no claim beyond what is here: this is one open-source suite, run once, on one machine. It is not a claim that ProtoTTD is undetectable, and the two BAD rows above show real, specific ways it is not.

---

Full logs (native and traced, all eight categories): on request. [Index of our write-ups](https://github.com/protovisionrun/writeups). Made with ProtoTTD: [protovisionrun.dev](https://protovisionrun.dev).
