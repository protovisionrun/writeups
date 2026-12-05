![Protovision write-ups: what a protector does, read from one recording](https://raw.githubusercontent.com/protovisionrun/writeups/main/img/banner.png)

> [!WARNING]
> **AI-assisted analysis.** These write-ups come from a multi-agent AI analysis run under an automated verification protocol that requires evidence from the recording. They have not been verified line by line by a human, so read them as leads to check rather than as a reference. They stay abstract on purpose, for legal reasons.

# Protovision write-ups

Analyses of real program executions. Each one is made from a **single recording** of the program running (a trace), and every claim is tied to an instruction number and a value read from that trace.

## Index

| Write-up | Kind | What it covers |
|---|---|---|
| [Denuvo: analysis of a VM-based protector](https://github.com/protovisionrun/writeups/blob/main/denuvo/README.md) | Commercial anti-tamper, one full launch | Position-keyed bytecode VM, direct syscalls from clean ntdll copies, debugger probes, hypervisor probing, hardware-ID collection, masked telemetry, the online login that gates the title |
| [Easy Anti-Cheat: analysis of the launcher](https://github.com/protovisionrun/writeups/blob/main/easy-anti-cheat/README.md) | Anti-cheat: bootstrapper, service, driver | Keyless 33 MB decode, masked-pointer calls, keyed state machine, the kernel driver it carries, the service handshake and control requests |
| [A packed launcher that talks to Steam](https://github.com/protovisionrun/writeups/blob/main/steam-launcher/README.md) | Packer, integrity, private IPC | XTEA and CRC packer stub, RSA-signed SHA-1 integrity check, Winsock provider hook, the client side of Steam's private channel |
| [Aegis crackme under Themida](https://github.com/protovisionrun/writeups/blob/main/aegis-themida/README.md) | Challenge | Threaded-code VM with a 657-entry handler table, 17-opcode licence checker |
| [Aegis crackme under VMProtect](https://github.com/protovisionrun/writeups/blob/main/aegis-vmprotect/README.md) | Challenge | Loader VM, inner VM, LZMA restore, Feistel checker |
| [al-khaser, run under ProtoTTD](https://github.com/protovisionrun/writeups/blob/main/al-khaser/README.md) | Detectability, open-source test suite | Native vs. traced comparison of [al-khaser](https://github.com/LordNoteworthy/al-khaser)'s anti-debug, injection and timing checks: a tracer bug found and fixed, and what still detects the tracer |

The two Aegis write-ups are about a public crackme: [aegis-crackme](https://github.com/AntoineBlaud/aegis-crackme).

## Protovision

**ProtoTTD** is a time-travel debugger and trace analyser for Windows programs (64- and 32-bit; no driver, no administrator rights). Record a run once, then step through it forwards and backwards, see who wrote a value, list functions, read memory and registers at any instant, or let an AI agent do it through MCP.

The recording never leaves your machine: only bounded answers do.

Website, download and documentation: **https://protovisionrun.dev**

## What is published

Mechanisms and measurements observed by running software on the author's own machine. No key, no constant of a protector (symbols stand for them), no bypass, no tool, no copy of protected code. The legal basis and the limits are on https://protovisionrun.dev/reports. The protector named in a report is the analyst's attribution, not a finding.

Corrections are welcome: open an issue.
