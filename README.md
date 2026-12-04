# Byepervisor Reborn
**Note: This repo should be considered a base exploit for work to be built on top of. It is not useful to regular users in its current release state, this is intended for developers.**

## Summary
PS5 hypervisor exploit for 6.xx - 13.60 firmware. Bug details can be found [here](https://github.com/soniciso1/ps5-hv-writeups/blob/main/s3-resume-startup_mp-ap-launch.md). This bug was initially found by [theflow0](https://x.com/theflow0) and subsequently more people recently w/ assistance of LLMs. The TLDR is that on S3 resume, the `startup_mp` hypercall is invoked on core 0 to initialize the other AP cores (1-15), and takes a reset vector (`rip`) as one of the arguments for where the core will execute from. During this time on cores 1-15, an insecure Nested Page Table (NPT) config is applied. We can abuse this to run some shellcode that has R/W into the hypervisor's address space including the VM Control Blocks (VMCBs).

Very similarly to (one version of) [byepervisor of old](https://github.com/PS5Dev/Byepervisor), this exploits the rest mode path too :)

Currently only the following firmwares are fully supported:

- 13.60
- 13.20
- 13.00 (untested)

Retail 10.60 (`0x10600006`, regular model only) defaults to a **read-only
preflight**. It verifies the IDT, proc 0 pmap/CR3/direct map, the #DB gate,
all 16 TSS layouts, and SOC ID without arming a hook. It reports the
result on TCP port 9633 for 30 seconds. Build with
`make PS5_PAYLOAD_SDK=/path/to/sdk`, launch the ELF using Payload Manager,
then connect to the PS5 on port 9633. A live regular 10.60 console
returned `status=0` for this preflight. A separate privileged-affinity
probe confirmed that CPU 15 maps to TSS slot zero after setting the
payload's system authid.

The **opt-in** 10.60 carrier has been compiled and armed on a regular
retail console. An earlier live rest/resume reported
`BYEPERVISOR_1060_ARM result=0`, and a separate preflight confirmed the
original #DB gate and all 16 IST6 slots were restored. The AP updates VMCBs
on every AP, as in that run. The carrier now also clears XOM and enables
writes across the kernel-text mappings before rest mode; the resume reload
makes those page-table changes effective after wake.

Build the carrier with
`make -B PS5_PAYLOAD_SDK=/path/to/sdk CFLAGS='-Wall -Werror -Wno-unused-function -g -I./include -DBYEPERVISOR_1060_ARM'`.
Unlike the default ELF, this build changes kernel page tables, #DB handling,
and all 16 IST6 slots; a failure can hang or shut down the console. Connect
to TCP port 9633 immediately after launch for `BYEPERVISOR_1060_ARMED`
**before** entering rest mode. After waking, collect
`BYEPERVISOR_1060_ARM result=0`; zero means the AP verified 16/16 VMCBs
and all 16 IST6 slots were restored. The payload requests rest mode
automatically three seconds after arming the hook. The arm report is sent
from a detached helper so the 30-second TCP listener no longer blocks the
rest transition.

The opt-in carrier schedules an autonomous wake 60 seconds after launch by
atomically installing
`/system_data/eap/rodata/updater/best_update_times.json` before standby. Local
`SceShellCore` analysis shows that this is the EAP updater's wake schedule:
`timeList` must be an array of RFC3339 strings, which ShellCore parses with
`sceRtcParseRFC3339` and compares against `sceRtcGetCurrentTick`. The carrier
uses one UTC timestamp, calls `fsync`, and enters rest mode only after the
schedule is durable. Because `sceSystemStateMgrEnterStandby()` only queues the
transition, the schedule stays installed until the AP writes its post-resume
completion marker; return from the standby request is not treated as proof that
sleep occurred. Any existing schedule is then restored, and a later launch
also recovers a backup left by a payload that did not survive resume. Schedule
setup failure aborts and rolls back the kernel hook instead of leaving the
console asleep without an armed wake source.

This EAP schedule path replaces the failed motherboard CMOS/ACPI and
x86 software-timer experiments. The kernel standby request itself carries no
deadline, and `RTC_ALARM0`/`RTC_ALARM1` in ShellCore are wake-cause decoders,
not setters. Hardware wake through the EAP schedule still requires validation
on a retail 10.60 console.

The carrier also patches the exact 10.60 mini-syscore repeat-suspend decision
for one sleep cycle. The dumped `/system/sys/mini-syscore.elf` checks DIP
switch `0x3e` at `0x401915`; a nonzero result reaches
`Repeat system suspend` and loops back to `sceKernelSuspendSystem`. Before
standby, the carrier targets mini-syscore's boot process (PID 1), validates
its full instruction signature, and changes only the conditional branch at
`0x401921` from `JZ` to `JMP`. It restores that byte after resume. Any
process or mapping signature mismatch aborts before standby.

The payload must survive rest mode or be relaunched for post-resume cleanup;
Payload Manager persistence has not been verified. Do not use this on a
console you cannot cold-reboot. 10.60 Pro is refused; no kernel-text patches
are installed.

If the gate is already back to its saved original value but the persisted
state remains `ARMED`, a guarded cleanup is available:
`make -B PS5_PAYLOAD_SDK=/path/to/sdk CFLAGS='-Wall -Werror -Wno-unused-function -g -I./include -DBYEPERVISOR_1060_RECOVER'`.
It refuses to write if the saved gate, state, or IST6 slots differ from
the expected arm layout. It restores all 16 slots with readback before
clearing the persisted state; collect `BYEPERVISOR_1060_RECOVER status=0`
on port 9633. This cleanup was exercised on the live console after a
prematurely restored #DB gate, with `restored=16` and `state=0`.

The 10.60 AP VMCB scan and carrier layout adapt GPL-3.0 code from
[ps5-linux-loader](https://github.com/ps5-linux/ps5-linux-loader/tree/main),
specifically `shellcode_break_hv/break_hv.c`,
`source/hv_defeat_1160.c`, and the `off_1060` offset table. The Linux-only
#GP/#SX/FACS takeover is not included.

However this bug should technically be exploitable as low as 6.xx. With modifications, it could work on 14.00 as well, but this is not provided here, especially since there is no public 14.00 kernel exploit anyways.

## Important Notes
- You may need to go to Settings -> System -> Power Saving -> Features Available in Rest Mode
  - Set Supply Power to USB Ports to "Always"
- This payload is designed to run through the [elfldr](https://github.com/ps5-payload-dev/elfldr)
  - This is somewhat important because the payload expects to continue running on resume from rest mode, and it relies on elfldr for this
- On supported 13.xx and 10.60 firmware, post-resume kernel text should be
  dumpable and patchable after XOM/xotext is disabled. The 10.60 carrier
  applies the same page-table permission changes before rest mode.
- This does not ship with any patches (HEN or otherwise)
  - Consider this a bring your own patches scenario, we didn't feel like doing this.
- This payload needs to be aware of whether or not the console is a pro or a non-pro unit
  - Sony decided to waste their added 2GB precious DDR5 that pro units have on the hypervisor, so it is mapped in a different physical address range
    - `0x062800000` PA for non-pro units
    - `0x8E0800000` PA for pro units
  - Open an issue if the payload mis-identifies what your system is, and note the hex value printed in brackets in the notification
- If the system shuts down when resuming from rest mode, it means the exploit failed
  - If it failed, likely there's something wrong with the payload and your situation is not supported, this exploit should be 99.9% stable

## Build notes
This exploit payload is built using the [PS5-Payload-Dev SDK](https://github.com/ps5-payload-dev/sdk). Note also that the build for `break_hv_payload/` is slightly special, as it gets compiled to a flat binary of minimal size. The entirety of code in `break_hv_payload/` runs in supervisor/kernel mode.

GitHub Actions builds the ELF on pushes, pull requests, and manual runs.
Download `byepervisor_reborn.elf` from the `byepervisor-reborn` workflow
artifact. Each successful build on `main` also creates a GitHub prerelease
(`build-<run number>`) with the ELF attached; pushing a tag creates a release
for that tag. Pull requests do not publish releases. CI rebuilds the embedded
`break_hv_payload` binary from source and uses PS5 Payload SDK v0.50.

## Adding firmware support
To add support for a different firmware, the main thing that needs to be added is the header file in `include/offsets/`. This includes all the kernel offsets that are needed.

Once the offsets have been added, the following functions need to be modified to add cases to the switch statements:
- `kgadget()`
- `kdlsym()`
- `rawoff()`

Some firmwares might require more extensive modifications if gadgets don't exist for them. 6.xx for example likely will not have some gadgets that are used on 13.xx.

## How to use
1. Run kernel exploit chain and get to elfldr
2. Send `byepervisor.elf`
3. Follow the directions of the notifications
