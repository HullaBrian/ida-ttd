# Building and testing the Sogen backend

`ida-ttd-sogen.dll` reads Sogen time-travel traces (`.sogttd`) for ida-ttd. It
is a separate DLL behind the C ABI in `src/abi/ida_ttd_backend.h`, and it links
Sogen's trace reader and `cpu_view`, and for forks and the replay scans
Sogen's replay, recorder and Windows emulator, all GPL-2.0-only. The DLL it
produces is therefore a GPL-2.0 binary
([modular-backends.md](modular-backends.md) §3). It is not part of
`ida-ttd.slnx`, so building ida-ttd never needs Sogen. Releases build it from
the commit in `msbuild/sogen.pin` (`.github/workflows/release.yml`) and ship
it in the plugin package, and `.github/workflows/sogen-backend.yml` builds it
whenever its own sources change, both through `scripts/sogen_build.ps1`; `scripts/sogen_dist.py` writes the licenses that go
beside it and the source archive that goes on the release
([licensing.md](licensing.md)). A local build goes in the package the same
way: run `sogen_dist.py` after building, then `package.py`.

Without IDA, the backend is exercised with `ittd-probe`, which is in the
solution.

## The short way

Two scripts do sections 1 and 2 as the release workflow does, from a Sogen
checkout that may be in use (nothing is written to it):

```bat
python scripts\sogen_snapshot.py --git %SOGEN% --out %SNAP%
powershell -File scripts\sogen_build.ps1 -Snapshot %SNAP% -Build %SOGEN_BUILD% [-FetchedDeps DIR]
```

`sogen_snapshot.py` writes the commit in `msbuild/sogen.pin` (or
`--commit`) with every submodule at its recorded commit, from the
checkout's own repositories. `sogen_build.ps1` sets up the MSVC
environment, configures and builds Sogen with the options below, and links
the backend with `-t:Rebuild`. `-FetchedDeps` names a folder of CMake
FetchContent sources from an earlier build's `_deps`, so the configure
downloads nothing. Keep both folders out of `%TEMP%`: its cleanups have
emptied a snapshot and its build before.

## 1. Build Sogen's reader and view

From a Visual Studio x64 developer prompt, against a Sogen checkout on
`ttd/next` (`%SOGEN%`) and a build directory of your choosing
(`%SOGEN_BUILD%`):

Use `ttd/next` at `86158936` or later. Before `ada569b0`, reading a page of
memory walked every recorded access to it -- tens to hundreds of
milliseconds on a hot code page -- and IDA reads whole modules after their
symbols load; since, a page comes from the checkpoint and the writes since,
in tens of microseconds. `86158936` walks those writes backward, so a busy
heap page is quick too, keeps four decoded checkpoints, and reads memory
committed but never written as zero rather than unknown. The backend reports ITTD_CAP_CHEAP_READS only for recordings
with checkpoint memory, so an older recording still opens, more slowly.

To update an existing build after pulling Sogen, reconfigure with
`-DFETCHCONTENT_FULLY_DISCONNECTED=ON` -- otherwise CMake tries to update the
dependencies it fetched, which can fail on long paths -- and build the same
target again.

```bat
cmake -S %SOGEN% -B %SOGEN_BUILD% -G Ninja -DCMAKE_BUILD_TYPE=RelWithDebInfo ^
      -DSOGEN_BUILD_STATIC=ON -DSOGEN_BUILD_TOOLS=OFF -DSOGEN_ENABLE_PYTHON_BINDINGS=OFF ^
      -DSOGEN_ENABLE_RUST_CODE=OFF -DSOGEN_DISABLE_FEX=ON -DSOGEN_ENABLE_SDL3=OFF ^
      -DSOGEN_ENABLE_LTO=OFF -DSOGEN_ENABLE_SCCACHE=OFF
cmake --build %SOGEN_BUILD% --target windows-ttd windows-ttd-view
```

That builds about 260 objects into 22 static libraries under
`%SOGEN_BUILD%\artifacts`: the reader and view, plus the replay and recorder
(`windows-ttd`), the Windows emulator and what it links (mbedTLS, the
disassembler, the process manager). No SDL, FEX or Rust. The backend imports
nothing beyond the CRT, Winsock, crypt32 and bcrypt -- in particular not the
Windows Hypervisor Platform -- and is about 15 MB.

Until 2026-10-13 the backend needed only `windows-ttd-view`; a build of just
that target no longer links. After updating Sogen, rebuilding only
`windows-ttd-view` does link, against the old `windows-ttd.lib` and
`windows-emulator.lib`, and the result reads every register as zero: always
build `windows-ttd`.

Since 2026-10-14 the backend needs `ttd/next` at `9fa4e1a3` or later, for
`cpu_views_at` (registers at many positions, each register snapshot interval
replayed once for all of them) and `cpu_view::read_register`.

Since 2026-11-09 it is built from TTD-Club/sogen `main` at `253c9488`
(`msbuild/sogen.pin`), and needs it or later:

- **Use a fresh build directory.** Unicorn is now built for x86 and AArch64
  (`UNICORN_ARCH "x86;aarch64"`, a cache value): an older build directory
  keeps `x86`, and the backend then fails to link `uc_init_aarch64`. The
  backend links `aarch64-softmmu.lib` and `iphlpapi.lib` as well.
- `windows_emulator::emu()` is the architecture-neutral `guest_machine`
  now; the backend reaches registers through `x64_emu()`.
- The trace format is version 9. Version 8 recordings (Sogen before
  2026-11-07) still open and answer every query, but cannot be forked: their
  checkpoints hold the old emulator state, and the replay stops with
  "Reading from serialized buffer mismatches written data!".
- `emulator_settings::disable_logging` is no longer read; the backend
  silences the logger itself (and forwards it when asked, `ittd_fork_settings::log`).
- Pass `-DSOGEN_ENABLE_SCCACHE=OFF` to build without sccache even where it
  is installed.

Since 2026-11-11 the pin is `f848464d` (`ttd/next`; `main` is still at
`253c9488`). Nothing in the build changes; what does:

- `emulator_settings::relative_time_start`: where a relative-time run's
  system time starts. `record_program` sets it from
  `ittd_record_request::start_time`. The emulator's saved state carries it,
  so replays and forks start at the recording's own date and need nothing
  set. A program sees the start plus Sogen's simulated uptime (about 44
  minutes), not the start itself.
- That saved state grew without a trace format change: v9 recordings made
  before `f848464d` still open and answer every query, but **do not fork**
  ("Reading from serialized buffer mismatches written data!").
- A message to a port Sogen does not emulate is reported once per
  connection through `on_generic_access` ("Rejecting message to unknown
  port"). The backend passes that one, and "Opening unsupported device", to
  the emulator log (`sogen_log`), and none of the other generic accesses.
- A checkpoint holding a file open in a folder deleted later now restores
  (the folders are recreated too).
- `create-root.bat` copies each collected DLL's `SystemResources\<dll>.mun`.
  WinINet's start-up fails without `wininet.dll.mun`, so an emulation root
  made before this needs it copied in, or the root made again.

Since 2026-11-12 the pin is `154088cc` (`ttd/next`, also `main`). The build
options and libraries are the same; Unicorn comes from TTD-Club's fork
(`ttd` branch, for `UC_CTL_HOOK_NO_SYNC`), so make a fresh snapshot. What
changes:

- **The network is recorded.** A recording keeps every answer the host
  network gave (`network_inputs`), and a replay takes the answers from it
  instead of asking the host, so scans and the probe's replays of a
  live-network recording need no network and see the same traffic. Older
  recordings replay with the backend's offline network, as before.
- That replay stops at the first question the log has no answer for. A fork
  asks new ones as soon as its run differs, so `fork_open` puts the network
  back on (`network_tap::go_live`) after the seek: offline, or the real one
  with `ITTD_NET_LIVE`. Sockets open at the fork position were the
  recording's, and answer as a connection the host reset.
- A pending request on a host socket waits for the host, for up to 10 s of
  real time, without guest time passing (`socket_factory::wait_for_sockets`);
  the backend's switchable factory passes that on.
- The relative clock runs at 100 MHz instead of 1 kHz, so a guest timeout
  lasts about as long as in real time. WinINet's connect and receive
  timeouts no longer expire before any real work is done.
- Trace format version 10: checkpoints after the first hold only the pages
  changed since their base. Versions 7 to 9 still open; recordings made
  before `154088cc` do not fork on it (the saved state gained the network
  input position).
- `keep_kernel_lock_between_instructions`, which the backend turns on: one
  vCPU keeps the kernel lock between instructions instead of taking it for
  each. Nothing the backend runs inside a hook waits for another thread.
- The WinINet fixes from round 9 (the Schannel names, the ALPC reply view,
  a reproducible TLS handshake that checkpoints can hold).

Since 2026-11-13 the pin is `0908dc17` (`ttd/next`, also `main`), for
`fe87f8d9`: Unicorn gave a RAM block mapped after a bigger one the offset of
the bigger one's first page, so a store into a page the register view had
mapped looked like a change to the running instruction's code, and the view
ran a `rep stos` iteration twice (TTD-Club/sogen#100). Only `deps/unicorn`
changed (TTD-Club/unicorn#2). The trace format and saved state are the
same, so `154088cc` recordings still fork.

Since 2026-12-15 the pin is `0858eb46` (`main`, which merged `ttd/next`
with the 2026-11-28 upstream sync, TTD-Club/sogen#103), for `364b8f26`:
recordings keep each syscall's argument registers and the rax its thread
resumed with (section 22, `syscall_registers`; the format stays 10). The
backend offers them as `query_syscall_registers` (ITTD_CAP_SYSCALL_REGS,
ABI 7), and the syscall decoder, the handle list and the syscall list read
them instead of rebuilding a register state at every syscall: 6 to 8 s on
test-sample's 4,967 syscalls, now under a millisecond. Recordings made
before it open as before, without the capability.

- **The cache values matter.** `backend-sogen.vcxproj` compiles Sogen's headers
  with the defines this configuration produces (`SOGEN_BUILD_STATIC=1`,
  `SOGEN_ENABLE_RUST_CODE=0`, ...). A different configuration needs the same
  change there.
- **Sogen must be the top-level CMake project.** Its build uses
  `CMAKE_SOURCE_DIR` throughout, so it cannot be pulled in with
  `add_subdirectory`; that is why the backend links the built libraries rather
  than building Sogen itself.
- **Do not point this at a checkout someone is working in.** Building writes
  nothing into the source tree, but a tree in the middle of an edit may not
  build. A clean checkout of a commit (`git archive`, plus the `deps`
  submodules) is what this was tested with.

## 2. Build the backend and the probe

`-t:Rebuild` because MSBuild does not notice when Sogen's libraries change --
neither by name nor by full path -- and would keep a backend linked against
the old reader.

```bat
msbuild msbuild\backend-sogen.vcxproj -t:Rebuild -p:Configuration=Release -p:Platform=x64 ^
        -p:SogenRoot=%SOGEN% -p:SogenBuild=%SOGEN_BUILD%
msbuild ida-ttd.slnx -p:Configuration=Release -p:Platform=x64 -m:1
```

The backend lands in `build\Release\backends\ida-ttd-sogen.dll`. The plugin
package ships one (`package.py`, after `sogen_dist.py`). To try a build of
your own instead, put it in `ida-ttd\backends\` under the IDA user directory
(**TTD > Backends > Install the Sogen backend...** puts it there), which is
searched first and wins over the packaged one; not in the plugin's
`plugins\ida-ttd\`, which HCLI replaces on upgrade.

## 3. Probe a trace

```bat
build\Release\ittd-probe.exe build\Release\backends\ida-ttd-sogen.dll trace.sogttd [EXPORT]
```

`ittd-probe` loads any backend through the ABI and prints what it reports. It
also checks the promises the ABI makes about positions, because getting those
wrong is silent in the UI:

- **Accesses:** at an access's position, RIP is the instruction that did it.
- **Calls:** at `pos` RIP is the call site, at `entry_pos` the target, and at
  `ret_pos` it is just past the site.
- **Steps and runs:** a step moves one position, and running backward to an
  address lands on its last execution.
- **Batch registers:** `regs_at`, given positions in reverse order, agrees with
  the cursor.

- **Syscalls:** in position order and named, and RIP at a sampled syscall's
  position is a `syscall` instruction.
- **Self-modifying code:** RIP at a hit's write position is the writer, and at
  its first-run position the written instruction.

With `ITTD_PROBE_FORK_REGISTRY` naming a folder of registry hives, it also
replays: a fork in the middle of the recording with a changed register,
recorded into `ITTD_PROBE_FORK_OUT` (default `fork.sogttd`) and opened again
(it starts at the fork's position, with the parent's RIP and the changed
register), a second fork with the recording settings (writes and executes
only, a shorter checkpoint interval, the log callback; `ITTD_PROBE_NET=1`
opens the network past the position, `ITTD_PROBE_FORK_AT` and
`ITTD_PROBE_FORK_MAX` move it and set its length), and the string and buffer
scans (a sampled string is in memory at or just after its position: the scan
gives the step after the completing write, as Sogen's scanner does, and a
string that lived one step is gone a step later). It also checks that a
recording made against the host is not replayed without
`ITTD_FORK_ALLOW_HOST`. The reference traces were all recorded against the
host, so these runs re-run their file operations on the machine running the
probe.

`ITTD_PROBE_RECORD=<exe>` first records that program from its start into the
TRACE path (`record_program`, against the host with the hives in
`ITTD_PROBE_FORK_REGISTRY`, or in `ITTD_PROBE_RECORD_ROOT`;
`ITTD_PROBE_RECORD_ARGS`, `ITTD_PROBE_RECORD_MAX`, `ITTD_PROBE_NET`,
`ITTD_PROBE_LOG=1` to print the emulator's log), then probes the result.
`ITTD_PROBE_PEEK=ADDR,POS` lists what touched 32 bytes at ADDR in the 200
steps before POS and shows them around it.

It exits 0 when every check passes. It is written in C, which also keeps the
ABI header honest about being C.

## 4. Registry hives for replay

Forks and the replay scans run the program again in Sogen's emulator, which
reads the registry the recording ran against: `HARDWARE`, `NTUSER.DAT`,
`SOFTWARE` and `SYSTEM`, and `SAM` and `SECURITY` when they were there
(Sogen's `grab-registry.bat` captures them; an emulation root's `registry`
folder has them).

**Recordings that carry their hives** (Sogen since `8a9fb161`, 2026-10-21)
hold the parts of the hive files the run read, and replay with no hive files
at all (`replay_env` reports `registry_carried`). The backend still loads the
recording's own hive files when they are found, so a fork that reads further
than the recording did can go on; without them, such a fork fails saying it
needs them.

**Older recordings** need the very files the recorder was given: the
manifest holds a fingerprint of them (`registry`), and a new capture of the
same machine gives other bytes. The backend checks a folder against it
(`check_registry`, Sogen's `registry_fingerprint`) and refuses other hives
unless `ITTD_FORK_ANY_REGISTRY` is given.

Where the hives are looked for depends on how the recording was made:

- **In an emulation root:** Sogen loads `<root>\registry` and ignores any
  other folder, so the plugin asks for the root itself when it is elsewhere on
  this machine (`ittd_fork_settings::emulation_root`; `root=DIR` in scripts).
- **Against the host:** the plugin looks, in order, in the folder last chosen,
  a `registry` folder beside the recording, and `ida-ttd\registry\` under the
  IDA user directory, and uses the first that holds the recording's own hives
  (`an.registry` lists them). Given no folder (`ittd-probe` without
  `ITTD_PROBE_FORK_REGISTRY`), the backend looks in a `registry` folder next
  to `ida-ttd-sogen.dll`.

A recording made against the host also replays only on a Windows build like
the one it ran on: what the program loads or reads after the first checkpoint
(further DLLs, NLS files, fonts) comes from this machine. The manifest's
`system_dlls` (ntdll, kernel32, kernelbase) stands in for that; `replay_env`
says when it differs, and the Registry hives dialog says so. Record in an
emulation root when a recording has to travel.

`SAM` and `SECURITY`, with `SYSTEM`, hold the recording machine's local
password hashes. Sogen no longer requires them, and a recording that carries
its hives holds only their 340-byte headers unless the program opened them;
delete them from a root you mean to share.

## Results

Run on 2026-12-15 against `0858eb46`, Release, on both samples recorded
that day with `record_program` (host mode, offline, the emu-root hives): 0
checks failed. Recorded syscall registers agree with `regs_at` at every
syscall, and the resume result with rax one step on at every sampled one.

| Check | ttd-step-sample (5.9M) | test-sample (30.3M) |
| --- | --- | --- |
| syscalls | 558 | 4,967 |
| `regs_at` at every syscall / the recorded registers | 0.66 s / 0.0 ms | 6.3 to 8.2 s / 0.0 ms |
| `query_syscalls` | 9 ms, now 0.0 ms | 249 ms, now 0.2 ms |
| self-modifying code | 11 hits, 0.4 s | 1 hit, 2.2 s |
| fork in the middle, open | 512 ms | 502 ms |
| strings (8+ characters) | 28,076, 1.6 s | 119,504, 8.3 s |
| buffers | 508 | 877 |

In IDA (`an.decode`, the test machine, warm): decoding test-sample's
syscalls takes 21.4 s, of which 0.00 s on registers, where `regs_at` at
the same syscalls takes 4.0 to 6.7 s there (10.8 s cold). A recording
without the section decodes as before (`t_regs` 4.2 s on the 2026-11-15
test-sample) and gives the same rows.

With `visit_positions` (1694bc2, 2026-12-16) the decoder reads memory in
one pass instead of six (5 rounds of arguments, 3 of results, 6 fetches):
test-sample decodes in 3.0 s warm, against 13.5 s the same day with
rounds, with every row the same. The 2026-11-15 test-sample, which has no
recorded registers, takes 10.9 s (7.2 s of it registers, cold) and gives
the old build's rows.

Run on 2026-11-12 against `154088cc`, and again 2026-11-13 against `0908dc17` (same results), Release, on the `ttd-traces`
recordings made that day with Sogen's analyzer (host mode, test-sample with
the network live and `--root-mode rw`): 0 checks failed. The 2026-11-11
recordings fail only their forks, as expected.

| Check | ttd-step-sample (5.9M) | test-sample (31.4M) |
| --- | --- | --- |
| syscalls | 571, all named | 5,437, all named |
| self-modifying code | 11 hits, 0.7 s | 1 hit, 3.4 s |
| fork in the middle, open | 353 ms | 409 ms |
| strings (8+ characters) | 27,840, 1.5 s | 122,592, 8.8 s |
| buffers | 509 | 908 |
| checkpoint intervals verified | 11 of 11 | 62 of 62 |

**Network.** A program that resolves `example.com` and connects was
recorded with `record_program` and the network on. The lookup and the
connect succeed, and the probe's replays of it (scans included) ran with no
network. Forked from position 1,000 to the end with the network on, the
fork resolves and connects again. Forked offline, it gets 11001 (host not
found) and runs to the end. An offline recording forked with the network on
resolves and connects.

**Register views.** At `154088cc`, test-sample recorded with
`record_program` (offline, default root mode) failed one probe check:
`regs_at` had no registers at 16,481,686, where Sogen's register view ran a
`rep stos` iteration twice (TTD-Club/sogen#100). At `0908dc17` that
recording, Sogen's own recording of it and a fresh one all pass, and the
table's numbers are unchanged.

Run on 2026-11-11 against `f848464d`, Release, on the `ttd-traces`
recordings made that day with Sogen's analyzer (host mode, test-sample with
the network live) and on a program recorded with `record_program`: 0 checks
failed. The 2026-11-09 recordings fail only their forks, as expected.

| Check | ttd-step-sample (5.9M) | test-sample (31.5M) |
| --- | --- | --- |
| syscalls | 577, all named | 5,493, all named |
| self-modifying code | 11 hits, 0.6 s | 1 hit, 3.2 s |
| fork in the middle, open | 360 ms | 464 ms |
| strings (8+ characters) | 27,804, 1.6 s | 122,571, 9.0 s |
| buffers | 515 | 936 |
| checkpoint intervals verified | 11 of 11 | 61 of 63 |

test-sample's two failing intervals are around 20,000,000. Before it, a
replay cannot map a file the program has just created (forks from
19,975,579 to 20,000,000 fail). After it, the state at 20,500,000 differs
slightly, and forks still work. The 2026-11-09 recording gave 35
self-modifying hits: Windows updated the system DLLs in between, and a host
recording runs on this machine's DLLs.

**Start time.** A program printing `GetSystemTime` and `QueryInterruptTime`
around `Sleep(60000)`, recorded with `start_time` at the current time, saw
2026-11-11 18:44:58 and then 18:46:10. Without it, it saw 1970-01-01 00:43:53
and 00:45:05. The interrupt time moved 72 s in both.

Run on 2026-11-09 against TTD-Club/sogen `253c9488`, Release, on recordings
made with the backend's own `record_program` (`ITTD_PROBE_RECORD`, offline,
against the host, hives from the emulation root's `registry`). All checks
pass; the 2026-10-21 v8 recording gives the same strings, buffers and
self-modifying code as before, byte for byte, and only its fork fails.

| Check | ttd-step-sample (6.0M) | test-sample (30.8M, offline) |
| --- | --- | --- |
| record from the start | 1.6 s | 9.3 s |
| syscalls | 578, all named | 5,156, all named |
| self-modifying code | 11 hits, 0.6 s | 1 hit, 3.3 s |
| fork in the middle, open | 380 ms | 551 ms |
| strings (8+ characters) | 28,076, 1.6 s | 122,137, 9.1 s |
| buffers | 520 | 926 |

test-sample's reference recording was made with `--network live --root-mode
rw`; offline it takes other paths (fewer syscalls, one self-modifying hit).

**Network access.** A program that resolves `example.com` and connects:
recorded offline, the lookup fails (11001); a fork of that recording from
near its start with `ITTD_NET_LIVE` resolves and connects, and so does a new
recording with it. The replay to the fork's position stays offline.

Run on 2026-10-13 against Sogen `ttd/next` at `86158936`, Release, with the
backend linking `windows-ttd`:

| Check | ttd-step-sample (5.9M) | test-sample (33M) |
| --- | --- | --- |
| syscalls | 572, all named | 5,698, all named |
| self-modifying code | 4 hits, 0.5 s | 8 hits, 3.5 s |
| fork in the middle, open | 214 ms | 216 ms |
| record 20,000 instructions | 0.3 s | 0.6 s |
| strings (8+ characters) | 28,257, 3.5 s | 135,029, 21 s |
| buffers | 500, 1.4 s | 978, 8.4 s |

Earlier results:

Run on 2026-10-12 against Sogen `ttd/next` at `f2461773`, Release.

**`view.sogttd`** (test-sample, 31.4M positions, recorded 2026-10-09):

| Check | Result |
| --- | --- |
| open | 21 ms |
| registers at a position (`cpu_view`) | 21 ms cold |
| 16 bytes at RIP (`memory_at`) | 0.3 ms, all known |
| `calls_to(ntdll!RtlAllocateHeap)` | 3,383 calls, 2,765 with a return, 4.8 s |
| `regs_at`, 200 entry positions | 4.9 ms each |
| indirect branches in test-sample.exe | 329 edges, 2.7 s |
| exceptions | 5, 1.1 s |
| step over a call (forward) | 0.2 ms, lands on the paired return |
| position checks | all pass |

**`regions.sogttd`** (test-sample, 33.7M positions, recorded 2026-10-12 with
the thread stacks and memory map sections): all checks pass.

| Check | Result |
| --- | --- |
| memory map | 1,621 entries (33 at the start), 0.1 ms; 3 mapped files; 1 RWX private allocation, attributed to its syscall |
| `calls_to(ntdll!RtlAllocateHeap)` | 4,100 calls, 3,462 with a return, 2.3 s |
| `regs_at`, 200 entry positions | 2.5 ms each |
| indirect branches in test-sample.exe | 766 edges, 0.5 s |
| the stack page above RSP mid-trace | 4,096 of 4,096 bytes known |

A smaller recording of `ttd-step-sample` (`cli.sogttd`, 5.9M positions)
passes as well: 436 map entries, 2 RWX allocations.

**`bench.sogttd`** (recorded 2026-10-08, before register snapshots): queries
work, but every register read fails, because `cpu_view` needs snapshots. A trace
that old can be searched but not debugged. The backend reports the reason
through `last_error`, and the core should say so rather than show empty
registers.

## What it does not do yet

Stepping is complete: step over and step out in both directions walk the
thread's instructions back to the call that entered a frame, and pair it
with its `ret` through `calls_to`.

| | Why |
| --- | --- |
| `module_functions` | Sogen records no `.pdata`; the core reads it from the file on disk |
| `prepare` | Nothing to prepare: a seek is a `cpu_view`, with no keyframes |
