# ida-ttd

An IDA Pro 9.5 plugin (C++, Windows x64) that turns a time-travel recording into
an IDA debugger session: step forwards and backwards, jump to any position, and
run whole-recording queries (calls, coverage, memory accesses, syscalls, memory
map, self-modifying code, strings, buffers, forks). Two kinds of recording:

- **Microsoft TTD** (`.run`), read through the TTD Replay SDK
  (NuGet `Microsoft.TimeTravelDebugging.Apis`, version pinned in
  `msbuild/Directory.Build.props`).
- **Sogen** (`.sogttd`), read through Sogen's trace reader
  (github.com/momo5502/sogen, `src/windows-ttd`). Sogen can also *replay* a
  recording in its emulator, which is what forking uses.

IDA 9.5 only: 9.5 raised the debugger interface version (IDD 32), so a build
against one version's SDK does not load in the other.

README.md is the user-facing description, and the page plugins.hex-rays.com
shows (the package carries it). Hex-Rays asks for an overview, installation
and usage, and credits; keep those sections, and keep it in step with
features. `docs/` holds design notes: `docs/scripting.md` (the `ida_ttd`
Python module, then the `ttd("...")` commands it wraps; one page since
docs/python.md was merged into it) and `docs/licensing.md` (what each binary
contains and the terms it ships under) are current, while
`modular-backends.md` is historical and may be out of date.

Local notes stay out of git: `docs/sogen-ttd-requests*.md` (requests to the
Sogen side and its answers; ignored, and removed from the history on
2026-11-16), `docs/code-review*.md`, `docs/how-the-analyses-work.md`,
`TODO.txt`. Never add them.

**Local setup** (where things live on this machine and on the test machine,
reference material, test recordings) is in `CLAUDE.local.md`, which is
git-ignored. Read it if it exists; keep machine-specific paths out of this file.

## Architecture

```
IDA  <->  plugin (ida-ttd.dll)  <->  ITraceBackend  <->  backend DLL (C ABI)
                                      core/backend.h       src/abi/ida_ttd_backend.h
```

- **`src/abi/ida_ttd_backend.h`**: the versioned C interface every backend DLL
  exports (`ittd_*` types, count-then-fill queries, `ITTD_CAP_*` capability
  bits). Backends are found in `$IDAUSR\ida-ttd\backends\` (user-installed),
  then `plugins\ida-ttd-backends\` and `plugins\ida-ttd\ida-ttd-backends\`
  (`load_backend_modules`).
- **`src/core/`**: `ITraceBackend` / `ITraceCursor` (`backend.h`), the
  backend-neutral `Position` (`position.h`; shown as `HI:LO` hex), `BackendModule`
  (adapts a DLL to `ITraceBackend`) and `abi_export` (the reverse: wraps a C++
  `ITraceBackend` as the C ABI, used by the MS backend).
- **`src/backend-msttd/`**: the only code that sees the TTD Replay SDK. It does
  not link `ida.lib` (`msttd_ida_shim.cpp` supplies the few kernel functions
  `qstring` needs), so `ittd-probe` can run it outside IDA. Whole-recording
  queries are replays with engine callbacks/watchpoints (`msttd_sweep`).
  Syscalls come from `KernelCall` gaps (`msttd_syscalls`); the memory map is built
  from those syscalls (`msttd_memmap`); strings, buffers and self-modifying code
  come from two write-watchpoint replays (`msttd_scans`).
- **`src/backend-sogen/`**: implements the C ABI directly against Sogen's
  reader and emulator, split by what each part does (`sogen_state.h`, the
  shared types; `sogen_session`, `sogen_memory`, `sogen_nav`, `sogen_queries`,
  `sogen_emulator`, `sogen_fork`, `sogen_scans`; `sogen_backend.cpp`, the
  table and the export). Not in the solution (see Building).
- **`src/common/`**: shared helpers. `write_scans.h` is header-only and
  standard-library-only on purpose: the string and buffer scanners, shared by
  both backends (the Sogen backend builds without the rest of the plugin).
  They implement `docs/scan-rules.md`, Sogen's rules written down as
  behavior, and were written from that document, not ported: Sogen is
  GPL-2.0-only and the rest of ida-ttd is `Apache-2.0 OR GPL-2.0-only`
  (dual, so the plugin can ship with the GPL backend; `docs/licensing.md`).
  Never copy code from Sogen into anything outside `src/backend-sogen/`;
  change a rule in the document, then the code. `src/backend-sogen/` is
  GPL-2.0-only (an SPDX header on every file), so code shared with the Sogen backend must not
  pull in more of the plugin. The package ships `ida-ttd-sogen.dll` with
  its licenses folder (`scripts/sogen_dist.py`), and its source goes on
  the release; the Sogen commit it is built from is `msbuild/sogen.pin`.
- **`src/common/apimeta/`** + **`data/*.bin`**: the Win32/phnt API metadata
  indexes and their loader, ported from ttd-capa-cpp (same author, Apache-2.0;
  keep them close to the original). `debugger/apidecode` decodes a call's
  arguments from them; the build copies `data/` to `ida-ttd-data/` beside the
  plugin, which is where the plugin looks.
- **`src/debugger/`**: the IDA debugger over one backend. `TraceManager` owns
  the session (cursor, pending movement requests, event queue to IDA);
  `ModuleRegistry` (modules, exports, PDBs, function bounds), `MemoryReader`
  (recording first, then the on-disk image, then placeholder zeros),
  `SegmentLayout` (what `ev_get_memory_info` reports).
- **`src/analysis/`**: whole-recording analyses, each a backend query run behind
  a cancellable wait box (`query_runner`), writing results to the database
  where relevant (netnode stores; `trace_store` stamps which recording they came
  from).
- **`src/ui/`**: choosers (one per listing), action handlers (`ui.h` declares
  them and the `actions::` ids), pseudocode painting (`decompiler.cpp`), SVG
  icons (`icons.hh`, Material Symbols / codicons). The graph window, the
  memory heatmap and the call tree are PySide6 windows in
  `scripts/ida_ttd_graph.py`, `ida_ttd_heatmap.py` and `ida_ttd_calltree.py`,
  run through IDAPython (`run_python_window` in `graph_view.h`, which
  reloads a module whose file changed).
- **`src/plugin/`**: the `plugmod_t`, split by what it does: `plugin.cpp`
  (construction and teardown), `plugin_actions.cpp` (the action table,
  `build_action_table`: label, handler, shortcut, tooltip, icon, menu group,
  submenu: adding a command is a handler + one row; the toolbar),
  `plugin_menu.cpp` (the TTD menu), `plugin_session.cpp` (starting and
  switching sessions), `plugin_events.cpp` (IDA's notifications, context
  menus in `ui_finish_populating_widget_popup`) and `plugin_stopviews.cpp`
  (the after-stop work, `do_after_stop`, run from a timer after IDA's own
  stop handling). `script_api.cpp` is the `ttd("cmd args")` IDC function and
  its dispatch; the commands live in `script_session`, `script_analysis`,
  `script_ui`, `script_fork` and `script_drv` (each file's own table of
  rows), on `script_args.h` and `script_json.h`. IDAPython is called through
  `common/python_eval.h`.
- **`scripts/ida_ttd.py`**: the Python API (`Session`, `Recording`, `call`).
  The build copies it to `ida-ttd-python/` beside the plugin, and the plugin
  puts that folder on IDAPython's `sys.path` when it loads. Listings come
  back as `Rows` (a list with the command's `count` as `total`, and
  `cancelled`/`truncated`): a command that lists things should send those.
- **Settings**: declared in `ida-plugin.json` (`settings`, every one with a
  default and `"prompt": false`, so HCLI asks nothing at install; keep it
  that way), read through the `ida-settings` package by
  `scripts/ida_ttd_settings.py` and handed to C++ once per plugin load
  (`plugin/settings.h`, whose defaults must match the JSON). Without
  `ida-settings` the defaults apply. TTD > Settings... opens the IDA
  Settings Editor.
- **`scripts/ida_ttd_reference.py`**: publishes `docs/scripting.md` to the
  IDA MCP's `reference` tool (ida-nexus 0.15.0's `register_reference`), one
  guide per task; the build copies the page beside it. Called when the plugin
  loads and unloads. Every heading of the page is in `GUIDES` or `OMITTED`:
  add or rename one there too, or `scripts/package.py` fails. Keep generic
  words ("memory", "strings") out of titles and keywords: the guides are
  searched in every database, and would outrank IDA's own API.
- **`scripts/ida_ttd_qt.py`**: the few Qt changes the SDK has no call for
  (a toolbar button's width, a submenu's icon, whether the theme is dark),
  called from C++ through IDAPython. Put such code here, not in C strings.
- **`scripts/ida_ttd_runtime.py`**: TTD > Backends > Install the TTD runtime
  (WinDbg), and Install the Sogen backend (from a file the user picks, into
  `$IDAUSR\ida-ttd\backends\`). The TTD menu is rebuilt whole
  (`Plugin::rebuild_ttd_menu`) whenever its contents change: session items,
  then the replay-start items, then Backends, which every database has. Copies `amd64\ttd` out of an installed WinDbg, or shows WinDbg's
  license and downloads its x64 package from Microsoft (HTTP range reads of
  the bundle), into `$IDAUSR\ida-ttd\windbg\`, where the MS
  backend looks. Copied beside `ida_ttd.py`. Everything below
  `install_runtime()` runs without IDA, for testing.
- **`src/loader/`**: `ttd-loader.dll`, so File > Open accepts a recording.
- **`src/setup/`**: `ida-ttd-loader-setup.dll`, a `PLUGIN_FIX` component of the
  HCLI package that copies the bundled `ttd-loader.dll` into
  `$IDAUSR\loaders\` as IDA starts (HCLI installs only into
  `plugins\ida-ttd\`, and IDA finds loaders only in `loaders\`). It stays
  loaded in the GUI to show TTD > Backends while no database is open (the
  main plugin, and its menu, load only with a database).
- **`scripts/package.py`**: builds `dist\ida-ttd.zip`, the HCLI package (an
  `ida-ttd/` suite folder, with the setup component and its generated
  `ida-plugin.json`). The release workflow runs it, then `hcli plugin lint`.
- **`src/tools/ittd_probe.c`**: drives any backend DLL through the ABI outside
  IDA and checks its promises.

`src/` is the include root: includes always name the folder
(`#include "debugger/trace_manager.h"`).

## Building

Visual Studio 2022+ with the C++ desktop workload; the TTD Replay SDK is
restored with `nuget install msbuild\packages.config -OutputDirectory packages`.

```
msbuild msbuild\ida-ttd.vcxproj      -p:Configuration=Release -p:Platform=x64
msbuild msbuild\backend-msttd.vcxproj -p:Configuration=Release -p:Platform=x64
msbuild msbuild\ittd-probe.vcxproj   -p:Configuration=Release -p:Platform=x64
msbuild msbuild\ttd-loader.vcxproj   -p:Configuration=Release -p:Platform=x64
msbuild msbuild\ida-ttd-loader-setup.vcxproj -p:Configuration=Release -p:Platform=x64
python scripts\package.py
```

Output goes to `build\Release\` (backends in `build\Release\backends\`). New
source files: add them to the `.vcxproj` (CRLF files), then run
`python msbuild/gen_filters.py`.

The **Sogen backend** needs a Sogen source tree and a CMake build of it
(`docs/building-the-sogen-backend.md`). Build it with `-t:Rebuild`: MSBuild does
not relink when Sogen's libraries change. Don't build in a Sogen checkout someone
is working in: `scripts/sogen_snapshot.py` makes a snapshot of the pinned
commit from it (read-only), and `scripts/sogen_build.ps1` builds Sogen there
and the backend against it (`-p:SogenRoot=<snapshot> -p:SogenBuild=<build>`).
Keep snapshots and builds out of `%TEMP%`, which gets cleaned.

**Releasing.** Pushing a tag `vX.Y.Z` runs `.github/workflows/release.yml`:
it checks the tag against `ida-plugin.json`'s `version` (bump that first),
builds everything including the Sogen backend at `msbuild/sogen.pin`, runs
`hcli plugin lint` on the zip and attaches `ida-ttd.zip`, `ttd-loader.dll`
and `ida-ttd-sogen-source.tar.gz` to the release. Hex-Rays' plugin repository
indexes public GitHub repositories' releases daily; there is no submission.
The `v1.0.0` tag push started no run (GitHub recorded no event for it; no
cause found), so check `gh run list --workflow release.yml` after pushing
a tag, and if nothing started, run it on the tag by hand:
`gh workflow run release.yml --ref vX.Y.Z` (the tag-only steps see the tag
either way). Both workflows build Sogen through `scripts/sogen_build.ps1`,
and its libraries are cached per pin and script, a cache shared with
`sogen-backend.yml` (below). GitHub drops a cache unused for 7 days, so a
release after a quiet week rebuilds them (about 8 minutes; the whole run
about 20). `hcli plugin lint` warns "not declared as a component" on every
suite; that one is expected.

**CI.** `build.yml` builds the solution (Debug and Release) when what it
reads changes. `sogen-backend.yml` builds Sogen and the Sogen backend, and
runs only for changes to the backend's own inputs (`src/backend-sogen/`, the
ABI header, the three shared `src/common/` headers it compiles, its
`.vcxproj`, the pin, `sogen_build.ps1`): keep that list in step when the
backend starts reading another file. Anything else can be checked with
`gh workflow run sogen-backend.yml`.

## Testing

1. **Backend changes: `ittd-probe`, locally, no IDA.**
   `build\Release\ittd-probe.exe build\Release\backends\ida-ttd-msttd.dll <trace.run>`
   (or `ida-ttd-sogen.dll` with a `.sogttd`). The probe ends with
   "N check(s) failed".
   Environment switches: `ITTD_PROBE_FORK_REGISTRY=<hives dir>` enables the scan
   and fork sections; `ITTD_PROBE_SCAN_DUMP=<prefix>` writes every recovered
   string/buffer to TSV for diffing before/after a change;
   `ITTD_PROBE_MAP_DUMP=1` dumps the memory map; `ITTD_PROBE_FIND=<text>` searches
   recovered strings (and says how much of each is in memory at its position);
   `ITTD_PROBE_FRAMES=HI:LO` walks the real call frames back from a position
   (what step-out-backward finds) and stops;
   `ITTD_PROBE_BYTES=<hex, ?? for any byte>` runs a byte search, checks that
   sampled hits are in memory where they were first seen, and stops
   (`ITTD_PROBE_BYTES_CHECKS`, `_FLAGS`, `_ALL=1` to print every hit).
2. **Plugin/UI changes: in IDA through the `ida` MCP**, which may run on a
   different machine than the source. The user installs builds by hand:
   tell them which DLLs changed with their sha256, then verify the installed
   hashes from inside IDA before testing. Drive the plugin with
   `idc.eval_idc('ttd("cmd")')` (JSON back; `ttd("help")` lists commands);
   `scripts/selftest.py` is the end-to-end suite (`run()`: 28 checks on
   either kind of recording; `run_sogen()`: the Sogen-only ones). Release
   the MCP lease (`close_database`) when done, or the DLLs stay locked.
   - The automatic passes after a stop (coverage, conditional moves,
     indirect calls) run from UI timers, which a headless worker never
     fires (idalib or, since ida-nexus 0.14.3, `idat`, where the plugin
     loads and `import ida_ttd` works with no setup): test them on a GUI
     database, returning from `execute_python` between the movement and
     the check. The replay on open is started from a timer too, so a
     headless database has no session until `ttd("start")`.
   - `ida_hexrays.decompile()` can hand back a decompilation cached before
     the database changed; check pseudocode with `DECOMP_NO_CACHE` (after
     `clear_cached_cfuncs()`) or in an open view.

There is no unit-test suite; correctness is checked against known recordings
(e.g. the sample program stores 0x2222222222222222 over 0x1111111111111111) and
by comparing MS and Sogen recordings of the same program.

## Pitfalls

- **HCLI replaces `plugins\ida-ttd\` on every upgrade.** Nothing the user adds
  (the TTD runtime DLLs, a Sogen backend, its `registry\` folder) may be
  expected to live there. They go in `$IDAUSR\ida-ttd\` (`windbg\`,
  `backends\`, `registry\`; `user_data_dir()` in `core/backend_module.h`),
  outside `plugins\` since none of them is a plugin. The old
  `plugins\ida-ttd-backends\` is still searched.
  `hcli plugin lint` exits 0 even on errors; read its output.
- **Never ship or fetch Microsoft's TTD runtime any other way.** Its terms
  forbid redistribution, and the standalone TTD package's terms forbid
  commercial use; WinDbg's do not. So it comes from WinDbg only, on the
  user's machine, after they accept WinDbg's license. A DLL in an installed
  package's folder (`WindowsApps`) cannot be loaded from IDA (access denied),
  only read, so it is copied out.
- **Never poll IDA's windows from a thread inside the IDA process** (e.g. an
  `EnumWindows` loop on a Python thread): it deadlocked the user's IDA.
- **Never call `ida_dbg.set_debugger_options(0)`** to read the options: it
  replaces them, and there is no getter.
- Debugger segments (the system DLLs of an MS recording) and anything painted on
  them vanish when the session ends; database-backed state must not assume they
  persist.
- Their names do persist: IDA's name list keeps them with no segment
  under them, and the next session finds each listed at its address with
  no name flag. `set_name(..., SN_FORCE)` then reports success and changes
  nothing, and IDA shows the address with no name, not even `sub_`. Name
  addresses through `set_name_forced` (`common/symbols.h`), which tries
  without `SN_FORCE` first and sets a leftover `name_N` again.
- IDA moves its views to the instruction pointer after a stop, so anything that
  positions a view after a travel must run from `do_after_stop`, not inline.
- Wait boxes only appear after a grace period while the UI pumps; long
  synchronous work (e.g. loading a PDB) looks like a hang instead.
- From 9.5, Hex-Rays prints an instruction's repeatable comment in the
  pseudocode itself, wherever its own map of instructions to statements puts
  it. Other decompiler plugins read those comments too: hrtng's automatic
  renaming named a variable after a note. So the indirect-call notes are
  regular comments (repeatable only beside a user's own repeatable comment,
  which a regular one would hide; `set_ttd_note`), and `decompiler.cpp`
  appends a note only where the function's text does not already show it
  (`notes_already_shown`).
- Shell edits: don't pass code containing backslashes (`\n` in C strings,
  Windows paths) through bash heredocs; they get mangled. Use the Edit/Write
  tools or a script file. Working copies are CRLF (`core.autocrlf=true`), and
  `sed -i` in Git Bash writes a file back as LF: check `git ls-files --eol`
  after one.

## Conventions

- **Code style**: IDA SDK style: 4-space indent, `if ( x )` with inner spaces,
  braces on their own lines, `m_` members, `qstring`/`qvector` in plugin code
  and `std::` in backends. Comments explain *why* in full sentences, and are
  dense; match the surrounding file.
- **American English everywhere**: code, comments, identifiers, user-facing
  text, docs, commit messages and the wiki (color, gray, behavior, license,
  analyze, initialize, center, labeled). Third-party text quoted verbatim
  (license texts, Sogen's messages) stays as written.
- **User-facing text** (menus, tooltips, messages, README) is plain and
  specific; the README is kept in step with features.
- **Git**: work directly on `main` (the user prefers few branches). Commit with a
  short imperative subject and a prose body explaining the change. GitHub
  is the `github` remote (`git push github main`); push only when the user
  asks. The history was rewritten on 2026-11-16 (the request documents
  removed), so clones and forks from before then do not share it.
  `TODO.txt` (the user's feature/bug list with a dated Done section) stays
  untracked; update it when finishing an item.
