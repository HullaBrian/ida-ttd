# Scripting ida-ttd

Everything the TTD menu does can be done from a script: move through the
recording, read registers and memory, and run every whole-recording analysis.
It works the same in IDA's console, in a script file, in idat and idalib, and
in an MCP server's Python, which makes it the way to give an AI agent the
recording.

There are two layers. The plugin registers one IDC function,

```
ttd("command arg arg ...")   ->   JSON string
```

and the `ida_ttd` Python module wraps it, with the answers as Python values.
Use the module from Python; the [commands](#the-ttd-commands) underneath are
for what it does not cover and for anything else that can evaluate IDC.

## The Python module

### Setting up

The module is `scripts/ida_ttd.py`, installed as
`plugins\ida-ttd\ida-ttd-python\ida_ttd.py` beside the plugin. When the plugin
loads it puts that folder on IDAPython's `sys.path`, so there is nothing else
to do:

```python
import ida_ttd
```

That holds wherever IDA itself opened the database: the GUI, `idat`, and the
IDA MCP's headless workers, which are `idat` processes once the ida-mcp plugin
is installed (see [From the IDA MCP](#from-the-ida-mcp)). Only an idalib
worker may not load plugins on its own; there, run the file and load it:

```python
import os
exec(open(os.path.expandvars(r"%APPDATA%\Hex-Rays\IDA Pro\plugins\ida-ttd\ida-ttd-python\ida_ttd.py")).read())
ensure_loaded()
```

### Two ways in

- **`Session`** drives the TTD debugger session in this IDA: the same replay
  the toolbar steps through, over the recording this database was opened from.
  Moving it moves IDA's views; the analyses are the TTD menu's, writing what
  they write into the database.
- **`Recording`** opens a recording through its backend with no debugger at
  all: a cursor of its own, nothing shown, nothing written. For reading another
  recording, or working headless.

### Values

- **Numbers** -- addresses, register values, sizes, results -- are ints. The
  fields each answer lists in its `"_hex"` are converted, recursively, so text
  that happens to read `"0x41"` stays text. Two things stay text although they
  often hold a number: the arguments and return values of `calls_to`, and the
  `value` of `origin`, `origin_graph` and `inputs` (`"0x..."` up to 8 bytes,
  plain hex bytes for a longer one, `"?"` where unknown).
- **Memory** is `bytes`. Bytes the recording does not hold read as zero.
- **Positions** stay strings in the recording's own syntax: `"1A:2F"`
  (Sequence:Steps) for Microsoft TTD, a decimal step count for Sogen. Pass them
  back exactly as you got them.
- **Arguments you pass** may be ints: they are sent in hex, the plugin's number
  syntax. Positions are the exception and go as written.
- **Listings** are `ida_ttd.Rows`: lists that also say how many entries there
  were in all and whether the list is complete (`total`, `complete`; see
  [Whole-recording questions](#whole-recording-questions)).
- **Failures** raise `ida_ttd.TtdError` with the plugin's reason.

## A session

```python
import ida_ttd
s = ida_ttd.Session()

s.start()                       # replay this database's recording, wait for the first stop
s.position                      # "11:0"
hex(s.pc)

s.step()                        # one instruction forward
s.step(back=True)               # and back
s.step_over(); s.step_out(back=True)
s.run_to(0x7FF6A0011234)        # forward to an address
s.run(back=True)                # back to the previous breakpoint, or the start
s.goto("3A:46")                 # any position

s.regs()                        # {"rax": 0x..., "rbx": ..., "rip": ..., "efl": ...}
s.reg("rsp")
s.read(s.reg("rsp"), 0x40)      # bytes, as IDA reads them here
s.segments()                    # IDA's segments, debugger ones included
s.stop()                        # end the session
```

Every movement waits for the stop and returns where it stopped. It waits a
minute at most, or the `timeout=` it is given (seconds; `start()` waits two
minutes): an answer with `timed_out` means the replay is still moving. One
`read` takes at most 0x10000 bytes, here and on a `Recording`.

## Whole-recording questions

Each runs the analysis behind the TTD menu entry of the same name and returns a
list of dicts. They read the whole recording, so the first call can take
seconds (minutes on a long recording); several keep their answer, in the
session or in the database, and answer at once the next time.

| Call | Each entry | Notes |
| --- | --- | --- |
| `s.syscalls(limit)` | `pos`, `tid`, `number`, `name`, `result`, `args` (the first four) | |
| `s.calls_to(target, limit)` | `func`, `name`, `pos`, `end`, `tid`, `args`, `ret` | `target` is an address or `"module!Glob*"`. Arguments follow a prototype you set in IDA (Y) first, then the Win32/phnt metadata where it has the function, then IDA's own or guessed type. Each argument, and `ret`, is text: `"PAGE_READWRITE"`, `"0x1524B8F8A0 -> 2"`, `"0x40"`. A constant comes as its bare number (`"0x4"`) where the prototype used does not name it (one you set, or a function the metadata lacks), so test for both |
| `s.accesses(lo, hi, kinds, limit)` | `pos`, `pc`, `addr`, `size`, `tid`, `kind` | every read (`"r"`), write (`"w"`) and execute (`"x"`) of `[lo, hi)`; `hi` defaults to `lo + 1`, `kinds` to `"rw"` |
| `s.origin(what, size, at, through)` | `what`, `value`, `at`, `kind`, `by_pos`, `by_pc`, `insn`, `note`, `combined` | where a value came from, as of the current position or `at`; see below |
| `s.origin_graph(what, size, at, max_nodes)` | `nodes` (as `origin`), `edges` (`from`, `to`, `input`), `truncated` | every chain at once; see below |
| `s.inputs(at)` | `what`, `value`, `address`, and `reg` or `addr` and `size` | what the instruction about to run at `at` (default: the current position) read |
| `s.handles(limit)` | `handle`, `type`, `name`, `opened`, `by`, `closed` | every handle the program opened and closed; `opened` is empty for one opened before the recording, `closed` for one still open at the end (or whose `handle`, 0, could not be recovered) |
| `s.memory_map(limit)` | `base`, `size`, `protect`, `type`, `use`, `since`, `in_module` | the address space at the current position |
| `s.dump(lo, hi, path, pe)` | (one answer) `path`, `written`, `unknown`, `unknown_ranges`, `sections`, `unknown_list` | writes `[lo, hi)` as it is at the current position to `path`, replacing it; bytes the recording does not hold are zero and listed in `path.unknown.txt`. `pe=True` rewrites the headers of a PE image as mapped (each section's file offset is its address, the image base where it was mapped), so the file loads with the recorded addresses |
| `s.self_modifying(limit)` | `address`, `size`, `written`, `writer`, `first_run`, `runs` | code the program wrote and then ran |
| `s.strings(min_length, limit)` | `pos`, `address`, `wide`, `text` | every string the program had in memory, of 8 characters or more by default |
| `s.buffers(limit)` | `address`, `size`, `kind`, `first`, `last`, `writer`, `writes`, `preview` | every buffer it filled |
| `s.find_bytes(pattern, text, wide, depth, checks, limit)` | `address`, `first`, `match` (the bytes that matched, hex, at most 32), `writer` (absent unless the program wrote it), `system`, `image`, `start` | every address `pattern` appeared at in memory, and when it was first seen there; see below |
| `s.terminal(limit, upto)` | `pos`, `stream` (`out`, `err`, `in`), `api`, `tid`, `site`, `text`, `cut`; and `output`, the written text joined | what the program wrote to its console and standard output and error, and read from standard input (calls to `WriteFile`, `WriteConsoleA/W`, `ReadFile`, `ReadConsoleA/W` on those handles); `upto`: only up to the current position |
| `s.call_tree(limit)` | `pos`, `depth`, `site`, `target`, `ret`, `call` | the calls the function at the current position made in this run of it; `call` is false for a function reached by a jump (a tail call) |
| `s.heat()` | see below | the memory heatmap's counts |

`limit` caps how many entries come back: 100,000 by default (10,000 for
`calls_to` and `accesses`), which a long recording's strings or syscalls can
pass. The list is an `ida_ttd.Rows`, a `list` that also carries what the
plugin said about the whole of it:

| Attribute | Meaning |
| --- | --- |
| `total` | the entries the query found; `len()` is smaller when `limit` cut the rest |
| `cut` | `limit` cut it (`len(rows) < rows.total`) |
| `truncated` | the query stopped at a cap of its own, so `total` is a floor too (memory searches, call trees) |
| `cancelled` | the wait box was cancelled; the entries are a part only |
| `notice` | the backend's remark on how a scan ran, or `""` |
| `complete` | none of `cut`, `truncated`, `cancelled` |

```python
st = s.strings()
st.total, len(st), st.complete      # e.g. (122600, 100000, False): limit cut it
```

Every method that takes a `limit` returns one, `Recording`'s included.

### Finding bytes

```python
for hit in s.find_bytes("4D 5A 90 00"):         # or b"MZ\x90\x00", or ("http", text=True)
    print(hex(hit["address"]), hit["first"], hit.get("writer"))
hits = s.find_bytes("kernel32.dll", wide=True, depth="quick", checks=0x100)
```

A hit is an address the pattern was in memory at, with the first position it
was seen there. It comes from one of four places: a write of the program's
(`writer` names the instruction), data the system wrote (`system`: a file
read, a syscall's answer), a module's image (`image`, Microsoft TTD) or memory
as the recording began (`start`, Sogen). The search follows every write, so
the pattern is found where it stood even if it was overwritten later.

`depth` sets what it reads: `"quick"` only the program's writes and images,
`"normal"` (the default) also what the system wrote, `"thorough"` also system
data the program wrote over in place before reading on. On Microsoft TTD that
last one costs a seek for each such place (8 s instead of 1 s on a small
recording, for 2% more hits). `checks` trades completeness for time the way
ttd-yara's scan modes do: a page is checked at each write until it has been
checked that many times, then at every second write, every fourth, and so on.
0 (the default) checks every write. A search keeps the first `limit`
addresses it finds (100,000 by default) and flags the rest `truncated`. A
page whose last writes were never checked is read once more at the end. A
hit found there names that page's last write as `writer`, with the end of
the recording as `first`.

### Terminal output

```python
t = s.terminal(upto=True)    # only what has happened at the current position
print(t.output)              # the printed text, joined
```

Each entry is one call: a write to standard output or error (`WriteFile`,
`WriteConsoleA/W`), or a read from standard input (`ReadFile`,
`ReadConsoleA/W`). `pos` is the call for a write and the return for a read.
A handle that is both standard output and error (Sogen gives the two one
console handle) counts as output.

### Where a value came from

```python
s.goto("3A:46")
for hop in s.origin("rax"):         # or s.origin(0x1524B8F8D8, 8) for memory
    print(hop["what"], hop["value"], hop["kind"], hop["by_pos"], hop["insn"], hop["note"])
```

```
rax                      0x1585A77D940  copied  3A:38  mov rax, rbx           copied from rbx
rbx                      0x1585A77D940  copied  3A:2B  mov rbx, [rsp+48h]     copied from [0x1524B8F8D8], 8 bytes
[0x1524B8F8D8], 8 bytes  0x1585A77D940  copied  3A:B   mov [rsp+10h], rbx     copied from rbx
...
```

Each hop is one instruction that set the value; `by_pos` is where it ran
(before it ran -- `s.goto(hop["by_pos"])` lands on it). The chain goes on while
the instructions only copy the value (moves, push and pop, string and SSE
copies), and through computations made from a single value (`lea rax,
[rdi+0Dh]`, `inc rdi`, `add [mem], 2`): such a hop is `computed`, its note
naming the value followed ("computed from rdi"). `through=False` stops at every
computation instead. The stack pointer is not followed. The chain ends with
`kind` saying why:

| `kind` | The value was |
| --- | --- |
| `computed` | made by the instruction from several values, or a register it changed on the side |
| `constant` | an immediate in the code, or a register zeroed by combining it with itself (`xor eax, eax`) |
| `system` | a syscall's result, or memory a syscall wrote (`note` names it) |
| `unchanged` | never changed in what was searched: since the thread began, or from the start of the recording |

Registers are named as in IDA (`rax`, `r12`, `xmm0`); a narrower name (`eax`,
`al`, `r12d`) asks about the whole 64-bit register. Memory is an address and a
size up to 64 bytes. A chain has at most 40 hops; `cancelled` and `failed` are
the other ways one ends early.

A chain that ends at `computed` is where the value was made from several
values. `s.inputs(hop["by_pos"])` lists what that instruction read, as it stood
just before it ran: its operands (memory as the recording has the read), the
implicit ones of `mul`, `div`, `cdq` and the like, then the registers that only
formed an address (`address` true). Each is a chain of its own, from the same
position:

```python
hop = s.origin("rax")[-1]           # lea rax, [rdi+0Dh], inc rdi, then sub rdi, rcx
for i in s.inputs(hop["by_pos"]):
    print(i["what"], i["value"], "(address)" if i["address"] else "")
s.origin("rdi", at=hop["by_pos"])   # follow one of them
```

For memory, pass the input's address and size: `s.origin(i["addr"], i["size"], at=...)`.

Or every chain at once, as the value origin graph draws it:

```python
g = s.origin_graph("rax")           # max_nodes=60 by default
for e in g["edges"]:
    used, made = g["nodes"][e["from"]], g["nodes"][e["to"]]
    print(used["what"], "<-", made["what"], made["insn"], made["kind"])
s.show_origin_graph("rax")          # the window, without the prompt
```

`nodes` are hops as `origin()` gives them, `[0]` the value asked about; each edge
goes from the hop that used a value to the hop that set it (`input` true for
one of several values an instruction combined). A value reached twice is one
node. `truncated` says the limit cut it short.

### The heatmap

```python
h = s.heat()
h["page_shift"], h["slices"]        # 12 (4 KiB pages), 256 slices of time
h["starts"][10]                     # the position slice 10 begins at
for page in h["pages"]:             # one per page touched, in address order
    base = page["page"] << h["page_shift"]
    for slice_, reads, writes, executes in page["cells"]:
        ...
```

## A recording without the debugger

```python
with ida_ttd.Recording(r"C:\traces\sample.run") as r:
    r.info                          # the backend that opened it (ida_ttd.call("drv.info") has more)
    r.modules(); r.threads(); r.timeline()

    r.seek("first")                 # or "last", or a position
    r.step(); r.step_over(back=True); r.step_out(); r.run_to(0x7FF6A0011234)
    r.where()                       # pos, tid, pc, sp
    r.regs()["rip"]
    r.read(0x7FF6A0010000, 16)
    r.instructions(8)               # the next 8 on this thread

    r.breakpoints(0x7FF6A0011234, (0x1524B8F8D8, 8, "w"))   # execute, and a write watch
    r.run()                         # to the first of them

    r.accesses(lo, hi, "rwx")
    r.calls_to(0x7FFB386A1420)
    r.syscalls(); r.exceptions(); r.memory_changes()
```

One recording at a time: a second `Recording` closes the first, which then
raises instead of driving the new one. `close()` it, or use `with`. It has a
backend instance of its own, so it can be the same recording the session is
replaying.

## Recording and forking with Sogen

`ida_ttd.record()` runs a program from its start in Sogen's emulator and records
it, as TTD > Backends > Record a program with Sogen does. No recording has to be
open, and the plugin needs its Sogen backend:

```python
r = ida_ttd.record(r"C:\samples\a.exe", r"C:\traces\a.sogttd", 1000000,
                   root=r"C:\emu-root", place=r"C:\ida-ttd")
r["instructions"], r["path"]
```

The third argument is how many instructions to record (0, the default: until the
program exits). With `root`, an emulation root, the program sees only the files
in it; `place` copies a program from outside the root into that guest folder
first, and `replace=True` overwrites a different file already there. Without
`root` the program runs **against this machine's own files**, which needs
`host=True`: ask the user before passing it, above all for malware. The other
arguments are `args`, `cwd`, `registry` (the hives folder), `start` (`"now"`,
`"1970"` or a UTC `"YYYY-MM-DDTHH:MM:SS"`), `export` (the export to call when
the program is a 64-bit DLL), `elevated`, `log`, and `net`,
`checkpoint_interval` and `access`, which default to the Sogen settings.
`net=True` gives the program the real network.

A fork is recorded from the position a Sogen recording's session is at, with
registers or memory changed:

```python
f = ida_ttd.call("an.fork", r"C:\traces\fork.sogttd", 0x4E20, "rax=1", "mem:14000A000=90 90")
ida_ttd.call("switch", f["path"])       # replay the fork in this database
```

A fork of a recording made against the host needs the word `host`, with the
same caution. `an.record`, `an.fork` and the `an.fork*` commands are described
under [The analyses](#the-analyses-an).

## Examples

**Every file the program opened, and whether it closed it:**

```python
for h in s.handles():
    if h["type"] == "File":
        print(h["name"], h["opened"], h["closed"] or "still open")
```

**Every `VirtualProtect` call that made memory executable, and when:**

```python
def executable(protect):            # "PAGE_EXECUTE_READ", or a bare "0x20"
    return "EXECUTE" in protect or (protect.startswith("0x") and int(protect, 16) & 0xF0 != 0)

for c in s.calls_to("kernelbase!VirtualProtect"):
    if executable(c["args"][2]):
        print(c["pos"], c["args"])
```

**Where the bytes of a buffer came from** -- the writes to it, then the origin
of the first one:

```python
buf = 0x1585A786000
writes = s.accesses(buf, buf + 16, "w")
s.goto(writes[-1]["pos"])           # at the last write
s.step()                            # just after it
print(s.origin(buf, 8)[-1])         # where the chain ends
```

**Strings the program decoded at runtime**, the ones not in any module:

```python
images = [(r["base"], r["base"] + r["size"]) for r in s.memory_map() if r["type"] == "Image"]
for st in s.strings(8):
    if not any(lo <= st["address"] < hi for lo, hi in images):
        print(st["pos"], hex(st["address"]), st["text"])
```

## For AI agents

- Start with `s.state()` and `s.position`: a session may not be running
  (`s.start()`), and where it is matters to every question about "now". In a
  headless worker (the IDA MCP's `idat` or idalib) it never is at first:
  starting the replay when a recording's database opens waits on a UI timer,
  which only the GUI runs, so call `s.start()` yourself.
- A listing's length is not a count: read `rows.total`, and `rows.complete`
  before saying "every" (see [Whole-recording questions](#whole-recording-questions)).
- Prefer the whole-recording questions over stepping: one `s.accesses(...)` or
  `s.calls_to(...)` answers what a thousand steps would, in one replay.
- `s.origin(...)` is the tool for "where did this value come from"; follow
  `by_pos` with `s.goto` to look around the instruction that set it.
- The first call of an analysis can take minutes on a long recording, and IDA
  does nothing else meanwhile (the GIL is let go while it waits, so other
  Python threads keep running). Pass a small `limit` while exploring, and give
  the call a long timeout.
- Positions are opaque: compare them only through the plugin (`s.goto`), never
  as numbers.

## The ttd() commands

Every method of the module is one command. `ida_ttd.call(command, *args)` sends
any of them and returns its JSON answer as a dict, for what the classes do not
cover; `ida_ttd.py()` converts an answer's `"0x..."` values as the classes do:

```python
ida_ttd.call("help")                    # every command and its arguments
ida_ttd.call("backends")
ida_ttd.call("an.coverage", lo, hi)     # color what ran in [lo, hi)
ida_ttd.call("drv.seek", "f4240")       # 1,000,000: numbers are hex
ida_ttd.py(ida_ttd.call("an.memmap"))
```

Without the module, from IDC or any Python: `idc.eval_idc('ttd("state")')`
returns the same JSON as a string.

### Conventions

- **Arguments** are separated by spaces. Write one that contains spaces in
  double quotes, which may also sit inside a word:
  `registry="C:\Program Files\x"`. Numbers are hex, with or without `0x`,
  addresses and counts alike (`an.strings 10` is sixteen characters); `0n`
  marks a decimal one, as in WinDbg (`0n10` is ten).
- **A trailing `back`** makes a movement go backwards, and `timeout=N`
  (seconds; a minute by default) bounds how long it waits for the stop. An
  answer with `"timed_out"` means the replay is still moving. A movement
  takes no other word: a typo is an error, not some other movement.
- **Sogen replays** (`an.strings`, `an.buffers`, `an.fork`, `an.forkrecord`)
  take `registry=DIR` (the hives, for a recording made against the host),
  `root=DIR` (the emulation root, where it is elsewhere on this machine),
  `host` (consent to replay a host recording), `strict`, and `anyregistry`
  (replay with hives that are not the recording's). Any other word is an
  error, so a misspelled option is not silently ignored.
- **Answers** are JSON objects with `"ok"`; a failure also carries `"error"`.
  Addresses and positions are strings (`"0x..."`, or the backend's own position
  text), so 64-bit values survive a JSON reader that uses doubles. Each
  object lists the keys it wrote as `"0x..."` numbers in `"_hex"`.
- **`drv.open`** answers with a `handle`. One recording is open for `drv.*`
  at a time: a second `drv.open` closes the first, and a Python `Recording`
  whose handle is no longer the open one raises instead of driving the new
  recording.
- **Lists** stop at a `MAX` argument and say how many there were in `count`.
  A `MAX` given is hex, as every number is; left out, the default depends on
  the command: 200 entries for most listings, 50 for `an.syscalls`,
  `an.selfmod`, `an.strings`, `an.buffers`, `an.bytes` and `an.calltree`,
  40 for `an.trace` and `an.memmap`, 5 for `an.decode`, 400 for `segments` and
  100000 for `an.terminal` (all decimal). `drv.insns` lists 32 instructions,
  and `an.callsites` at most 64 comments.

### A recording without a session: drv.*

A recording opened straight through a backend, with no debugger session (what
`Recording` uses). These exercise the backend DLLs and the core's adapter
in-process, headless or not:

| Command | |
| --- | --- |
| `drv.open PATH [BACKEND]` | open through the backend that claims the file, or the one named |
| `drv.info` | trace info and capabilities |
| `drv.modules`, `drv.threads [live]`, `drv.timeline [MAX]` | enumeration |
| `drv.seek POS\|first\|last`, `drv.pos` | the cursor |
| `drv.step`, `drv.over`, `drv.out`, `drv.run`, `drv.runto EA` | movement, each `[back]` |
| `drv.bp EA\|EA:SIZE:rwx ...` | replace the breakpoints: an execute breakpoint at EA, or a watchpoint over SIZE bytes for any of `r`ead, `w`rite, e`x`ecute |
| `drv.insns [N]` | the next N instructions on the cursor's thread |
| `drv.regs`, `drv.read EA [SIZE]` | state at the cursor; unknown bytes are `??` |
| `drv.accesses LO HI [rwx] [MAX]`, `drv.calls EA [MAX]`, `drv.indirect LO HI [jumps]`, `drv.exceptions`, `drv.syscalls [MAX]`, `drv.map [MAX]`, `drv.symbols BASE [MAX]` | whole-trace queries |
| `drv.close` | |

### The debugger session

What a user sees, through IDA's own debugger machinery (what `Session` uses):

| Command | |
| --- | --- |
| `start [TIMEOUT]` | start the replay this database was made from; wait for the first stop |
| `step`, `over`, `out`, `run` | each `[back] [timeout=N]`; waits for the stop and says where |
| `runto EA [back] [timeout=N]`, `goto POS [timeout=N]` | |
| `wait [TIMEOUT]` | wait for a stop (seconds, hex; `timeout=N` also works here and for `start` and `switch`) |
| `regs`, `read EA [SIZE]`, `segments [MAX]` | what IDA shows |
| `state` | process state, whether a session is up, where |
| `stop` | end the session |

### The analyses: an.*

Inside a session, run by the same functions as their UI actions, so they show
the same wait boxes and write the same things into the database. The scope is
given here instead of in a dialog.

| Command | |
| --- | --- |
| `an.search LO HI [rwx] [MAX]` | Search memory accesses |
| `an.coverage LO HI [COLOR]` | measure coverage and color what ran |
| `an.callsites LO HI` | annotate indirect calls; lists the comments it wrote |
| `an.trace EA\|module!Glob* [MAX]` | find all calls to a function, or to every function a pattern matches, with arguments and return values |
| `an.memmap [MAX] [rebuild]` | the session's memory map, the one IDA's segments and the Memory map window use: built (and saved) if the database has none, again with `rebuild`; the regions as they stand at the playhead |
| `an.calltree [MAX]` | the calls the function at the playhead made during this run of it, nested (depth), from its entry to its return |
| `an.syscalls [MAX]` | the recording's syscalls, with result and first four arguments |
| `an.decode [MAX] [file=PATH] [saved]` | decode every syscall's arguments as the Syscalls window does (not saved), with where the time went; `file=` writes every row, `saved` lists the database's rows |
| `an.selfmod [MAX]` | code the program wrote and then ran, with the write and the first run |
| `an.regions [MAX]` | the Memory map listing at the playhead |
| `an.dump LO HI PATH [pe]` | write memory at the playhead to PATH (replaced), as TTD > Memory > Dump memory does; `pe` rebuilds the PE headers of an image as mapped; unknown bytes are zero and listed in `PATH.unknown.txt` |
| `an.handles [MAX]` | the handles the program opened and closed |
| `an.origin REG\|mem ADDR [SIZE] [from=POS] [stop]` | where the value at the playhead (or POS) came from, hop by hop; `stop` ends at every computation |
| `an.origingraph REG\|mem ADDR [SIZE] [from=POS] [max=N]` | every chain at once, as the value origin graph draws it |
| `an.inputs [POS]` | the values the instruction about to run there read |
| `an.autocalls EA` | resolve the indirect calls in the function at EA, as a stop does automatically |
| `an.heat` | count every access by page and slice of time (the memory heatmap) |
| `an.registry` | where the recording's registry hives are looked for (the chosen folder, `registry\` beside the recording, the emulation root's, `ida-ttd\registry`), whether each holds the recording's own hives, and the folder a replay would use |
| `an.strings [MIN [MAX]] [registry=DIR] [root=DIR] [strict] [host] [anyregistry] [net]` | replay the recording and list the strings it had in memory; MIN and MAX in hex. The options are for a Sogen recording, which replays in Sogen's emulator |
| `an.buffers [MAX] [registry=DIR] [root=DIR] [strict] [host] [anyregistry] [net]` | replay the recording and list the buffers it filled |
| `an.terminal [MAX] [upto]` | the terminal's writes and reads (`chunks`), and `output`, the written text joined; see `s.terminal` |
| `an.bytes HEX\|TEXT [MAX] [text\|wide] [quick\|thorough] [checks=N] [limit=N]` | every address the bytes appeared at in memory (`hits`: `address`, `first`, `match`, `writer`, `system`, `image`, `start`); see `s.find_bytes` |
| `switch PATH [TIMEOUT]` | end the session and replay PATH (a fork of the recording) in this database, as the Fork manager's "Switch here" does |
| `switch.ui PATH` | the same, the way the Fork manager does it: returns at once |
| `an.forks` | the forks recorded in this database (the Fork manager's graph): path, parent, position, changes |
| `an.forget PATH` | take a fork out of the graph; its file stays |
| `an.forkhere` | make the playhead a fork (TTD > Fork here); change it with IDA's own calls (`ida_dbg.set_reg_val`, `ida_dbg.write_dbg_memory`), which only succeed at the fork's position |
| `an.forkdraft` | the fork being prepared: its position, whether the playhead is there, and its register and memory changes |
| `an.forkrecord PATH N [registry=DIR] [root=DIR] [strict] [host] [anyregistry]` | record the fork being prepared: replay to it, apply its changes, record N (hex) instructions (0: to the end) into PATH. The error says `(needs host)`, `(needs registry=DIR)` or `(wrong hives: ...)` when that is what stopped it; `anyregistry` replays with hives that are not the recording's |
| `an.forkdiscard` | drop the fork being prepared |
| `an.fork PATH N [registry=DIR] [root=DIR] [strict] [host] [anyregistry] [REG=V ...] [mem:EA=HEX ...]` | fork the recording at the playhead (Sogen): replay to it, apply the changes, record N (hex) instructions (0: to the end) into PATH |
| `an.record PROGRAM PATH [N] [args="..."] [export=NAME] [cwd=DIR] [registry=DIR] [root=DIR] [host] ...` | run PROGRAM from its start in Sogen's emulator and record N (hex; none or 0: until it exits) instructions into PATH (TTD > Backends > Record a program with Sogen). Works with no recording open. With `root=DIR`, `place=GUESTDIR` (such as `C:\ida-ttd`) copies a program from outside the root into it first, and `replace` overwrites a different file already there. Without `root=DIR` it runs against this machine's files and needs `host`; the hives are `registry=DIR`, else the first known folder holding some. `start=now`, `start=1970` or `start=YYYY-MM-DDTHH:MM:SS` (UTC) is the date the program starts at (default: the `sogen_start_now` setting). A 64-bit DLL as PROGRAM runs in `ida-ttd-dllhost.exe` (beside the plugin, copied beside the DLL in a root), which loads it and calls `export=NAME` (none: DllMain only; `#N` for an ordinal) rundll32-style, with `args=` as the export's text; the answer's `dll` and `command_line` say what ran. The error says `(needs host or root=DIR)` or `(needs registry=DIR)` |

The fork, scan and record commands also take the recording options, over the
Sogen settings: `net` / `nonet` (the real network for the program, from a
fork's position on or from a new recording's start; scans stay offline),
`ckpt=N` (instructions between checkpoints, hex), `access=rwx` (what a new
recording or fork keeps: any of `r`ead, `w`rite, e`x`ecute), `elevated` (an
administrator's token, new recordings only) and `log` (Sogen's emulator log
and the program's console output to the output window).

The `ui.*` commands serve the plugin's own windows (the graphs, the heatmap,
the call tree, the terminal) and are listed by `help`.

`help` lists every command with its arguments, `backends` lists the loaded
backend DLLs, and `settings` shows the plugin's settings as it holds them
(TTD > Settings...; read again first if they changed).

## From the IDA MCP

The MCP runs Python against a GUI database when IDA is open, and in a headless
worker otherwise. Both work, and a debugger session starts in a headless worker
too: `open_database` on a trace runs the loader, then `start` replays it.

With the ida-mcp plugin installed through HCLI (ida-mcp 20261204 and later,
on ida-nexus 0.14.3 and later), a headless worker is `idat`, IDA's text-mode
executable (`list_databases` and `open_database` report `"backend": "idat"`).
IDA opens the database there as the GUI does: plugins load, and IDAPython is
IDA's own, with the packages HCLI installed for plugins (`ida-settings`, so
the plugin reads the user's settings rather than its defaults). Nothing needs
setting up:

```python
import ida_ttd
s = ida_ttd.Session()
ida_ttd.call("state")
```

The MCP's `reference` tool knows this page. From ida-mcp 20261222 (ida-nexus
0.15.0) a plugin can add its own documents to what that tool searches, and
ida-ttd adds this one when it loads, cut into guides (`ida_ttd`,
`ida_ttd.session`, `ida_ttd.queries`, `ida_ttd.origin` and so on). An agent
that asks `reference("time travel debugging")` or `reference("syscalls")` finds
them with nothing in its prompt about ida-ttd. With no database open the MCP
answers from a copy it keeps for a day: after installing or updating ida-ttd,
`uvx ida-nexus reference --refresh` renews it. Run that from a normal prompt:
from an administrator's, the copy's folder can end up closed to the MCP. With an
older ida-nexus, or none, nothing is added.

Without the plugin, or with `IDA_NEXUS_IDALIB_ONLY=1`, the worker is idalib in
the MCP server's own Python. That may not load ida-ttd, nor see IDA's packages;
run the module's file and load the plugin:

```python
import os
exec(open(os.path.expandvars(r"%APPDATA%\Hex-Rays\IDA Pro\plugins\ida-ttd\ida-ttd-python\ida_ttd.py")).read())
ensure_loaded()
call("state")
```

`ensure_loaded()` loads `ida-ttd` from IDA's plugins directory when the worker
has not. The plugin must be installed there (`plugins\ida-ttd\`, where HCLI puts
it), and any extra backends in `ida-ttd\backends\` in the IDA user directory.

Neither kind of headless worker fires UI timers (`register_timer`), so what
the GUI does from one does not happen there: the replay does not start when
the database opens (`Session().start()` or `ttd("start")` starts it), and the
passes after a stop (coverage, conditional moves, indirect calls) do not run.
Requests queued with `execute_ui_requests` do run.

The MCP server can run on another machine than the one with the source: paths
are the IDA machine's. A plain `idc.eval_idc('ttd("...")')` works without the
helper module wherever the plugin is loaded.

## The self-test

`scripts/selftest.py` drives a full session over the reference sample in the
`ttd-traces` folder and checks every movement and analysis against what that
program is known to do: 28 checks, the same for a Microsoft and a Sogen
recording of it. Open either trace, then `exec` the file and call `run()`; on
a Sogen recording, `run_sogen()` also checks the Sogen-only commands (syscalls,
self-modifying code, recovered strings and forks).

## When IDA hangs

A frozen IDA cannot be asked what it is doing, so the plugin writes what takes
long to `%TEMP%\ida-ttd-diag.log`: every backend call over 200 ms with its
arguments, slow reads IDA makes, and the session's phases (start, each resume
and stop, the symbol work for each module), each line with a timestamp and the
thread. The previous session's log is kept as `ida-ttd-diag.prev.log`. Read it
from another process -- a second MCP worker can, while the first is stuck.

`ttd("state")` also returns an `event_log`: the last events handed to IDA, the
resumes received and the breakpoint updates IDA made, which is how a movement
that IDA drives itself (step over backwards) can be followed.
