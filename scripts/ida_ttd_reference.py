"""ida-ttd's guides in the IDA MCP's reference.

ida-nexus 0.15.0 (what ida-mcp 20261222 and later run on) lets a plugin
publish Markdown that the MCP's reference(query) tool searches beside the IDA
Domain API, so an agent asked about a recording finds the ida_ttd module
without being told of it. The plugin calls register() when it loads and
unregister() when it goes. Without ida-nexus, or with an older one, both do
nothing.

The text is docs/scripting.md, which the build copies beside this file, cut
into one guide per task. A search answers with whole documents and stops at
32 KB, so the page in one piece would leave no room for anything else.

Every heading of the page is either in a guide or in OMITTED. guides() raises
otherwise, and scripts/package.py calls it, so a section that is renamed or
added cannot silently drop out of the reference.

Nothing here needs IDA.
"""

import os
import re

PAGE = "scripting.md"

# (name, title, headings of the page, keywords). The words of the title, of
# the name's last part and the keywords are what a search weighs most, and
# the guides are searched in every database, recording or not. So those words
# are the ones that tell a guide apart: a bare "strings" or "memory" would put
# it above the IDA Domain API for someone who has no recording, and "TTD" or
# "recording" in each would answer every such question with all of them.
GUIDES = (
    ("ida_ttd",
     "Time travel debugging (TTD) recordings with ida-ttd",
     ("Two ways in", "Values", "For AI agents"),
     "ttd time travel recording recordings trace traces replay run sogttd sogen windbg"),
    ("ida_ttd.session",
     "Step forwards and backwards through the replay",
     ("A session",),
     "reverse backward debugger debugging stepping position"),
    ("ida_ttd.queries",
     "Whole-recording questions",
     ("Whole-recording questions", "Examples"),
     "syscalls syscall calls_to accesses handles memory_map self_modifying modifying "
     "unpacked unpacking decoded runtime executed recorded"),
    ("ida_ttd.find_bytes",
     "When a pattern first appeared, and what wrote it",
     ("Finding bytes",),
     "find_bytes appeared"),
    ("ida_ttd.terminal",
     "What the program printed and read",
     ("Terminal output",),
     "terminal console stdout stderr stdin printed output"),
    ("ida_ttd.origin",
     "Where a value came from",
     ("Where a value came from",),
     "origin origin_graph provenance taint dataflow"),
    ("ida_ttd.heat",
     "The heatmap: accesses by page and slice of time",
     ("The heatmap",),
     "heatmap"),
    ("ida_ttd.recording",
     "Read a recording's file directly, with no session",
     ("A recording without the debugger",),
     "sogttd headless timeline watchpoint"),
    ("ida_ttd.sogen",
     "Record a program, or fork a recording, with Sogen",
     ("Recording and forking with Sogen",),
     "sogen emulate emulator fork forking record"),
    ("ida_ttd.commands",
     "The ttd() commands under the ida_ttd module",
     ("The ttd() commands", "Conventions", "A recording without a session: drv.*",
      "The debugger session"),
     "eval_idc drv"),
    ("ida_ttd.analysis_commands",
     "The an.* commands: coverage, dumps, forks and new recordings",
     ("The analyses: an.*",),
     "coverage dump fork"),
)

# Sections for a person setting ida-ttd up or working on it.
OMITTED = ("Scripting ida-ttd", "The Python module", "Setting up", "From the IDA MCP",
           "The self-test", "When IDA hangs")

# What each guide assumes. A search can return one guide alone, so each says
# it. start() fails while a session is up, hence the check.
SETUP = '''\
For time travel (TTD) recordings, with the ida-ttd plugin. The code runs inside IDA
(the MCP's `execute_python`).
'''

SESSION = '''\
`s` below is the replay of the recording (`.run`, `.sogttd`) the open database was made from:

```python
import ida_ttd
s = ida_ttd.Session()
if not s.state()["session"]:     # no replay running yet
    s.start()
```
'''

# The guides whose examples need no session, only the module.
NO_SESSION = ("ida_ttd.recording", "ida_ttd.sogen", "ida_ttd.commands")
MODULE = '```python\nimport ida_ttd\n```'


def _sections(text):
    """{heading: its text}, up to the next heading of any level. A '#' line
    in a code block is a comment, not a heading."""
    out = {}
    lines = None
    fenced = False
    for line in text.splitlines():
        if line.startswith("```"):
            fenced = not fenced
        m = None if fenced else re.match(r"#{1,6} +(.+?) *$", line)
        if m:
            if m[1] in out:
                raise ValueError("%s has two sections called %r" % (PAGE, m[1]))
            lines = out[m[1]] = []
        elif lines is not None:
            lines.append(line)
    return {k: "\n".join(v).strip() for k, v in out.items()}


def guides(text):
    """[(name, Markdown, keywords)] from the text of docs/scripting.md."""
    sections = _sections(text)
    used = [h for _, _, headings, _ in GUIDES for h in headings] + list(OMITTED)
    missing = [h for h in used if h not in sections]
    extra = [h for h in sections if h not in used]
    if missing or extra:
        raise ValueError("%s and ida_ttd_reference.py disagree: sections not in the page: %s; "
                         "sections in no guide (GUIDES or OMITTED): %s"
                         % (PAGE, missing or "none", extra or "none"))
    out = []
    for name, title, headings, keywords in GUIDES:
        parts = ["# " + title, SETUP.strip(), MODULE if name in NO_SESSION else SESSION.strip()]
        for h in headings:
            if len(headings) > 1:
                parts.append("## " + h)
            parts.append(sections[h])
        if name == "ida_ttd":
            parts.append("## More guides\n\nLook one up with the MCP's `reference` tool, by name:\n\n"
                         + "\n".join("- `%s`: %s" % (n, t) for n, t, _, _ in GUIDES if n != name))
        body = "\n\n".join(p for p in parts if p)
        # The page's links to its own sections lead nowhere in a guide.
        body = re.sub(r"\[([^\]]+)\]\(#[^)]*\)", r"\1", body)
        out.append((name, body + "\n", keywords))
    return out


def register():
    """Publish the guides. Returns how many: 0 without an ida-nexus that
    takes them."""
    try:
        from ida_nexus import register_reference
    except (ImportError, AttributeError):       # not installed, or before 0.15.0
        return 0
    path = os.path.join(os.path.dirname(os.path.abspath(__file__)), PAGE)
    with open(path, encoding="utf-8") as f:
        found = guides(f.read())
    for name, body, keywords in found:
        register_reference(name, body, keywords=keywords)
    return len(found)


def unregister():
    """Take the guides back; one that was never published is no error."""
    try:
        from ida_nexus import unregister_reference
    except (ImportError, AttributeError):
        return
    for name, _, _, _ in GUIDES:
        unregister_reference(name)
