"""The terminal output window, drawn with PySide6.

What the program wrote to its console and standard output and error (and,
when shown, read from standard input), up to the position the debugger is
at. The plugin finds the writes and reads (ttd("ui.terminal")); the window
asks how many have happened at the current position (ttd("ui.termnow"),
polled by a QTimer on the UI thread, never from another thread) and shows
that much. What comes later can be shown grayed. A double-click on the text
travels to the write that produced it (ttd("ui.travel POS")).

The plugin calls show() through ida_ttd_qt.fresh_module("ida_ttd_terminal").
"""
import json
import re
import ida_kernwin
import idc
from PySide6 import QtCore, QtGui, QtWidgets


def ttd(cmd):
    # cmd becomes an IDC string literal: escape what would end it early.
    cmd = cmd.replace("\\", "\\\\").replace('"', '\\"')
    return json.loads(idc.eval_idc('ttd("%s")' % cmd))


# The open windows' forms, by title. Kept across importlib.reload
# (ida_ttd_qt.fresh_module), which runs this file again in the same
# namespace.
try:
    _forms
except NameError:
    _forms = {}

# Escape sequences a terminal would act on rather than print (colors, cursor
# moves, titles): left out of the text.
_ESCAPES = re.compile(r"\x1b(?:\[[0-?]*[ -/]*[@-~]|\][^\x07\x1b]*(?:\x07|\x1b\\)|[@-Z\\-_])")


def clean(text):
    """A chunk's text as the window shows it: escape sequences dropped, and
    a carriage return that does not end a line starting a new one (a
    progress line redrawn in place shows each time it was drawn)."""
    text = _ESCAPES.sub("", text)
    text = text.replace("\r\n", "\n").replace("\r", "\n")
    return "".join(c if c in "\n\t" or c >= " " else "�" for c in text)


def show():
    """Open the terminal output window, replacing an open one."""
    data = ttd("ui.terminal")
    if not data.get("ok"):
        raise RuntimeError(data.get("error", "no terminal output"))
    chunks = data["chunks"]
    for c in chunks:
        c["shown"] = clean(c["text"])
        # QTextCursor counts UTF-16 units, not Python's code points.
        c["units"] = len(c["shown"].encode("utf-16-le")) // 2
    # writes_upto[n]: the writes among the first n chunks (the status line,
    # updated at every step).
    writes_upto = [0]
    for c in chunks:
        writes_upto.append(writes_upto[-1] + (c["stream"] != "in"))

    class DoubleClicks(QtCore.QObject):
        # Hands the text offset of a double-click on the viewport to 'fn'.
        def __init__(self, fn, edit):
            super().__init__(edit)
            self.fn = fn
            self.edit = edit

        def eventFilter(self, obj, event):
            if event.type() == QtCore.QEvent.MouseButtonDblClick:
                self.fn(self.edit.cursorForPosition(event.position().toPoint()).position())
                return True
            return False

    class TerminalForm(ida_kernwin.PluginForm):
        def OnCreate(self, form):
            self.parent = self.FormToPyQtWidget(form)
            self.count = -1             # chunks shown as happened; -1: not known yet
            self.pos = ""
            self.starts = []            # the text offset each shown chunk starts at
            self.order = []             # the chunk index of each shown chunk

            self.show_input = QtWidgets.QCheckBox("Input")
            self.show_input.setToolTip("Show what the program read from standard input, in green")
            self.show_input.setChecked(True)
            self.show_later = QtWidgets.QCheckBox("Later output")
            self.show_later.setToolTip("Also show, grayed, what the program writes after this position")
            self.follow = QtWidgets.QCheckBox("Follow")
            self.follow.setToolTip("Scroll to the newest output when the position moves")
            self.follow.setChecked(True)
            for box in (self.show_input, self.show_later):
                box.toggled.connect(lambda _checked: self.render())
            self.status = QtWidgets.QLabel()
            bar = QtWidgets.QHBoxLayout()
            bar.addWidget(self.status, 1)
            bar.addWidget(self.show_input)
            bar.addWidget(self.show_later)
            bar.addWidget(self.follow)

            self.text = QtWidgets.QPlainTextEdit()
            self.text.setReadOnly(True)
            self.text.setLineWrapMode(QtWidgets.QPlainTextEdit.NoWrap)
            font = QtGui.QFontDatabase.systemFont(QtGui.QFontDatabase.FixedFont)
            self.text.setFont(font)
            # A PluginForm is not a QObject: the double-click goes through one.
            self.clicks = DoubleClicks(self.travel_to_text, self.text)
            self.text.viewport().installEventFilter(self.clicks)
            self.text.setToolTip("Double-click a line to travel to the write that produced it")

            layout = QtWidgets.QVBoxLayout()
            layout.setContentsMargins(2, 2, 2, 2)
            layout.addLayout(bar)
            layout.addWidget(self.text, 1)
            self.parent.setLayout(layout)

            self.timer = QtCore.QTimer(self.parent)
            self.timer.timeout.connect(self.poll_now)
            self.timer.start(400)
            self.poll_now()
            if self.count < 0:
                self.render()

        def travel_to_text(self, at):
            # The last chunk starting at or before the click.
            k = -1
            for i, s in enumerate(self.starts):
                if s > at:
                    break
                k = i
            if k < 0:
                return
            pos = chunks[self.order[k]]["pos"]
            try:
                ttd("ui.travel %s" % pos)
            except Exception:
                pass

        def poll_now(self):
            try:
                r = ttd("ui.termnow")
            except Exception:
                return
            if not r.get("ok") or r.get("busy"):
                return              # moving, or no session: keep what is shown
            n = r.get("count", -1)
            pos = r.get("pos", "")
            if n != self.count:
                # The text changes only when a write or read is crossed;
                # rebuilding it at every step would make stepping slow
                # with a lot of output.
                grew = n > self.count >= 0
                self.count, self.pos = n, pos
                self.render(scroll_end=self.follow.isChecked() or not grew)
            elif pos != self.pos:
                self.pos = pos
                self.update_status()

        def render(self, scroll_end=True):
            dark = self.text.palette().color(QtGui.QPalette.Base).lightness() < 128
            colors = {
                "out": None,
                "err": QtGui.QColor("#ff6b6b" if dark else "#c62828"),
                "in": QtGui.QColor("#7ee787" if dark else "#2e7d32"),
            }
            later = QtGui.QColor("#6e6e6e" if dark else "#a0a0a0")
            n = self.count if self.count >= 0 else len(chunks)
            doc = self.text.document()
            doc.clear()
            cur = QtGui.QTextCursor(doc)
            self.starts, self.order = [], []
            shown_now = 0
            for i, c in enumerate(chunks):
                happened = i < n
                if not happened and not self.show_later.isChecked():
                    break
                if c["stream"] == "in" and not self.show_input.isChecked():
                    continue
                fmt = QtGui.QTextCharFormat()
                if not happened:
                    fmt.setForeground(later)
                elif colors[c["stream"]] is not None:
                    fmt.setForeground(colors[c["stream"]])
                if happened:
                    shown_now = cur.position() + c["units"]
                self.starts.append(cur.position())
                self.order.append(i)
                cur.insertText(c["shown"], fmt)
            self.update_status()
            if scroll_end:
                # The end of what has happened, with what comes later below it.
                end = QtGui.QTextCursor(doc)
                end.setPosition(min(shown_now, doc.characterCount() - 1))
                self.text.setTextCursor(end)
                self.text.ensureCursorVisible()

        def update_status(self):
            if self.count < 0:
                self.status.setText("%d write(s) and read(s) in the recording" % len(chunks))
                return
            n = min(self.count, len(chunks))
            writes = writes_upto[n]
            self.status.setText("At %s: %d of %d write(s) and read(s) so far (%d write(s))" % (
                self.pos, n, len(chunks), writes))

        def OnClose(self, form):
            self.timer.stop()
            _forms.pop(title, None)

    title = "TTD terminal output"
    old = ida_kernwin.find_widget(title)
    if old is not None:
        ida_kernwin.close_widget(old, 0)
    form = TerminalForm()
    _forms[title] = form
    form.Show(title, options=ida_kernwin.PluginForm.WOPN_DP_TAB | ida_kernwin.PluginForm.WOPN_RESTORE)
