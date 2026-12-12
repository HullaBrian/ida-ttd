#pragma once
// What the program wrote to its console or standard output and error, and
// read from standard input: the terminal as it stood at any position.

#include "common/pch.h"
#include "core/position.h"

namespace idattd
{
    class TraceManager;

    enum class TermStream : uint8_t
    {
        In,         // read from standard input
        Out,        // written to standard output, or to a console handle
        Err,        // written to standard error
    };

    // One write or read, in the order the recording made them.
    struct TermChunk
    {
        Position   pos;             // where it shows: the call for a write, the return for a read
        TermStream stream = TermStream::Out;
        uint32_t   tid = 0;
        ea_t       site = BADADDR;  // the call instruction
        qstring    api;             // "WriteFile", "WriteConsoleW", ...
        qstring    text;            // UTF-8
        bool       cut = false;     // longer than what is read of one call
    };

    // Find every call to KernelBase's WriteFile, WriteConsoleA/W, ReadFile
    // and ReadConsoleA/W on a standard handle (or, for the console calls,
    // any handle), and read the text each wrote or read. Behind a
    // cancellable wait box. False with the reason when it could not run;
    // 'cancelled' leaves 'out' holding what was found.
    bool collect_terminal(TraceManager *mgr, std::vector<TermChunk> *out, bool *cancelled, qstring *error);
}
