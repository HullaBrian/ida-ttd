#pragma once

#include "common/pch.h"

namespace idattd
{
    class TraceManager;

    // Dumping memory to a file, as it stands at the playhead: a region the
    // program unpacked or allocated, or a mapped image, for tools other than
    // this database.

    // How the copy is written.
    enum class DumpMode
    {
        Raw,        // the bytes as they are
        // A PE image as mapped, its headers rewritten to say so: each
        // section's file offset is its address, the file alignment is the
        // section alignment, and the image base is where it was mapped. IDA
        // and PE tools then load the file with every address as recorded.
        Pe,
    };

    struct DumpResult
    {
        uint64_t written  = 0;      // bytes in the file
        uint64_t unknown  = 0;      // of them, bytes the recording does not hold here (written as zero)
        size_t   unknown_ranges = 0;
        size_t   sections = 0;      // Pe: section headers rewritten
        qstring  unknown_path;      // the list of unknown ranges, when there are any
        bool     cancelled = false;
        qstring  error;
    };

    // The most one dump writes: a typo in an end address must not fill the
    // disk with zeros.
    constexpr uint64_t DUMP_MAX_BYTES = 2ull << 30;

    // Whether [ea, ...) at the playhead starts with a PE header (MZ, then PE
    // at e_lfanew), as Pe mode needs.
    bool starts_with_pe(TraceManager *mgr, ea_t ea);

    // Write [lo, hi) at the playhead to 'path'. Bytes the recording does not
    // hold there are written as zero and listed in '<path>.unknown.txt'.
    // Behind a cancellable wait box; false, with out->error, when nothing
    // usable was written (a cancelled dump removes its file).
    bool dump_memory(TraceManager *mgr, ea_t lo, ea_t hi, const char *path, DumpMode mode,
                     DumpResult *out);
}
