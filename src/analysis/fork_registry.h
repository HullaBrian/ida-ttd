#pragma once

#include "common/pch.h"

namespace idattd
{
    // Forks recorded from this database's recordings, kept so the Fork manager
    // can draw a tree: each names its parent recording, possibly a fork.
    struct ForkRecord
    {
        qstring  path;          // the fork's own recording
        qstring  parent;        // the recording it was forked from
        qstring  at;            // the position it was forked at, as shown
        qstring  changes;       // what was changed there, in words
        uint64_t instructions = 0;
        uint64_t time = 0;      // when it was recorded (qtime64)
        // The database's folder when path and parent were right; empty in
        // records from before it was kept. See relocate_path.
        qstring  base_dir;
    };

    // The stored records. 'ok' (may be null) is false when a list exists but
    // could not be read in full; what could be read is returned. Forks (and
    // parents) no longer at their paths but found where they were relative
    // to the database (relocate_path) come back at their new paths.
    std::vector<ForkRecord> load_fork_records(bool *ok);
    // Add one, replacing a record of the same path (a fork recorded again over
    // the same file). Neither this nor remove_fork_record overwrites an
    // unreadable list.
    void add_fork_record(const ForkRecord &r);
    // Forget one; its file is not touched.
    void remove_fork_record(const char *path);

    // Paths compare as the same file regardless of case and slashes.
    bool same_trace_path(const qstring &a, const qstring &b);
}
