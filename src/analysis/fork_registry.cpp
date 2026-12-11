#include "analysis/fork_registry.h"
#include "common/dbstore.h"
#include "common/trace_link.h"

namespace idattd
{
    static const char FR_NODE[]  = "$ ida-ttd forks";
    static const uchar    FR_TAG     = 'F';
    static const uint32_t FR_MAGIC   = 0x4B524F46;  // 'FORK'
    static const uint32_t FR_VERSION = 1;
    static const uint32_t FR_MAX     = 10000;
    // After the records, a trailer with each one's base_dir, in order. A
    // trailer rather than a version bump: earlier builds stop reading after
    // the records, so they still read the list (and drop the trailer when
    // they write it, which only loses the relocation of those records).
    static const uint32_t FR_BASES   = 0x45534142;  // 'BASE'

    std::vector<ForkRecord> load_fork_records(bool *ok)
    {
        std::vector<ForkRecord> out;
        if ( ok != nullptr )
            *ok = true;
        PluginNode node(FR_NODE);
        std::vector<uchar> blob;
        // Fingerprint 0: the records span several recordings.
        if ( !node.exists() )
            return out;
        if ( !node.get(FR_TAG, FR_MAGIC, FR_VERSION, 0, &blob) )
        {
            // Absent is fine; present but unreadable is not.
            netnode nn(FR_NODE);
            if ( nn != BADNODE && nn.blobsize(0, FR_TAG) > 0 && ok != nullptr )
                *ok = false;
            return out;
        }
        BlobReader r(blob.data(), blob.size());
        uint32_t count = r.u32();
        if ( !r.ok() || count > FR_MAX )
        {
            if ( ok != nullptr )
                *ok = false;
            return out;
        }
        for ( uint32_t i = 0; i < count; i++ )
        {
            ForkRecord f;
            r.str(&f.path);
            r.str(&f.parent);
            r.str(&f.at);
            r.str(&f.changes);
            f.instructions = r.u64();
            f.time         = r.u64();
            if ( !r.ok() )
            {
                if ( ok != nullptr )
                    *ok = false;
                break;
            }
            out.push_back(std::move(f));
        }
        if ( r.ok() && !r.at_end() && r.u32() == FR_BASES && r.u32() == out.size() )
        {
            std::vector<qstring> bases(out.size());
            for ( qstring &b : bases )
                r.str(&b);
            if ( r.ok() )
                for ( size_t i = 0; i < out.size(); i++ )
                    out[i].base_dir = std::move(bases[i]);
        }

        // Moved or shared with the database: each record (the fork and its
        // parent) found where it was relative to the database is returned at
        // its new path, and from where the database is now. Written back
        // with the next change to the list.
        const qstring here = database_dir();
        for ( ForkRecord &f : out )
        {
            qstring moved;
            bool any = false;
            if ( relocate_path(f.path, f.base_dir, &moved) )
            {
                f.path = moved;
                any = true;
            }
            if ( relocate_path(f.parent, f.base_dir, &moved) )
            {
                f.parent = moved;
                any = true;
            }
            // A path right as stored, or followed here: from 'here' now.
            if ( any || (f.base_dir.empty() && qfileexist(f.path.c_str())) )
                f.base_dir = here;
        }
        return out;
    }

    static void save_fork_records(const std::vector<ForkRecord> &v)
    {
        PluginNode node(FR_NODE);
        if ( v.empty() )
        {
            node.erase(FR_TAG);
            return;
        }
        // At most FR_MAX, as the reader refuses more and would then lose the
        // whole list. Records are appended (add_fork_record), so the oldest
        // are at the front and are the ones dropped.
        const size_t first = v.size() > FR_MAX ? v.size() - FR_MAX : 0;
        BlobWriter w;
        w.u32((uint32_t)(v.size() - first));
        for ( size_t i = first; i < v.size(); i++ )
        {
            const ForkRecord &f = v[i];
            w.str(f.path);
            w.str(f.parent);
            w.str(f.at);
            w.str(f.changes);
            w.u64(f.instructions);
            w.u64(f.time);
        }
        w.u32(FR_BASES);
        w.u32((uint32_t)(v.size() - first));
        for ( size_t i = first; i < v.size(); i++ )
            w.str(v[i].base_dir);
        node.put(FR_TAG, FR_MAGIC, FR_VERSION, w, 0);
    }

    bool same_trace_path(const qstring &a, const qstring &b)
    {
        if ( a.length() != b.length() )
            return false;
        for ( size_t i = 0; i < a.length(); i++ )
        {
            char x = a[i] == '/' ? '\\' : qtolower(a[i]);
            char y = b[i] == '/' ? '\\' : qtolower(b[i]);
            if ( x != y )
                return false;
        }
        return true;
    }

    static bool load_for_update(std::vector<ForkRecord> *v)
    {
        bool ok = true;
        *v = load_fork_records(&ok);
        if ( !ok )
            msg("[ida-ttd] the fork list in this database could not be read; leaving it as it is.\n");
        return ok;
    }

    void add_fork_record(const ForkRecord &r)
    {
        std::vector<ForkRecord> v;
        if ( !load_for_update(&v) )
            return;
        v.erase(std::remove_if(v.begin(), v.end(),
                               [&](const ForkRecord &f) { return same_trace_path(f.path, r.path); }),
                v.end());
        v.push_back(r);
        if ( v.back().base_dir.empty() )
            v.back().base_dir = database_dir();
        save_fork_records(v);
    }

    void remove_fork_record(const char *path)
    {
        qstring p(path != nullptr ? path : "");
        std::vector<ForkRecord> v;
        if ( !load_for_update(&v) )
            return;
        v.erase(std::remove_if(v.begin(), v.end(),
                               [&](const ForkRecord &f) { return same_trace_path(f.path, p); }),
                v.end());
        save_fork_records(v);
    }
}
