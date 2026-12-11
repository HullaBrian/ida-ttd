#include "common/trace_link.h"

namespace idattd
{
    // A "$ " name, like the plugin's other netnodes, cannot collide with a
    // program byte name.
    static const char  TL_NODE[] = "$ ida-ttd trace";
    static const uchar TL_STR    = 'S';   // supstr slots
    static const uchar TL_NUM    = 'N';   // altval slots

    // Slot numbers. A new field takes a new slot and a version bump; changing
    // a slot's meaning requires the version check to reject the old layout.
    enum
    {
        S_TRACE_PATH  = 0,
        S_MODULE_PATH = 1,
        S_MODULE_NAME = 2,
        // The database's folder when S_TRACE_PATH was right. Added without a
        // version bump: builds before it ignore the slot, and an absent one
        // reads empty, which relocate_path handles.
        S_BASE_DIR    = 3,
    };
    enum
    {
        N_VERSION     = 0,
        N_MODULE_BASE = 1,
        N_MODULE_SIZE = 2,
        // 1 = 32-bit, 2 = 64-bit, so 0 (altval's missing slot) means unknown.
        N_BITNESS     = 3,
        // 4 held the per-database automatic start answer; the
        // replay_on_open setting replaced it. Not to be reused: old
        // databases still have it.
    };

    static const nodeidx_t TL_VERSION = 1;

    // A supval holds at most MAXSPECSIZE bytes, so a longer path (a deep
    // folder, or a few hundred non-Latin characters in UTF-8) went
    // unstored and the database lost its recording. One that fits keeps its
    // supstr slot, which every build reads; a longer one goes in a blob at
    // the same index (tag TL_BLOB), read first, with the supstr emptied.
    static const uchar TL_BLOB = 'B';

    static void put_str(netnode &nn, nodeidx_t slot, const char *s)
    {
        const size_t n = qstrlen(s);
        nn.delblob(slot, TL_BLOB);
        if ( n + 1 <= MAXSPECSIZE )
        {
            nn.supset(slot, s, n + 1, TL_STR);
            return;
        }
        nn.supset(slot, "", 1, TL_STR);
        nn.setblob(s, n, slot, TL_BLOB);
    }

    static void get_str(netnode &nn, nodeidx_t slot, qstring *out)
    {
        out->qclear();
        bytevec_t b;
        if ( nn.getblob(&b, slot, TL_BLOB) > 0 )
        {
            out->append((const char *)b.begin(), b.size());
            return;
        }
        nn.supstr(out, slot, TL_STR);
    }

    bool trace_link_present()
    {
        netnode nn(TL_NODE);
        if ( nn == BADNODE )
            return false;
        return nn.altval(N_VERSION, TL_NUM) == TL_VERSION;
    }

    bool trace_link_read(TraceLink *out)
    {
        if ( out == nullptr )
            return false;
        netnode nn(TL_NODE);
        if ( nn == BADNODE )
            return false;
        // Refuse an unknown schema rather than return half of it.
        if ( nn.altval(N_VERSION, TL_NUM) != TL_VERSION )
            return false;

        *out = TraceLink();
        get_str(nn, S_TRACE_PATH,  &out->trace_path);
        get_str(nn, S_MODULE_PATH, &out->module_path);
        get_str(nn, S_MODULE_NAME, &out->module_name);
        out->module_base = (ea_t)nn.altval(N_MODULE_BASE, TL_NUM);
        out->module_size = (uint64_t)nn.altval(N_MODULE_SIZE, TL_NUM);

        nodeidx_t b = nn.altval(N_BITNESS, TL_NUM);
        out->bitness = b == 1 ? 32 : b == 2 ? 64 : 0;
        get_str(nn, S_BASE_DIR, &out->base_dir);

        if ( out->trace_path.empty() )
            return false;

        // A database moved or shared with its recording: found where it was
        // relative to the database, the record follows it, once.
        qstring moved;
        if ( relocate_path(out->trace_path, out->base_dir, &moved) )
        {
            msg("[ida-ttd] the recording is no longer at %s; using %s, where it is "
                "relative to this database.\n", out->trace_path.c_str(), moved.c_str());
            out->trace_path = moved;
            trace_link_set_path(moved.c_str());
            out->base_dir = database_dir();
        }
        else if ( qfileexist(out->trace_path.c_str()) )
        {
            // The path is right: keep where the database is now beside it, so
            // a later move of both can be followed (and old databases, which
            // never kept it, gain it).
            qstring dir = database_dir();
            if ( !dir.empty() && dir != out->base_dir )
            {
                put_str(nn, S_BASE_DIR, dir.c_str());
                out->base_dir = dir;
            }
        }
        return true;
    }

    void trace_link_write(const TraceLink &link)
    {
        netnode nn(TL_NODE, 0, true);   // create on first write
        nn.altset(N_VERSION, TL_VERSION, TL_NUM);
        put_str(nn, S_TRACE_PATH,  link.trace_path.c_str());
        put_str(nn, S_MODULE_PATH, link.module_path.c_str());
        put_str(nn, S_MODULE_NAME, link.module_name.c_str());
        nn.altset(N_MODULE_BASE, (nodeidx_t)link.module_base, TL_NUM);
        nn.altset(N_MODULE_SIZE, (nodeidx_t)link.module_size, TL_NUM);
        nn.altset(N_BITNESS, link.bitness == 32 ? 1 : link.bitness == 64 ? 2 : 0, TL_NUM);
        // Empty when the loader runs before IDA names the database; the
        // first read with the recording in place fills it in.
        put_str(nn, S_BASE_DIR, database_dir().c_str());
    }

    void trace_link_set_path(const char *path)
    {
        if ( path == nullptr )
            return;
        netnode nn(TL_NODE, 0, true);
        put_str(nn, S_TRACE_PATH, path);
        put_str(nn, S_BASE_DIR, database_dir().c_str());
    }

    //-----------------------------------------------------------------------
    // Following recordings moved with their database
    //-----------------------------------------------------------------------
    qstring database_dir()
    {
        qstring dir;
        const char *idb = get_path(PATH_TYPE_IDB);
        if ( idb == nullptr || idb[0] == '\0' )
            return dir;
        dir = idb;
        // Up to the last separator, which stays out.
        size_t cut = qstring::npos;
        for ( size_t i = 0; i < dir.length(); i++ )
            if ( dir[i] == '\\' || dir[i] == '/' )
                cut = i;
        if ( cut == qstring::npos )
            return qstring();
        dir.resize(cut);
        return dir;
    }

    // An absolute Windows path taken apart: its root ("C:", or
    // "\\server\share") and its folders and name, with '/' read as '\'
    // and "." and ".." folded. False for a relative path, or ".." past the
    // root.
    static bool split_path(const qstring &path, qstring *root, qstrvec_t *parts)
    {
        qstring p = path;
        p.replace("/", "\\");
        root->qclear();
        parts->clear();
        qstrvec_t raw;
        size_t start = 0;
        for ( size_t i = 0; i <= p.length(); i++ )
        {
            if ( i == p.length() || p[i] == '\\' )
            {
                raw.push_back(p.substr(start, i));
                start = i + 1;
            }
        }
        size_t first = 0;
        if ( p.length() >= 2 && p[0] == '\\' && p[1] == '\\' )
        {
            // "\\server\share\...": raw is "", "", server, share, ...
            if ( raw.size() < 4 || raw[2].empty() || raw[3].empty() )
                return false;
            root->sprnt("\\\\%s\\%s", raw[2].c_str(), raw[3].c_str());
            first = 4;
        }
        else if ( p.length() >= 2 && p[1] == ':' )
        {
            *root = raw[0];
            first = 1;
        }
        else
        {
            return false;
        }
        for ( size_t i = first; i < raw.size(); i++ )
        {
            if ( raw[i].empty() || raw[i] == "." )
                continue;
            if ( raw[i] == ".." )
            {
                if ( parts->empty() )
                    return false;
                parts->pop_back();
                continue;
            }
            parts->push_back(raw[i]);
        }
        return true;
    }

    // Windows paths are compared without regard to case (ASCII only, which
    // is what qtolower knows).
    static bool same_part(const qstring &a, const qstring &b)
    {
        if ( a.length() != b.length() )
            return false;
        for ( size_t i = 0; i < a.length(); i++ )
            if ( qtolower(a[i]) != qtolower(b[i]) )
                return false;
        return true;
    }

    static qstring join_path(const qstring &root, const qstrvec_t &parts)
    {
        qstring out = root;
        for ( const qstring &part : parts )
        {
            out.append('\\');
            out.append(part);
        }
        return out;
    }

    // 'path' as found from the database's folder now ('here'), the way it
    // stood from 'base' then. False when the two were on different roots
    // (no relative path joins them) or 'path' does not exist there.
    static bool relative_to_base(const qstring &path, const qstring &base,
                                 const qstring &here, qstring *out)
    {
        qstring proot, broot, hroot;
        qstrvec_t pparts, bparts, hparts;
        if ( !split_path(path, &proot, &pparts)
          || !split_path(base, &broot, &bparts)
          || !split_path(here, &hroot, &hparts)
          || !same_part(proot, broot) )
        {
            return false;
        }
        size_t common = 0;
        while ( common < pparts.size() && common < bparts.size()
             && same_part(pparts[common], bparts[common]) )
        {
            common++;
        }
        // Up from the old folder to the common one, then down to the file,
        // done from the new folder.
        for ( size_t up = common; up < bparts.size(); up++ )
        {
            if ( hparts.empty() )
                return false;
            hparts.pop_back();
        }
        for ( size_t i = common; i < pparts.size(); i++ )
            hparts.push_back(pparts[i]);
        qstring cand = join_path(hroot, hparts);
        if ( !qfileexist(cand.c_str()) )
            return false;
        *out = cand;
        return true;
    }

    // Without the old folder: the end of 'path' below 'here', the longest
    // that exists (the file name alone last). Only below the database's
    // folder, not up from it: a guess going up could land on another
    // recording of the same name.
    static bool tail_below(const qstring &path, const qstring &here, qstring *out)
    {
        qstring proot, hroot;
        qstrvec_t pparts, hparts;
        if ( !split_path(path, &proot, &pparts) || !split_path(here, &hroot, &hparts)
          || pparts.empty() )
        {
            return false;
        }
        const size_t most = qmin(pparts.size(), (size_t)8);
        for ( size_t k = most; k >= 1; k-- )
        {
            qstrvec_t parts = hparts;
            for ( size_t i = pparts.size() - k; i < pparts.size(); i++ )
                parts.push_back(pparts[i]);
            qstring cand = join_path(hroot, parts);
            if ( qfileexist(cand.c_str()) )
            {
                *out = cand;
                return true;
            }
        }
        return false;
    }

    bool relocate_path(const qstring &path, const qstring &base_dir, qstring *out)
    {
        if ( out == nullptr || path.empty() || qfileexist(path.c_str()) )
            return false;
        qstring here = database_dir();
        if ( here.empty() )
            return false;
        if ( !base_dir.empty() && relative_to_base(path, base_dir, here, out) )
            return true;
        return tail_below(path, here, out);
    }

    // Settings subkey for the start mark. One value per database, so one that
    // fails does not block the others.
    static const char TL_REGKEY[] = "ida-ttd";

    static qstring start_mark_name()
    {
        const char *path = get_path(PATH_TYPE_IDB);
        if ( path == nullptr || path[0] == 0 )
            path = get_path(PATH_TYPE_CMD);
        if ( path == nullptr || path[0] == 0 )
            return qstring();
        qstring name = "starting:";
        name.append(path);
        return name;
    }

    bool trace_link_start_marked()
    {
        qstring name = start_mark_name();
        return !name.empty() && reg_read_int(name.c_str(), 0, TL_REGKEY) != 0;
    }

    void trace_link_mark_start(bool pending)
    {
        qstring name = start_mark_name();
        if ( name.empty() )
            return;
        if ( pending )
            reg_write_int(name.c_str(), 1, TL_REGKEY);
        else
            reg_delete(name.c_str(), TL_REGKEY);
    }
}
