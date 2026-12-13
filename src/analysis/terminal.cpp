#include "analysis/terminal.h"
#include "analysis/query_runner.h"
#include "debugger/trace_manager.h"

namespace idattd
{
    // The most of one call's text that is read: a program that writes a
    // file through stdout writes it in a few big calls.
    static const size_t TERM_CALL_MAX = 64 * 1024;

    enum Api : uint8_t
    {
        API_WRITE_FILE,
        API_WRITE_CONSOLE_A,
        API_WRITE_CONSOLE_W,
        API_READ_FILE,
        API_READ_CONSOLE_A,
        API_READ_CONSOLE_W,
        API_COUNT
    };
    static const char *const API_NAMES[API_COUNT] = {
        "WriteFile", "WriteConsoleA", "WriteConsoleW", "ReadFile", "ReadConsoleA", "ReadConsoleW",
    };
    static bool api_reads(Api a)   { return a >= API_READ_FILE; }
    static bool api_console(Api a) { return a != API_WRITE_FILE && a != API_READ_FILE; }
    static bool api_wide(Api a)    { return a == API_WRITE_CONSOLE_W || a == API_READ_CONSOLE_W; }

    // A call of interest, with its first four arguments.
    struct TermCall
    {
        CallEvent ev;
        Api       api = API_WRITE_FILE;
        uint64_t  arg[4] = {};
    };

    // The replacement character, in UTF-8.
    static const char REPLACEMENT[] = "\xEF\xBF\xBD";

    // How many bytes at the end of p[0, n) start a UTF-8 sequence that the
    // end cuts short (0 when it ends whole): a write cut at TERM_CALL_MAX or
    // at the first byte the recording does not know, or a program writing a
    // character in two calls.
    static size_t utf8_cut_tail(const uint8_t *p, size_t n)
    {
        size_t k = 0;
        while ( k < 3 && k < n && (p[n - 1 - k] & 0xC0) == 0x80 )
            k++;
        if ( k == n )
            return 0;
        const uint8_t lead = p[n - 1 - k];
        const size_t need = lead >= 0xF0 ? 4 : lead >= 0xE0 ? 3 : lead >= 0xC0 ? 2 : 1;
        return need > k + 1 ? k + 1 : 0;
    }

    static bool valid_utf8(const char *p, size_t n)
    {
        return n == 0 || MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, p, (int)n, nullptr, 0) > 0;
    }

    // NUL bytes as the replacement character: the text travels as a C
    // string (JSON, the window), which would end at the first one.
    static qstring without_nuls(qstring s)
    {
        if ( s.find('\0') == qstring::npos )
            return s;
        qstring out;
        for ( size_t i = 0; i < s.length(); i++ )
        {
            if ( s[i] == '\0' )
                out.append(REPLACEMENT);
            else
                out.append(s[i]);
        }
        return out;
    }

    // Bytes the program wrote with WriteFile, as text: UTF-8 when they are
    // valid UTF-8 (what most programs write now, a character cut short at
    // the end allowed), else the ANSI code page. (A console shows them in
    // its own output code page, which the recording does not say; ANSI is
    // the guess.)
    static qstring bytes_to_utf8(const uint8_t *p, size_t n)
    {
        qstring s((const char *)p, n);
        if ( valid_utf8(s.c_str(), n) )
            return s;
        if ( const size_t tail = utf8_cut_tail(p, n); tail != 0 && valid_utf8(s.c_str(), n - tail) )
        {
            qstring out((const char *)p, n - tail);
            out.append(REPLACEMENT);
            return out;
        }
        const int wn = MultiByteToWideChar(CP_ACP, 0, s.c_str(), (int)n, nullptr, 0);
        if ( wn <= 0 )
            return s;
        std::wstring w((size_t)wn, L'\0');
        MultiByteToWideChar(CP_ACP, 0, s.c_str(), (int)n, w.data(), wn);
        qstring out;
        utf16_utf8(&out, w.c_str(), wn);
        return out;
    }

    static qstring utf16_to_utf8(const uint8_t *p, size_t nbytes)
    {
        std::wstring w(nbytes / 2, L'\0');
        memcpy(w.data(), p, (nbytes / 2) * 2);
        qstring out;
        if ( !w.empty() )
            utf16_utf8(&out, w.c_str(), (int)w.size());
        return out;
    }

    bool collect_terminal(TraceManager *mgr, std::vector<TermChunk> *out, bool *cancelled, qstring *error)
    {
        out->clear();
        *cancelled = false;
        if ( mgr == nullptr || !mgr->is_active() || mgr->backend() == nullptr )
        {
            *error = "The terminal output is only available while replaying a trace.";
            return false;
        }
        ITraceBackend *b = mgr->backend();
        const bool is64 = b->info().is64;
        const size_t ptr = is64 ? 8 : 4;

        // KernelBase has the real functions; kernel32's are jumps to them,
        // so a call through kernel32 is caught there too. Older systems
        // without KernelBase's copies have only kernel32's.
        std::vector<ea_t> targets;
        std::map<ea_t, Api> api_at;
        for ( int a = 0; a < API_COUNT; a++ )
        {
            std::vector<ea_t> at = mgr->modules().resolve_function_pattern(
                qstring().sprnt("kernelbase!%s", API_NAMES[a]).c_str());
            if ( at.empty() )
                at = mgr->modules().resolve_function_pattern(qstring().sprnt("kernel32!%s", API_NAMES[a]).c_str());
            for ( ea_t ea : at )
                if ( api_at.emplace(ea, (Api)a).second )
                    targets.push_back(ea);
        }
        if ( targets.empty() )
        {
            *error = "The recording has no KernelBase or kernel32 write and read functions to watch.";
            return false;
        }

        std::vector<TermChunk> found;
        QueryResult qr = run_query("Finding what the program wrote to its terminal", [&](ProgressSink *sink)
        {
            QueryResult r;
            r.ran = true;
            // ---- the calls ---------------------------------------------------
            std::vector<CallEvent> calls;
            StageSink calls_stage(sink, 0, 70);
            QueryResult cr = b->query_calls(targets, PositionRange{}, &calls, &calls_stage);
            if ( !cr.ran || cr.cancelled )
                return cr;
            std::vector<TermCall> tc;
            for ( const CallEvent &e : calls )
            {
                auto it = api_at.find(e.target);
                if ( it == api_at.end() || !e.entry_pos.is_valid() )
                    continue;
                TermCall c;
                c.ev  = e;
                c.api = it->second;
                tc.push_back(c);
            }
            // A call made inside another one caught here on the same thread
            // (WriteFile on a console handle passing through a console
            // write) is the same text: only the outer one counts.
            std::sort(tc.begin(), tc.end(), [](const TermCall &x, const TermCall &y)
            {
                return x.ev.entry_pos < y.ev.entry_pos;
            });
            {
                std::map<uint32_t, Position> open_until;     // by thread: the outer call's return
                std::vector<TermCall> outer;
                for ( const TermCall &c : tc )
                {
                    auto o = open_until.find(c.ev.tid);
                    if ( o != open_until.end() && o->second.is_valid() && c.ev.entry_pos < o->second )
                        continue;
                    open_until[c.ev.tid] = c.ev.ret_pos;
                    outer.push_back(c);
                }
                tc.swap(outer);
            }
            if ( tc.empty() )
                return r;

            // ---- the arguments, at each callee's first instruction -----------
            std::vector<Position> entries;
            for ( const TermCall &c : tc )
                entries.push_back(c.ev.entry_pos);
            std::vector<ittd_regs> regs;
            StageSink regs_stage(sink, 70, 80);
            QueryResult rr = b->registers_at(entries, &regs, &regs_stage);
            if ( rr.cancelled )
            {
                r.cancelled = true;
                return r;
            }
            std::vector<MemAt> stack;
            for ( size_t i = 0; i < tc.size(); i++ )
            {
                if ( i >= regs.size() || (regs[i].have & ITTD_REGS_GP) == 0 )
                    continue;
                const ittd_regs &g = regs[i];
                if ( is64 )
                {
                    tc[i].arg[0] = g.gp[ITTD_REG_RCX];
                    tc[i].arg[1] = g.gp[ITTD_REG_RDX];
                    tc[i].arg[2] = g.gp[ITTD_REG_R8];
                    tc[i].arg[3] = g.gp[ITTD_REG_R8 + 1];
                }
                else
                {
                    // stdcall: the return address, then the arguments.
                    MemAt m;
                    m.pos    = tc[i].ev.entry_pos;
                    m.addr   = (ea_t)(g.gp[ITTD_REG_RSP] + 4);
                    m.size   = 16;
                    m.offset = i * 16;
                    stack.push_back(m);
                }
            }
            std::vector<uint8_t> data, known;
            if ( !stack.empty() )
            {
                StageSink st(sink, 80, 82);
                b->read_memory_at(stack, &data, &known, &st);
                for ( const MemAt &m : stack )
                {
                    const size_t i = m.offset / 16;
                    for ( int k = 0; k < 4; k++ )
                    {
                        uint32_t v = 0;
                        memcpy(&v, data.data() + m.offset + k * 4, 4);
                        tc[i].arg[k] = v;
                    }
                }
            }

            // ---- which handles are the standard ones -------------------------
            // RTL_USER_PROCESS_PARAMETERS' StandardInput, Output and Error,
            // through the TEB and PEB of the first call's thread, at the
            // first call and at the last (a program can open a console or
            // change them on the way).
            std::set<uint64_t> std_in, std_out, std_err;
            {
                CursorPtr cur = b->make_cursor();
                for ( size_t pick : { (size_t)0, tc.size() - 1 } )
                {
                    if ( cur == nullptr || pick >= regs.size() || !cur->seek(tc[pick].ev.entry_pos) )
                        continue;
                    auto read_ptr = [&](uint64_t at, uint64_t *v)
                    {
                        *v = 0;
                        std::vector<uint8_t> kn;
                        return at != 0 && cur->read_memory((ea_t)at, v, ptr, &kn) == ptr;
                    };
                    // The thread's TEB, from the threads alive there (Microsoft
                    // TTD's registers carry no segment bases, and its
                    // whole-recording thread list no TEBs); the 32-bit one
                    // for a 32-bit program.
                    uint64_t teb = is64 ? regs[pick].gs_base : regs[pick].fs_base;
                    for ( const ThreadInfo &t : cur->live_threads() )
                        if ( t.tid == tc[pick].ev.tid )
                        {
                            const ea_t tt = is64 ? t.teb : (t.teb32 != 0 ? t.teb32 : t.teb);
                            if ( tt != 0 )
                                teb = (uint64_t)tt;
                        }
                    uint64_t peb = 0, params = 0, h = 0;
                    if ( !read_ptr(teb + (is64 ? 0x60 : 0x30), &peb)
                      || !read_ptr(peb + (is64 ? 0x20 : 0x10), &params) )
                        continue;
                    const uint64_t first = params + (is64 ? 0x20 : 0x18);
                    if ( read_ptr(first, &h) && h != 0 )
                        std_in.insert(h);
                    if ( read_ptr(first + ptr, &h) && h != 0 )
                        std_out.insert(h);
                    if ( read_ptr(first + 2 * ptr, &h) && h != 0 )
                        std_err.insert(h);
                }
            }

            // ---- the text ------------------------------------------------------
            // Writes are read at the call; reads at the return, with the count
            // the call stored through its fourth argument.
            std::vector<size_t> keep;
            std::vector<TermStream> stream(tc.size(), TermStream::Out);
            for ( size_t i = 0; i < tc.size(); i++ )
            {
                const uint64_t h = tc[i].arg[0];
                const Api a = tc[i].api;
                if ( api_reads(a) )
                {
                    if ( !(std_in.count(h) || api_console(a)) || !tc[i].ev.ret_pos.is_valid() || tc[i].arg[3] == 0 )
                        continue;
                    stream[i] = TermStream::In;
                }
                // Output before error: a handle that is both (Sogen gives the
                // two streams one console handle, 0x80800008) is output.
                else if ( std_out.count(h) )
                    stream[i] = TermStream::Out;
                else if ( std_err.count(h) )
                    stream[i] = TermStream::Err;
                else if ( api_console(a) )
                    stream[i] = TermStream::Out;
                else
                    continue;
                if ( tc[i].arg[1] == 0 )
                    continue;
                keep.push_back(i);
            }
            // The counts of the reads.
            std::vector<uint64_t> length(tc.size(), 0);
            {
                std::vector<MemAt> counts;
                for ( size_t i : keep )
                {
                    if ( !api_reads(tc[i].api) )
                    {
                        length[i] = tc[i].arg[2];
                        continue;
                    }
                    MemAt m;
                    m.pos    = tc[i].ev.ret_pos;
                    m.addr   = (ea_t)tc[i].arg[3];
                    m.size   = 4;
                    m.offset = counts.size() * 4;
                    counts.push_back(m);
                }
                if ( !counts.empty() )
                {
                    StageSink st(sink, 82, 86);
                    b->read_memory_at(counts, &data, &known, &st);
                    size_t k = 0;
                    for ( size_t i : keep )
                        if ( api_reads(tc[i].api) )
                        {
                            uint32_t v = 0;
                            memcpy(&v, data.data() + k * 4, 4);
                            length[i] = v;
                            k++;
                        }
                }
            }
            std::vector<MemAt> texts;
            std::vector<size_t> text_of;
            size_t total = 0;
            for ( size_t i : keep )
            {
                uint64_t n = length[i] * (api_wide(tc[i].api) ? 2 : 1);
                if ( n == 0 )
                    continue;
                MemAt m;
                m.pos    = api_reads(tc[i].api) ? tc[i].ev.ret_pos : tc[i].ev.entry_pos;
                m.addr   = (ea_t)tc[i].arg[1];
                m.size   = (size_t)std::min<uint64_t>(n, TERM_CALL_MAX);
                m.offset = total;
                total += m.size;
                texts.push_back(m);
                text_of.push_back(i);
            }
            StageSink text_stage(sink, 86, 100);
            QueryResult tr = b->read_memory_at(texts, &data, &known, &text_stage);
            if ( tr.cancelled )
                r.cancelled = true;
            for ( size_t k = 0; k < texts.size(); k++ )
            {
                const size_t i = text_of[k];
                const MemAt &m = texts[k];
                if ( m.offset + m.size > data.size() )
                    break;
                // The bytes the recording knows, up to the first it does not.
                size_t n = 0;
                while ( n < m.size && known[m.offset + n] != ITTD_KNOWN_NO )
                    n++;
                TermChunk c;
                c.pos    = api_reads(tc[i].api) ? tc[i].ev.ret_pos : tc[i].ev.pos.is_valid() ? tc[i].ev.pos
                                                                                       : tc[i].ev.entry_pos;
                c.stream = stream[i];
                c.tid    = tc[i].ev.tid;
                c.site   = tc[i].ev.site;
                c.api    = API_NAMES[tc[i].api];
                c.cut    = n < length[i] * (api_wide(tc[i].api) ? 2 : 1);
                c.text   = without_nuls(api_wide(tc[i].api) ? utf16_to_utf8(data.data() + m.offset, n)
                                                            : bytes_to_utf8(data.data() + m.offset, n));
                found.push_back(std::move(c));
            }
            std::stable_sort(found.begin(), found.end(), [](const TermChunk &x, const TermChunk &y)
            {
                return x.pos < y.pos;
            });
            return r;
        });
        if ( !qr.ran )
        {
            *error = query_error(mgr, b, qr, "The replay session ended during the search.",
                                 "This recording's backend cannot list calls.");
            return false;
        }
        *cancelled = qr.cancelled;
        *out = std::move(found);
        return true;
    }
}
