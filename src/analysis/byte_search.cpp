#include "analysis/byte_search.h"
#include "analysis/query_runner.h"
#include "debugger/trace_manager.h"

namespace idattd
{
    static int hex_digit(char c)
    {
        if ( c >= '0' && c <= '9' )
            return c - '0';
        if ( c >= 'a' && c <= 'f' )
            return c - 'a' + 10;
        if ( c >= 'A' && c <= 'F' )
            return c - 'A' + 10;
        return -1;
    }

    // Hex bytes: words separated by spaces or commas, each "?" or "??" (any
    // byte) or a run of two-digit hex bytes and "??" pairs, any of them
    // optionally after "0x" or "\x" ("4D5A", "0x4D5A", "\x4D\x5A").
    static bool parse_hex(const char *text, ByteSearchRequest *req, qstring *error)
    {
        const char *p = text;
        while ( *p != '\0' )
        {
            while ( *p == ' ' || *p == ',' || *p == '\t' )
                p++;
            if ( *p == '\0' )
                break;
            const char *w = p;
            while ( *p != '\0' && *p != ' ' && *p != ',' && *p != '\t' )
                p++;
            qstring word(w, p - w);
            if ( word == "?" || word == "??" )
            {
                req->pattern.push_back(0);
                req->mask.push_back(0);
                continue;
            }
            for ( size_t i = 0; i < word.length(); i += 2 )
            {
                // A "0x" or "\x" before any byte: "0x4D5A", "\x4D\x5A". Where a
                // byte starts, 'x' is never its second digit, so this is
                // never a byte.
                if ( i + 2 < word.length() && (word[i] == '0' || word[i] == '\\')
                  && (word[i + 1] == 'x' || word[i + 1] == 'X') )
                {
                    i += 2;
                }
                if ( i + 1 >= word.length() )
                {
                    error->sprnt("'%s' is not whole bytes: give two hex digits a byte, \"??\" for any byte",
                                 word.c_str());
                    return false;
                }
                if ( word[i] == '?' && word[i + 1] == '?' )
                {
                    req->pattern.push_back(0);
                    req->mask.push_back(0);
                    continue;
                }
                const int hi = hex_digit(word[i]), lo = hex_digit(word[i + 1]);
                if ( hi < 0 || lo < 0 )
                {
                    error->sprnt("'%s' is not hex bytes", word.c_str());
                    return false;
                }
                req->pattern.push_back(uint8_t(hi << 4 | lo));
                req->mask.push_back(0xFF);
            }
        }
        return true;
    }

    bool parse_byte_pattern(const char *text, PatternKind kind, ByteSearchRequest *req, qstring *error)
    {
        req->pattern.clear();
        req->mask.clear();
        if ( text == nullptr || text[0] == '\0' )
        {
            *error = "Give the bytes or text to look for.";
            return false;
        }
        switch ( kind )
        {
            case PatternKind::Hex:
                if ( !parse_hex(text, req, error) )
                    return false;
                break;
            case PatternKind::Ascii:
                for ( const char *p = text; *p != '\0'; p++ )
                    req->pattern.push_back((uint8_t)*p);
                break;
            case PatternKind::Utf16:
            {
                qwstring w;
                if ( !utf8_utf16(&w, text) )
                {
                    *error = "The text is not valid UTF-8.";
                    return false;
                }
                for ( size_t i = 0; i < w.length(); i++ )
                {
                    req->pattern.push_back(uint8_t(w[i] & 0xFF));
                    req->pattern.push_back(uint8_t((w[i] >> 8) & 0xFF));
                }
                break;
            }
        }
        if ( req->mask.empty() )
            req->mask.assign(req->pattern.size(), 0xFF);
        if ( req->pattern.empty() )
        {
            *error = "Give the bytes or text to look for.";
            return false;
        }
        if ( req->pattern.size() > BYTE_PATTERN_MAX )
        {
            error->sprnt("The pattern is %d bytes; the most a search takes is %d.",
                         (int)req->pattern.size(), (int)BYTE_PATTERN_MAX);
            return false;
        }
        if ( std::find(req->mask.begin(), req->mask.end(), 0xFF) == req->mask.end() )
        {
            *error = "The pattern is only wildcards: at least one byte must be given.";
            return false;
        }
        return true;
    }

    qstring byte_pattern_text(const ByteSearchRequest &req)
    {
        qstring s;
        for ( size_t i = 0; i < req.pattern.size(); i++ )
        {
            if ( i != 0 )
                s.append(' ');
            if ( i < req.mask.size() && req.mask[i] == 0 )
                s.append("??");
            else
                s.cat_sprnt("%02X", req.pattern[i]);
        }
        return s;
    }

    uint32_t depth_flags(SearchDepth d)
    {
        switch ( d )
        {
            case SearchDepth::Quick:    return ITTD_BSEARCH_SKIP_SYSTEM;
            case SearchDepth::Thorough: return ITTD_BSEARCH_REREAD;
            case SearchDepth::Normal:
            default:                    return 0;
        }
    }

    qstring byte_hit_source(const ByteHit &h)
    {
        qstring s;
        auto add = [&](const char *w)
        {
            if ( !s.empty() )
                s.append(", ");
            s.append(w);
        };
        if ( h.writer_ip != BADADDR )
            add("a write");
        if ( (h.flags & ITTD_BSEARCH_FOUND_SYSTEM) != 0 )
            add("system data");
        if ( (h.flags & ITTD_BSEARCH_FOUND_IMAGE) != 0 )
            add("module image");
        if ( (h.flags & ITTD_BSEARCH_FOUND_START) != 0 )
            add("starting memory");
        return s;
    }

    bool search_bytes(TraceManager *mgr, const ByteSearchRequest &req, std::vector<ByteHit> *out,
                      bool *truncated, bool *cancelled, qstring *error)
    {
        out->clear();
        *truncated = false;
        *cancelled = false;
        if ( mgr == nullptr || !mgr->is_active() || mgr->backend() == nullptr )
        {
            *error = "Searching for bytes is only available while replaying a trace.";
            return false;
        }
        if ( req.pattern.empty() )
        {
            *error = "Give the bytes or text to look for.";
            return false;
        }
        ITraceBackend *backend = mgr->backend();
        QueryResult qr = run_query("Searching the recording for the bytes", [&](ProgressSink *p)
        {
            return backend->query_byte_search(req, out, p);
        });
        if ( !qr.ran )
        {
            *error = query_error(mgr, backend, qr, "The replay session ended during the search.",
                                 "This recording's backend cannot search for bytes.");
            return false;
        }
        *truncated = qr.truncated;
        *cancelled = qr.cancelled;
        return true;
    }
}
