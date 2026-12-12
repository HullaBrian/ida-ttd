#pragma once
// Finding a series of bytes in the recording: every address where it
// appeared in memory, with where it was first seen (ITraceBackend::
// query_byte_search; the matcher is common/byte_search.h).

#include "common/pch.h"
#include "core/backend.h"

namespace idattd
{
    class TraceManager;

    // How a pattern is typed.
    enum class PatternKind
    {
        Hex,        // "4D 5A ?? 00", "4D5A??00": "??" (or "?") for any byte
        Ascii,      // the text's bytes as typed (UTF-8)
        Utf16,      // the text as UTF-16LE, as Windows keeps wide strings
    };

    // What a search covers, from cheapest to most thorough. On Microsoft
    // TTD the third costs a seek per place (on test-sample.run: 1.1 s for
    // the first two, 8 s for the third).
    enum class SearchDepth
    {
        Quick,      // the program's writes and module images
        Normal,     // and what the system wrote (a file read, a syscall's answer)
        Thorough,   // and system data the program wrote over in place
    };

    // The pattern, longest a search takes.
    inline constexpr size_t BYTE_PATTERN_MAX = 256;

    // 'text' as 'kind' into req->pattern and req->mask. False with the reason
    // when it is empty, too long, malformed, or only wildcards.
    bool parse_byte_pattern(const char *text, PatternKind kind, ByteSearchRequest *req, qstring *error);

    // The pattern as hex, "??" for a wildcard: how a listing names it.
    qstring byte_pattern_text(const ByteSearchRequest &req);

    // The ITTD_BSEARCH_* flags of a depth.
    uint32_t depth_flags(SearchDepth d);

    // Where a hit was seen, in words: "a write", "system data", "module
    // image", "starting memory", joined with ", ".
    qstring byte_hit_source(const ByteHit &h);

    // Run the search behind a cancellable wait box. False when it could not
    // run, with the reason in 'error'; 'truncated' (the address limit) and
    // 'cancelled' leave 'out' holding what was found.
    bool search_bytes(TraceManager *mgr, const ByteSearchRequest &req, std::vector<ByteHit> *out,
                      bool *truncated, bool *cancelled, qstring *error);
}
