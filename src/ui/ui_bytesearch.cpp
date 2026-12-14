// Find bytes: every address a series of bytes appeared at in the recording,
// and where it was first seen.
#include "ui/ui.h"
#include "ui/names.h"

namespace idattd
{
    //=======================================================================
    // ByteHitChooser
    //=======================================================================
    static const int   g_bh_widths[] = { 18, 16, 36, 28, 40 };
    static const char *g_bh_header[] = { "Address", "First seen", "Match", "Written by", "Found in" };

    // The matched bytes as hex, then as text when they read as one (ASCII,
    // or UTF-16 with every second byte zero); "..." when the pattern was
    // longer than what the backend keeps.
    static qstring match_text(const ByteHit &h, size_t pattern_len)
    {
        qstring s;
        for ( size_t i = 0; i < h.match.size(); i++ )
            s.cat_sprnt(i == 0 ? "%02X" : " %02X", h.match[i]);
        if ( pattern_len > h.match.size() )
            s.append(" ...");
        auto printable = [](uint8_t c) { return c >= 0x20 && c < 0x7F; };
        bool ascii = !h.match.empty(), wide = h.match.size() >= 2 && h.match.size() % 2 == 0;
        for ( size_t i = 0; i < h.match.size(); i++ )
        {
            ascii = ascii && printable(h.match[i]);
            wide  = wide && (i % 2 == 0 ? printable(h.match[i]) : h.match[i] == 0);
        }
        qstring t;
        for ( size_t i = 0; i < h.match.size(); i += wide ? 2 : 1 )
            t.append((char)h.match[i]);
        if ( wide )
            s.cat_sprnt("  L\"%s\"", t.c_str());
        else if ( ascii )
            s.cat_sprnt("  \"%s\"", t.c_str());
        return s;
    }

    ByteHitChooser::ByteHitChooser(TraceManager *mgr, const qstring &what, size_t pattern_len,
                                   std::vector<ByteHit> &&hits)
        : ListingChooser(mgr, CH_CAN_DEL, qnumber(g_bh_widths), g_bh_widths, g_bh_header, nullptr,
                         std::move(hits)),
          m_patternLen(pattern_len)
    {
        set_unique_title(qstring().sprnt("TTD bytes %s [%d]", what.c_str(), (int)m_rows.size()));
    }

    void idaapi ByteHitChooser::get_row(qstrvec_t *cols, int *, chooser_item_attrs_t *, size_t n) const
    {
        if ( row(n) == nullptr )
            return;
        const ByteHit &h = *row(n);
        cols->at(0).sprnt("0x%llX", (uint64_t)h.address);
        cols->at(1) = format_position(h.first);
        cols->at(2) = match_text(h, m_patternLen);
        cols->at(3) = h.writer_ip != BADADDR ? func_offset_name(h.writer_ip) : qstring();
        cols->at(4) = byte_hit_source(h);
    }

    ea_t idaapi ByteHitChooser::get_ea(size_t n) const
    {
        return n < m_rows.size() ? m_rows[n].address : BADADDR;
    }

    // To where the bytes were first seen, showing them in the hex view when
    // one is open.
    chooser_t::cbret_t idaapi ByteHitChooser::enter(size_t n)
    {
        if ( n < m_rows.size() )
            if ( listing_is_current(m_made) )
                travel_and_show_bytes(m_mgr, m_rows[n].first, m_rows[n].address);
        return cbret_t(n, NOTHING_CHANGED);
    }

    //=======================================================================
    // ByteSearchHandler
    //=======================================================================
    // The hex of the selected bytes, as the database (or the debugger's
    // memory) holds them now; empty without a selection of 1..256 bytes.
    static qstring selected_bytes(action_activation_ctx_t *ctx)
    {
        ea_t lo = BADADDR, hi = BADADDR;
        if ( ctx == nullptr || !ctx->has_flag(ACF_HAS_SELECTION)
          || !read_range_selection(ctx->widget, &lo, &hi) || lo >= hi || hi - lo > BYTE_PATTERN_MAX )
            return qstring();
        std::vector<uint8_t> buf(size_t(hi - lo));
        if ( get_bytes(buf.data(), buf.size(), lo, GMB_READALL) != (ssize_t)buf.size() )
            return qstring();
        qstring s;
        for ( size_t i = 0; i < buf.size(); i++ )
            s.cat_sprnt(i == 0 ? "%02X" : " %02X", buf[i]);
        return s;
    }

    static bool backend_searches_bytes(TraceManager *mgr)
    {
        return mgr != nullptr && mgr->is_active() && mgr->backend() != nullptr
            && mgr->backend()->capabilities().byte_search;
    }

    action_state_t idaapi ByteSearchHandler::update(action_update_ctx_t *)
    {
        return backend_searches_bytes(mgr()) ? AST_ENABLE : AST_DISABLE;
    }

    int idaapi ByteSearchHandler::activate(action_activation_ctx_t *ctx)
    {
        if ( mgr() == nullptr || !mgr()->is_active() )
        {
            warning("Searching for bytes is only available while replaying a trace.");
            return 1;
        }

        static const char form[] =
            "TTD byte search\n"
            "\n"
            "\n"
            "<~F~ind:q::50::>\n"
            "\n"
            "<##As##~H~ex bytes, ?? for any byte:R>\n"
            "<~T~ext:R>\n"
            "<~U~TF-16 text:R>>\n"
            "\n"
            "<##Also search##~D~ata the system wrote (file reads, syscall results):C>\n"
            "<~O~verwritten system data, Microsoft TTD only (slow):C>>\n"
            "\n"
            "<##Check each page##~E~very time it is written (finds everything):R>\n"
            "<~4~096 times, then less and less often:R>\n"
            "<~2~56 times, then less and less often:R>\n"
            "<~1~6 times, then less and less often (quickest):R>>\n"
            "\n";

        static qstring text;
        static ushort  kind  = 0;
        static ushort  also  = 1;     // bit 0 system data, bit 1 overwritten too
        static ushort  often = 0;
        // Selected bytes are what to look for.
        qstring sel = selected_bytes(ctx);
        if ( !sel.empty() )
        {
            text = sel;
            kind = 0;
        }
        ByteSearchRequest req;
        for ( ;; )
        {
            if ( ask_form(form, &text, &kind, &also, &often) <= 0 )
                return 1;
            qstring err;
            const PatternKind pk = kind == 1 ? PatternKind::Ascii
                                 : kind == 2 ? PatternKind::Utf16
                                 :             PatternKind::Hex;
            if ( parse_byte_pattern(text.c_str(), pk, &req, &err) )
                break;
            warning("%s", err.c_str());
        }
        static const uint32_t checks[] = { 0, 4096, 256, 16 };
        req.checks_per_page = checks[often < qnumber(checks) ? often : 0];
        // Overwritten system data is a part of what the system wrote.
        req.flags = depth_flags((also & 2) != 0 ? SearchDepth::Thorough
                              : (also & 1) != 0 ? SearchDepth::Normal
                              :                   SearchDepth::Quick);

        std::vector<ByteHit> hits;
        bool truncated = false, cancelled = false;
        qstring err;
        if ( !search_bytes(mgr(), req, &hits, &truncated, &cancelled, &err) )
        {
            warning("%s", err.c_str());
            return 1;
        }
        const qstring what = kind == 0 ? byte_pattern_text(req)
                                       : qstring().sprnt(kind == 2 ? "L\"%s\"" : "\"%s\"", text.c_str());
        msg("[ida-ttd] byte search for %s: %d address(es)%s%s.\n", what.c_str(), (int)hits.size(),
            truncated ? " (address limit reached, results are partial)" : "",
            cancelled ? " (stopped early)" : "");
        if ( hits.empty() )
        {
            info(cancelled ? "The search was stopped before it found those bytes."
                           : "Those bytes are nowhere in the recording's memory.");
            return 1;
        }
        ByteHitChooser *ch = new ByteHitChooser(mgr(), what, req.pattern.size(), std::move(hits));
        ch->choose();
        return 1;
    }
}
