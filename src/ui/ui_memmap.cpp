// The reconstructed memory map: the change timeline, the map at the playhead,
// and re-reading memory from the recording.
#include "ui/ui.h"
#include "core/diag.h"
#include "ui/names.h"
#include "plugin/settings.h"

#include <expr.hpp>

namespace idattd
{
    //=======================================================================
    // MemoryTimelineChooser
    //=======================================================================
    static const int   g_mm_widths[] = { 16, 8, 11, 18, 20, 11, 32, 32, 80 };
    static const char *g_mm_header[] = { "Position", "Thread", "Change",
                                         "Base", "Size", "Protection",
                                         "Requested by", "API", "Call chain" };

    // NtFreeVirtualMemory's "protection" argument is really its free type.
    static const uint32_t MEM_RELEASE_BIT  = 0x8000;
    static const uint32_t MEM_DECOMMIT_BIT = 0x4000;

    MemoryTimelineChooser::MemoryTimelineChooser(TraceManager *mgr, std::vector<RegionChange> &&rows)
        : ListingChooser(mgr, 0, qnumber(g_mm_widths), g_mm_widths, g_mm_header, nullptr, std::move(rows))
    {
        set_unique_title(qstring().sprnt("TTD memory timeline [%d]", (int)m_rows.size()));
    }

    void idaapi MemoryTimelineChooser::get_row(qstrvec_t *cols, int * /*icon*/,
                                          chooser_item_attrs_t * /*attrs*/, size_t n) const
    {
        if ( row(n) == nullptr )
            return;
        const RegionChange &c = *row(n);
        cols->at(0) = format_position(c.pos);
        cols->at(1).sprnt("0x%X", c.tid);

        qstring what = change_name(c.kind);
        // A call on another process is left out of this process's map, but
        // that it happened is worth showing.
        if ( c.other_process )
            what.append(" (other process)");
        cols->at(2) = what;

        cols->at(3).sprnt("0x%llX", (uint64_t)c.base);
        if ( c.size == 0 )
            cols->at(4) = "whole region";
        else
            cols->at(4).sprnt("0x%llX", c.size);
        // Not exact: the kernel's out-parameters were not in the recording, so
        // the caller's request was rounded out to pages. A floor on the real
        // region, never an overstatement.
        if ( !c.exact )
            cols->at(4).append(" (at least)");

        if ( c.kind == RC_FREE )
            cols->at(5) = (c.protect & MEM_RELEASE_BIT) != 0 ? "release"
                        : (c.protect & MEM_DECOMMIT_BIT) != 0 ? "decommit" : "";
        else if ( c.kind == RC_UNMAPVIEW )
            cols->at(5) = "";
        else
            cols->at(5) = protection_text(c.protect);

        // Who wanted the memory, and the API they called. The instruction that
        // invoked the syscall is nearly always an unnamed helper in the stub's
        // DLL, so it is not a column; double-click travels there, with the
        // whole stack live.
        ea_t origin = chain_origin(m_mgr, c);
        cols->at(6) = origin != BADADDR ? described(origin) : qstring();
        // The system call itself. Where it was made from matters only when
        // that is not its own ntdll stub (an inline syscall, which a stub's
        // name would hide): a stub is a named export, an inline syscall
        // instruction sits inside some function with no name of its own.
        const char *sys = mapcall_name(c.syscall);
        if ( sys == nullptr )
            cols->at(7) = c.api != BADADDR ? described(c.api) : qstring();
        else if ( c.api == BADADDR || has_name(get_flags(c.api)) )
            cols->at(7) = sys;
        else
            cols->at(7).sprnt("%s (inline, at %s)", sys, described(c.api).c_str());
        // Every recorded frame, innermost first. One call the program makes
        // (loading a DLL, its malloc) can be behind dozens of changes that
        // "Requested by" attributes alike; the library frames inside it, and
        // the program's frames beyond it, are what tell them apart.
        for ( uint8_t k = 0; k < c.chain_n; k++ )
        {
            if ( c.chain[k] == BADADDR )
                continue;
            if ( !cols->at(8).empty() )
                cols->at(8).append(" <- ");
            cols->at(8).append(described(c.chain[k]));
        }
    }

    const qstring &MemoryTimelineChooser::described(ea_t ea) const
    {
        const size_t names = get_nlist_size();
        if ( names != m_namesSeen )
        {
            m_described.clear();
            m_namesSeen = names;
        }
        auto it = m_described.find(ea);
        if ( it == m_described.end() )
            it = m_described.emplace(ea, describe_address(m_mgr, ea)).first;
        return it->second;
    }

    ea_t idaapi MemoryTimelineChooser::get_ea(size_t n) const
    {
        if ( n >= m_rows.size() )
            return BADADDR;
        // Follow what the row names: the code that asked for the memory.
        ea_t origin = chain_origin(m_mgr, m_rows[n]);
        return origin != BADADDR ? origin : m_rows[n].pc;
    }

    //=======================================================================
    // Re-read memory from the recording
    //=======================================================================
    int idaapi RereadHandler::activate(action_activation_ctx_t *ctx)
    {
        if ( mgr() == nullptr || !mgr()->is_active() )
        {
            warning("Re-reading memory is only possible while replaying a trace.");
            return 1;
        }

        // A selection in the view the action came from (instructions in the
        // disassembly, bytes in the hex view), else ask (the menu, nothing
        // selected).
        TWidget *view = ctx != nullptr ? ctx->widget : nullptr;
        ea_t lo = BADADDR, hi = BADADDR;
        if ( !read_range_selection(view, &lo, &hi) || lo >= hi )
        {
            ea_t here = ctx != nullptr && ctx->cur_ea != BADADDR ? ctx->cur_ea : get_screen_ea();
            if ( here == BADADDR )
            {
                warning("Put the cursor on an address, or select a range, first.");
                return 1;
            }
            // Default to the enclosing function, else a page, clipped to the
            // cursor's segment.
            lo = here;
            hi = here + 0x1000;
            segment_info_t si;
            if ( get_segment_info(&si, here) )
            {
                func_entry_info_t fi;
                if ( get_func_entry_info(&fi, here) && fi.end_ea > fi.start_ea )
                {
                    lo = fi.start_ea;
                    hi = fi.end_ea;
                }
                if ( hi > si.end_ea )
                    hi = si.end_ea;
            }

            static const char form[] =
                "TTD re-read memory\n"
                "\n"
                "Discard what IDA has cached for this range, rebuild it from the\n"
                "recording, and disassemble it again.\n"
                "\n"
                "  <~S~tart:$::16::>\n"
                "  <~E~nd:$::16::>\n"
                "\n";
            if ( ask_form(form, &lo, &hi) <= 0 )
                return 1;
        }

        if ( lo >= hi )
        {
            warning("The end address must be above the start address.");
            return 1;
        }

        size_t got = mgr()->reread_range(lo, hi);
        msg("[ida-ttd] re-read %a..%a: %d byte(s) recovered from recorded "
            "writes.\n", lo, hi, (int)got);
        refresh_idaview_anyway();
        return 1;
    }

    //=======================================================================
    // Memory map actions
    //=======================================================================
    // Build the change timeline if this database has none yet, asking first
    // since it replays the whole recording. False when there is none after.
    static bool ensure_timeline(TraceManager *mgr, const char *declined_note)
    {
        MemoryMap &map = mgr->memmap_for_update();
        if ( !map.empty() )
            return true;

        qstring q;
        q.sprnt("Reconstructing the memory map replays the whole recording "
                "once, watching every call that allocates, protects or frees "
                "memory.\n\n"
                "That can take a while on a large trace. It is saved in the "
                "database afterwards, so this is paid once.%s\n\n"
                "Build it now?", declined_note);
        if ( ask_yn(ASKBTN_YES, "%s", q.c_str()) != ASKBTN_YES )
            return false;

        // The session's map, which IDA's segments and the scripts read too;
        // saved and handed to IDA there.
        bool cancelled = false;
        qstring err;
        if ( !session_memory_map(mgr, false, &cancelled, &err) )
        {
            if ( mgr->is_active() && !err.empty() && err.find("could not be built") != qstring::npos )
                warning("The memory map could not be built for this recording.\n\n"
                        "For a Microsoft TTD trace this happens when ntdll's export "
                        "table was never read during recording; for another kind of "
                        "recording, its backend may not record the memory map. The "
                        "output window has the details.");
            else if ( !err.empty() )
                warning("The memory map was not built: %s.", err.c_str());
            return false;
        }
        if ( mgr->memmap_for_update().empty() )
        {
            info("The recording made no memory allocations, protection changes "
                 "or frees that could be recovered.");
            return false;
        }
        return true;
    }

    int idaapi MemoryTimelineHandler::activate(action_activation_ctx_t *)
    {
        if ( mgr() == nullptr || !mgr()->is_active() )
        {
            warning("The memory timeline is only available while replaying a trace.");
            return 1;
        }
        if ( !ensure_timeline(mgr(), "") )
            return 1;

        const MemoryMap &map = mgr()->memmap();
        std::vector<RegionChange> rows;
        rows.reserve(map.size());
        for ( size_t i = 0; i < map.size(); i++ )
            rows.push_back(map.at(i));

        MemoryTimelineChooser *ch = new MemoryTimelineChooser(mgr(), std::move(rows));
        ch->choose();
        return 1;
    }

    int idaapi MemoryMapHandler::activate(action_activation_ctx_t *)
    {
        if ( mgr() == nullptr || !mgr()->is_active() )
        {
            warning("The memory map is only available while replaying a trace.");
            return 1;
        }
        // Without the timeline the map still has modules, stacks and the PEB,
        // just not the program's allocations.
        ensure_timeline(mgr(), "\n\nWithout it, the map shows the modules, "
                               "stacks and the PEB, but nothing the program "
                               "allocated.");
        if ( find_widget(MemoryMapChooser::TITLE) != nullptr )
        {
            MemoryMapChooser::refresh_open();
            activate_widget(find_widget(MemoryMapChooser::TITLE), true);
            return 1;
        }
        MemoryMapChooser *ch = new MemoryMapChooser(mgr());
        // Opened on the instruction pointer's region.
        ch->get_count();
        ch->open();
        return 1;
    }

    //=======================================================================
    // MemoryMapChooser: the map at the playhead
    //=======================================================================
    const char *const MemoryMapChooser::TITLE = "TTD memory map";

    // The SDK cannot say; Qt's palette can (scripts/ida_ttd_qt.py). Asked
    // once: the theme changes only with a restart.
    static bool theme_is_dark()
    {
        static int dark = -1;
        if ( dark < 0 )
        {
            dark = 0;
            extlang_object_t py = find_extlang_by_name("Python");
            idc_value_t rv;
            qstring err;
            if ( py != nullptr && py->eval_snippet != nullptr && py->eval_expr != nullptr
              && py->eval_snippet("import ida_ttd_qt\n", &err)
              && py->eval_expr(&rv, BADADDR, "ida_ttd_qt.theme_is_dark()", &err)
              && rv.vtype == VT_LONG )
            {
                dark = rv.num != 0 ? 1 : 0;
            }
        }
        return dark == 1;
    }

    static const int   g_am_widths[] = { 16, 16, 10, 12, 8, 36, 16 };
    static const char *g_am_header[] = { "Base", "End", "Size", "Protection",
                                         "Type", "Use", "Allocated at" };

    // The open listing (there is one at most: it has a fixed title), for
    // refresh_open to move its selection.
    static MemoryMapChooser *g_openMap = nullptr;

    MemoryMapChooser::MemoryMapChooser(TraceManager *mgr)
        : ListingChooser(mgr, CH_CAN_EDIT | CH_CAN_REFRESH | CH_FORCE_DEFAULT, qnumber(g_am_widths),
                         g_am_widths, g_am_header, TITLE)
    {
        popup_names[POPUP_EDIT]    = "Travel to where it was allocated";
        popup_names[POPUP_REFRESH] = "Refresh";
    }

    const void *MemoryMapChooser::get_obj_id(size_t *len) const
    {
        *len = strlen(TITLE);
        return TITLE;
    }

    ssize_t MemoryMapChooser::open()
    {
        // Before choose(): if IDA does not open the listing it deletes this
        // object, and the destructor clears the pointer again.
        g_openMap = this;
        return choose(m_pcRow != NO_SELECTION ? m_pcRow : 0);
    }

    MemoryMapChooser::~MemoryMapChooser()
    {
        if ( g_openMap == this )
            g_openMap = nullptr;
    }

    void MemoryMapChooser::rebuild()
    {
        if ( m_mgr == nullptr || !m_mgr->is_active() )
        {
            m_rows.clear();
            m_at = Position::none();
            m_pcRow = NO_SELECTION;
            return;
        }
        Position now = m_mgr->current_position();
        size_t map_size = m_mgr->memmap().size();
        if ( now.is_valid() && now == m_at && map_size == m_mapSize )
            return;
        // Rebuilt from the session being replayed, a fork's after a switch.
        std::vector<AddressRegion> rows;
        address_space_at(m_mgr, &rows);
        restamp(std::move(rows));
        m_at      = now;
        m_mapSize = map_size;

        // The region the instruction pointer is in. The rows are sorted by
        // base and do not overlap, but a reserved row can hold committed
        // ones: the innermost (last) match wins.
        m_pcRow = NO_SELECTION;
        const ea_t pc = m_mgr->current_pc_ea();
        if ( pc != BADADDR )
            for ( size_t i = 0; i < m_rows.size(); i++ )
                if ( pc >= m_rows[i].base && pc < m_rows[i].end() )
                    m_pcRow = (ssize_t)i;
        // The listing opens on that row, so it is followed already.
        if ( m_followedBase == BADADDR && m_pcRow != NO_SELECTION )
            m_followedBase = m_rows[(size_t)m_pcRow].base;
    }

    void MemoryMapChooser::refresh_open()
    {
        if ( find_widget(TITLE) == nullptr )
            return;
        refresh_chooser(TITLE);
        // Move the selection to the instruction pointer's region, but only
        // when it entered another one: within a region the user's own
        // selection stays where they put it.
        MemoryMapChooser *ch = g_openMap;
        if ( ch == nullptr )
            return;
        ch->get_count();        // rebuilds for the new position
        const ssize_t n = ch->m_pcRow;
        if ( n == NO_SELECTION )
            return;
        const ea_t base = ch->m_rows[(size_t)n].base;
        if ( base == ch->m_followedBase )
            return;
        ch->m_followedBase = base;
        // The SDK moves an open listing's cursor through a second chooser
        // with the same get_obj_id: choose() finds the open one, moves its
        // cursor (CH_FORCE_DEFAULT), deletes the second and returns
        // ALREADY_EXISTS. Never pass the open chooser itself: IDA takes
        // over what it is given, the open listing lost its chooser, and IDA
        // crashed drawing it.
        MemoryMapChooser *at = new MemoryMapChooser(ch->m_mgr);
        at->get_count();
        diag("memory map: following to row %d", (int)n);
        const ssize_t r = at->choose(n);
        // Not expected; but if IDA opened it after all, it is the listing now.
        if ( r == 0 )
            g_openMap = at;
        diag("memory map: followed (%d)", (int)r);
    }

    // IDA asks for the count first whenever it redraws, so the rows follow
    // the playhead from here; rebuild() is a cache refresh, hence the cast.
    size_t idaapi MemoryMapChooser::get_count() const
    {
        const_cast<MemoryMapChooser *>(this)->rebuild();
        return m_rows.size();
    }

    void idaapi MemoryMapChooser::get_row(qstrvec_t *cols, int *,
                                          chooser_item_attrs_t *attrs, size_t n) const
    {
        if ( row(n) == nullptr )
            return;
        const AddressRegion &r = *row(n);
        cols->at(0).sprnt("0x%llX", (uint64_t)r.base);
        cols->at(1).sprnt("0x%llX", (uint64_t)r.end());
        cols->at(2).sprnt("0x%llX", r.size);
        if ( r.reserved )
            cols->at(3) = "reserved";
        else if ( r.protect != 0 )
            cols->at(3) = protection_text(r.protect);
        cols->at(4) = region_type_name(r.type);
        cols->at(5) = r.use;
        if ( r.since.is_valid() )
            cols->at(6) = format_position(r.since);

        // What this view is most often opened to find.
        if ( attrs != nullptr && !r.reserved && r.type != ITTD_REGION_IMAGE )
        {
            uchar perm = protection_perm(r.protect);
            if ( (perm & SEGPERM_EXEC) != 0 && (perm & SEGPERM_WRITE) != 0 )
                attrs->flags |= CHITEM_BOLD;
        }
        // Colors are 0xBBGGRR. The region being executed is green even when it
        // is also code outside the modules: the row can have only one color.
        if ( attrs != nullptr && (ssize_t)n == m_pcRow )
            attrs->color = theme_is_dark() ? 0x2A5C2A : 0xC0F0C0;
        else if ( attrs != nullptr && settings().memmap_flag_code && is_code_outside_modules(r) )
            attrs->color = theme_is_dark() ? 0x2A2A5C : 0xC8D2FF;   // muted red
    }

    ea_t idaapi MemoryMapChooser::get_ea(size_t n) const
    {
        return n < m_rows.size() ? m_rows[n].base : BADADDR;
    }

    static const int AM_COL_ALLOCATED = 6;      // "Allocated at"

    // Double-click: on "Allocated at", travel there (as Ctrl+E); anywhere
    // else, go to the region.
    chooser_t::cbret_t idaapi MemoryMapChooser::enter(size_t n)
    {
        if ( n >= m_rows.size() )
            return cbret_t(n, NOTHING_CHANGED);
        if ( chooser_current_column(TITLE) == AM_COL_ALLOCATED )
            return edit(n);
        jumpto(m_rows[n].base);
        return cbret_t(n, NOTHING_CHANGED);
    }

    chooser_t::cbret_t idaapi MemoryMapChooser::edit(size_t n)
    {
        if ( n >= m_rows.size() )
            return cbret_t(n, NOTHING_CHANGED);
        if ( !m_rows[n].since.is_valid() )
        {
            info("The recording does not say where this region was made: the "
                 "kernel made it, or it existed before the recording started.");
            return cbret_t(n, NOTHING_CHANGED);
        }
        travel_to(m_mgr, m_rows[n].since, m_made);
        return cbret_t(n, NOTHING_CHANGED);
    }

    // Asked for, so rebuilt even at the same position.
    chooser_t::cbret_t idaapi MemoryMapChooser::refresh(ssize_t n)
    {
        m_at = Position::none();
        rebuild();
        return cbret_t(n, ALL_CHANGED);
    }
}
