// The recording's syscalls: the listing and the action that opens it.
#include "ui/ui.h"
#include "debugger/apidecode.h"
#include "core/diag.h"
#include "plugin/settings.h"

namespace idattd
{
    //=======================================================================
    // SyscallChooser
    //=======================================================================
    static const int   g_sc_widths[] = { 16, 8, 30, 36, 100 };
    static const char *g_sc_header[] = { "Position", "Thread", "Syscall", "Result", "Arguments" };

    SyscallChooser::SyscallChooser(TraceManager *mgr, std::vector<SyscallEvent> &&calls,
                                   std::vector<qstring> &&decoded)
        : MultiListingChooser(mgr, CH_CAN_EDIT | CH_CAN_REFRESH, qnumber(g_sc_widths), g_sc_widths, g_sc_header,
                              nullptr, std::move(calls)),
          m_decoded(std::move(decoded))
    {
        popup_names[POPUP_EDIT]    = "Decode arguments";
        popup_names[POPUP_REFRESH] = "Rebuild from the recording";
        set_unique_title(qstring().sprnt("TTD syscalls [%d]", (int)m_rows.size()));
        reset_rows();
    }

    // A call without a decoding shows its registers instead. They are read
    // here, for every such call in one batch behind a wait box, and never
    // from get_row: IDA draws every row to sort or filter a list, and reading
    // the recording there froze the UI (a seek is ~17 ms on Microsoft TTD).
    // Not with syscalls_decode_all off: that is for recordings too large to
    // read every call of, registers included.
    void SyscallChooser::reset_rows()
    {
        m_decoded.resize(m_rows.size());
        if ( m_made.current() && settings().syscalls_decode_all )
            undecoded_syscall_arguments(m_mgr, m_rows, m_decoded, &m_args);
        else
            m_args.assign(m_rows.size(), std::nullopt);
    }

    void idaapi SyscallChooser::get_row(qstrvec_t *cols, int * /*icon*/,
                                        chooser_item_attrs_t *attrs, size_t n) const
    {
        if ( row(n) == nullptr )
            return;
        const SyscallEvent &c = *row(n);
        cols->at(0) = format_position(c.pos);
        if ( c.tid != 0 )
            cols->at(1).sprnt("0x%X", c.tid);
        if ( !c.name.empty() )
            cols->at(2) = c.name;
        else
            cols->at(2).sprnt("syscall 0x%X", c.number);

        // NTSTATUS (nearly all are Nt* calls); failures in the error color.
        uint32_t st = (uint32_t)c.result;
        const char *sn = c.result <= 0xFFFFFFFFull ? ntstatus_name(st) : nullptr;
        if ( sn != nullptr )
            cols->at(3).sprnt("0x%08X %s", st, sn);
        else
            cols->at(3).sprnt("0x%llX", (uint64_t)c.result);
        if ( c.result <= 0xFFFFFFFFull && (st & 0xC0000000u) == 0xC0000000u && attrs != nullptr )
            attrs->color = 0xC0C0FF;     // BGR: light red

        if ( !m_decoded[n].empty() )
        {
            cols->at(4) = m_decoded[n];
            return;
        }
        const std::optional<SyscallArgs> &a = m_args[n];
        if ( a.has_value() )
            cols->at(4).sprnt("r10=0x%llX, rdx=0x%llX, r8=0x%llX, r9=0x%llX",
                              (uint64_t)(*a)[0], (uint64_t)(*a)[1],
                              (uint64_t)(*a)[2], (uint64_t)(*a)[3]);
        else
            cols->at(4) = "(not read; Ctrl+E decodes it)";
    }

    // The selected calls not decoded yet (the full decoding was stopped, or
    // the syscalls_decode_all setting is off), in one decode_syscalls: the
    // backend reads a batch of positions about as fast as one. Kept in the
    // database with the list, so they stay decoded when it is opened again.
    //
    // ALL_CHANGED, so IDA draws the rows again: with NOTHING_CHANGED the
    // decoded text was there but never shown (tried in 9.5). IDA then calls
    // refresh() at once (ListingBase), which would list every syscall again
    // and, with syscalls_decode_all off, drop what was just decoded; the
    // refresh that follows an edit is skipped (m_editedAt).
    chooser_multi_t::cbres_t idaapi SyscallChooser::edit(sizevec_t *sel)
    {
        diag("syscalls: Ctrl+E on %d row(s)", sel != nullptr ? (int)sel->size() : -1);
        if ( sel == nullptr || sel->empty() || m_mgr == nullptr || !m_mgr->is_active() )
            return NOTHING_CHANGED;
        // Their registers are read at the rows' positions: only on their own
        // recording.
        if ( !listing_is_current(m_made) )
        {
            diag("syscalls: Ctrl+E: the list is of another recording");
            return NOTHING_CHANGED;
        }
        std::vector<size_t> rows;
        const SyscallEvent *no_sig = nullptr;
        for ( size_t n : *sel )
        {
            if ( n >= m_rows.size() || !m_decoded[n].empty() )
                continue;
            if ( api_signature(m_rows[n].name.c_str()) == nullptr )
            {
                if ( no_sig == nullptr )
                    no_sig = &m_rows[n];
                continue;
            }
            rows.push_back(n);
        }
        if ( rows.empty() )
        {
            // Said only when there was nothing to decode: a selection that
            // takes in a few calls without a signature still decodes the rest.
            if ( no_sig != nullptr )
            {
                const qstring &why = api_metadata_error();
                info("There is no signature for %s%s%s.",
                     no_sig->name.empty() ? "this syscall" : no_sig->name.c_str(),
                     why.empty() ? "" : ": ", why.c_str());
            }
            return NOTHING_CHANGED;
        }
        std::vector<SyscallEvent> some;
        some.reserve(rows.size());
        for ( size_t n : rows )
            some.push_back(m_rows[n]);
        std::vector<qstring> text;
        bool cancelled = false;
        const bool ran = decode_syscalls(m_mgr, some, &text, &cancelled);
        size_t got = 0;
        for ( size_t k = 0; k < rows.size() && k < text.size(); k++ )
            got += !text[k].empty();
        diag("syscalls: Ctrl+E: %d to decode, ran %d, cancelled %d, %d decoded",
             (int)rows.size(), ran, cancelled, (int)got);
        if ( !ran || cancelled )
            return NOTHING_CHANGED;
        for ( size_t k = 0; k < rows.size() && k < text.size(); k++ )
            m_decoded[rows[k]] = text[k];
        save_syscalls(m_rows, m_decoded);
        m_editedAt = GetTickCount64();
        return ALL_CHANGED;
    }

    chooser_multi_t::cbres_t idaapi SyscallChooser::refresh(sizevec_t *sel)
    {
        // The refresh IDA makes right after an edit's ALL_CHANGED, not the
        // user's: the rows are as edit() left them. Measured as immediate;
        // the window only keeps a Ctrl+U pressed later from being taken for
        // it should IDA ever not make that call.
        const uint64 edited = m_editedAt;
        m_editedAt = 0;
        if ( edited != 0 && GetTickCount64() - edited < 1000 )
        {
            diag("syscalls: refresh after Ctrl+E skipped");
            return ALL_CHANGED;
        }
        std::vector<SyscallEvent> calls;
        std::vector<qstring> decoded;
        bool cancelled = false;
        // Refresh is the list's own command, not an action:
        // ui_preprocess_action does not read the settings again for it.
        reload_settings_if_changed();
        if ( m_mgr == nullptr || !m_mgr->is_active()
          || !list_syscalls(m_mgr, &calls, &cancelled) || cancelled )
            return NOTHING_CHANGED;
        // Saved only when the decode ran to the end: a failed one leaves
        // every row blank, which would then be kept as the final answer.
        // With syscalls_decode_all off, saved undecoded, as asked.
        if ( !settings().syscalls_decode_all )
            save_syscalls(calls, decoded);
        else if ( decode_syscalls(m_mgr, calls, &decoded, &cancelled) && !cancelled )
            save_syscalls(calls, decoded);
        restamp(std::move(calls));
        m_decoded = std::move(decoded);
        reset_rows();
        // The same rows, as far as the new list goes.
        if ( sel != nullptr )
            sel->erase(std::remove_if(sel->begin(), sel->end(),
                                      [&](size_t n) { return n >= m_rows.size(); }), sel->end());
        return ALL_CHANGED;
    }

    //=======================================================================
    // Syscalls action
    //=======================================================================
    static bool backend_lists_syscalls(TraceManager *mgr)
    {
        return mgr != nullptr && mgr->is_active() && mgr->backend() != nullptr
            && mgr->backend()->capabilities().syscalls;
    }

    // The list saved in the database, else listed and decoded now behind a
    // cancellable wait box, and saved if that ran to the end.
    int idaapi SyscallsHandler::activate(action_activation_ctx_t *)
    {
        if ( !backend_lists_syscalls(mgr()) )
        {
            warning("This recording's backend cannot list its syscalls.");
            return 1;
        }
        std::vector<SyscallEvent> calls;
        std::vector<qstring> decoded;
        bool cancelled = false;
        if ( load_syscalls(&calls, &decoded) )
        {
            const bool none = std::all_of(decoded.begin(), decoded.end(),
                                          [](const qstring &d) { return d.empty(); });
            // A list saved decoded is shown so with the setting off too: the
            // setting saves the time decoding takes, and that time is spent.
            // Said here, since the setting reads as if it hid them.
            if ( !settings().syscalls_decode_all && !none )
                msg("[ida-ttd] %d syscall(s), as saved in the database, with the arguments decoded "
                    "when it was made; Refresh (Ctrl+U) in the list makes it again without "
                    "decoding them (the syscalls_decode_all setting is off).\n", (int)calls.size());
            else
                msg("[ida-ttd] %d syscall(s), as saved in the database; Refresh (Ctrl+U) in the list "
                    "rebuilds it.\n", (int)calls.size());
            // Saved undecoded while syscalls_decode_all was off, and it is on
            // now: decode them, as a fresh list would be.
            if ( settings().syscalls_decode_all && none && !calls.empty() )
            {
                std::vector<qstring> now;
                if ( decode_syscalls(mgr(), calls, &now, &cancelled) && !cancelled )
                {
                    decoded = std::move(now);
                    save_syscalls(calls, decoded);
                }
            }
        }
        else
        {
            if ( !list_syscalls(mgr(), &calls, &cancelled) )
            {
                warning("The recording's backend could not list its syscalls.");
                return 1;
            }
            if ( cancelled )
            {
                msg("[ida-ttd] syscalls: stopped.\n");
                return 1;
            }
            if ( !settings().syscalls_decode_all )
            {
                // Listed only: for a recording too large to decode whole.
                msg("[ida-ttd] %d syscall(s), arguments not decoded (the syscalls_decode_all "
                    "setting is off); Ctrl+E decodes the selected call.\n", (int)calls.size());
                save_syscalls(calls, decoded);
            }
            else
            {
                const bool ran = decode_syscalls(mgr(), calls, &decoded, &cancelled);
                if ( cancelled || !ran )
                    msg("[ida-ttd] %d syscall(s); decoding their arguments %s, so they are shown "
                        "undecoded and not saved (Ctrl+E decodes one).\n", (int)calls.size(),
                        cancelled ? "was stopped" : "failed");
                else
                    save_syscalls(calls, decoded);
            }
        }
        if ( calls.empty() )
        {
            info("The recording made no syscalls.");
            return 1;
        }
        SyscallChooser *ch = new SyscallChooser(mgr(), std::move(calls), std::move(decoded));
        ch->choose();
        return 1;
    }

    action_state_t idaapi SyscallsHandler::update(action_update_ctx_t *)
    {
        return backend_lists_syscalls(mgr()) ? AST_ENABLE : AST_DISABLE;
    }
}
