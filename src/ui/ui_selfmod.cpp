// Code the program wrote and then ran: the listing and the action that opens it.
#include "ui/ui.h"
#include "ui/names.h"

namespace idattd
{
    //=======================================================================
    // SelfModChooser
    //=======================================================================
    // Size and Runs are numbers: CHCOL_DEC sorts them as such (IDA sorts the
    // text otherwise, so 10 came before 9).
    static const int   g_sm_widths[] = { 18, CHCOL_DEC | 5, 16, 30, 16, CHCOL_DEC | 8 };
    static const char *g_sm_header[] = { "Address", "Size", "Written at", "Written by",
                                         "First run at", "Runs" };

    SelfModChooser::SelfModChooser(TraceManager *mgr, std::vector<SelfModHit> &&hits)
        : ListingChooser(mgr, 0, qnumber(g_sm_widths), g_sm_widths, g_sm_header, nullptr, std::move(hits))
    {
        set_unique_title(qstring().sprnt("TTD self-modifying code [%d]", (int)m_rows.size()));
    }

    void idaapi SelfModChooser::get_row(qstrvec_t *cols, int * /*icon*/,
                                        chooser_item_attrs_t * /*attrs*/, size_t n) const
    {
        if ( row(n) == nullptr )
            return;
        const SelfModHit &h = *row(n);
        cols->at(0).sprnt("0x%llX", (uint64_t)h.address);
        cols->at(1).sprnt("%llu", (unsigned long long)h.size);
        cols->at(2) = format_position(h.write_pos);
        cols->at(3) = func_offset_name(h.write_ip);
        cols->at(4) = format_position(h.execute_pos);
        cols->at(5).sprnt("%llu", (unsigned long long)h.executions);
    }

    static const int SM_COL_FIRST_RUN = 4;      // "First run at"

    // Double-click: on "First run at", travel to the first run of the
    // written code; anywhere else, to the write, in the stub that unpacked
    // it (position_of).
    chooser_t::cbret_t idaapi SelfModChooser::enter(size_t n)
    {
        if ( n < m_rows.size() )
        {
            const SelfModHit &h = m_rows[n];
            bool to_run = h.execute_pos.is_valid()
                       && chooser_current_column(m_title.c_str()) == SM_COL_FIRST_RUN;
            travel_to(m_mgr, to_run ? h.execute_pos : h.write_pos, m_made);
        }
        return cbret_t(n, NOTHING_CHANGED);
    }

    // Selecting a row shows the written code.
    ea_t idaapi SelfModChooser::get_ea(size_t n) const
    {
        return n < m_rows.size() ? m_rows[n].address : BADADDR;
    }

    //=======================================================================
    // Self-modifying code action
    //=======================================================================
    static bool backend_finds_selfmod(TraceManager *mgr)
    {
        return mgr != nullptr && mgr->is_active() && mgr->backend() != nullptr
            && mgr->backend()->capabilities().self_modifying;
    }

    int idaapi SelfModHandler::activate(action_activation_ctx_t *)
    {
        if ( !backend_finds_selfmod(mgr()) )
        {
            warning("This recording's backend cannot look for self-modifying code.");
            return 1;
        }
        std::vector<SelfModHit> hits;
        bool cancelled = false;
        if ( !find_self_modifying(mgr(), &hits, &cancelled) )
        {
            warning("The recording's backend could not look for self-modifying code.");
            return 1;
        }
        msg("[ida-ttd] %d instruction(s) the program wrote and then ran%s.\n", (int)hits.size(),
            cancelled ? " (stopped early)" : "");
        if ( hits.empty() )
        {
            info("The program ran no code it had written itself%s.",
                 cancelled ? " (as far as the search got)" : "");
            return 1;
        }
        SelfModChooser *ch = new SelfModChooser(mgr(), std::move(hits));
        ch->choose();
        return 1;
    }

    action_state_t idaapi SelfModHandler::update(action_update_ctx_t *)
    {
        return backend_finds_selfmod(mgr()) ? AST_ENABLE : AST_DISABLE;
    }
}
