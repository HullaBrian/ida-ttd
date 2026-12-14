// The memory heatmap: which pages the recording read, wrote and ran from,
// and when. The backend counts (ITraceBackend::query_access_heat); a PySide6
// window draws it (scripts/ida_ttd_heatmap.py), asking for the counts with
// ttd("ui.heat") and traveling with ttd("ui.showbytes POS EA").
#include "ui/ui.h"
#include "ui/graph_view.h"
#include "analysis/query_runner.h"
#include <expr.hpp>

namespace idattd
{
    static const uint32_t kHeatPageShift = 12;
    static const uint32_t kHeatSlices    = 256;

    static qstring g_heatJson;
    // Each slice's start and the span's end, to place the current position
    // without asking the backend again.
    static std::vector<Position> g_heatStarts;
    static Position              g_heatEnd = Position::none();

    const qstring &heatmap_json()
    {
        return g_heatJson;
    }

    // {"page_shift":12,"slices":256,"starts":["HI:LO",...],"end":"HI:LO",
    //  "whole":true,"can_zoom":true,
    //  "pages":[{"page":N,"label":"ntdll","sec":".text","cells":[[slice,r,w,x],...]},...]}
    // 'end' is where the last slice ends: the span's last position, or the
    // recording's. 'sec' is the part of the module the page is in: a PE
    // section, "headers", or empty (no module, or headers it cannot read);
    // the window draws a faint line where it changes within a module.
    static qstring heat_json(TraceManager *mgr, const std::vector<HeatCell> &cells, PositionRange when)
    {
        ITraceBackend *b = mgr->backend();
        qstring j;
        j.sprnt("{\"page_shift\":%u,\"slices\":%u,\"starts\":[", kHeatPageShift, kHeatSlices);
        g_heatStarts.clear();
        for ( uint32_t s = 0; s < kHeatSlices; s++ )
        {
            if ( s != 0 )
                j.append(',');
            Position p = b->heat_window_slice_position(kHeatSlices, s, when);
            g_heatStarts.push_back(p);
            json_str(&j, p.is_valid() ? format_position(p).c_str() : "");
        }
        Position end = when.last == Position::end() ? b->info().last : when.last;
        g_heatEnd = end;
        j.append("],\"end\":");
        json_str(&j, end.is_valid() ? format_position(end).c_str() : "");
        j.cat_sprnt(",\"whole\":%s,\"can_zoom\":%s",
                    when.whole_trace() ? "true" : "false", b->can_window_heat() ? "true" : "false");
        j.append(",\"pages\":[");
        // The sections of the module the last page was in: pages come in
        // address order, so each module's headers are read once.
        ModuleRegistry &mods = mgr->modules();
        std::vector<ModuleRegistry::Section> secs;
        ea_t mod_lo = BADADDR, mod_hi = BADADDR;
        for ( size_t i = 0; i < cells.size(); )
        {
            const uint64_t page = cells[i].page;
            if ( i != 0 )
                j.append(',');
            const ea_t ea = (ea_t)(page << kHeatPageShift);
            j.cat_sprnt("{\"page\":%llu,\"label\":", (unsigned long long)page);
            json_str(&j, mods.name_at(ea).c_str());
            if ( mod_lo == BADADDR || ea < mod_lo || ea >= mod_hi )
            {
                secs.clear();
                if ( mods.range_at(ea, mod_lo, mod_hi) )
                    secs = mods.sections_at(ea);
                else
                    mod_lo = mod_hi = BADADDR;
            }
            const char *sec = "";
            for ( const ModuleRegistry::Section &x : secs )
                if ( x.lo <= ea && ea < x.hi )
                {
                    sec = x.name.c_str();
                    break;
                }
            j.append(",\"sec\":");
            json_str(&j, sec);
            j.append(",\"cells\":[");
            bool first = true;
            for ( ; i < cells.size() && cells[i].page == page; i++ )
            {
                const HeatCell &c = cells[i];
                j.cat_sprnt("%s[%u,%u,%u,%u]", first ? "" : ",", c.slice, c.reads, c.writes, c.executes);
                first = false;
            }
            j.append("]}");
        }
        j.append("]}");
        return j;
    }

    static bool open_heatmap_window()
    {
        if ( !graph_window_available() )
            return false;
        qstring err;
        if ( run_python_window("ida_ttd_heatmap", "show()", &err) )
            return true;
        msg("[ida-ttd] the heatmap window could not be opened: %s\n", err.c_str());
        return false;
    }

    // Count, keep the answer for the window, and open it.
    bool build_heatmap(TraceManager *mgr, qstring *err, PositionRange when)
    {
        if ( mgr == nullptr || !mgr->is_active() || mgr->backend() == nullptr )
        {
            *err = "no trace is being replayed";
            return false;
        }
        ITraceBackend *b = mgr->backend();
        if ( !when.whole_trace() && !b->can_window_heat() )
        {
            *err = "this recording's backend can only count the whole recording";
            return false;
        }
        if ( !when.whole_trace() && !(when.first < when.last) )
        {
            *err = "the span is empty: its start must come before its end";
            return false;
        }
        std::vector<HeatCell> cells;
        QueryResult qr = run_query(when.whole_trace() ? "Counting every memory access"
                                                      : "Counting the memory accesses in this span",
                                   [&](ProgressSink *p)
        {
            return b->query_access_heat_window(kHeatPageShift, kHeatSlices, when, &cells, p);
        });
        if ( !qr.ran )
        {
            *err = query_error(mgr, b, qr, "the replay session ended while the accesses were counted",
                               "this recording's backend cannot count its accesses");
            return false;
        }
        if ( qr.cancelled )
        {
            *err = "cancelled";
            return false;
        }
        g_heatJson = heat_json(mgr, cells, when);
        return true;
    }

    int heatmap_current_slice(TraceManager *mgr)
    {
        if ( mgr == nullptr || !mgr->is_active() || g_heatStarts.empty() || !g_heatEnd.is_valid() )
            return -1;
        const Position cur = mgr->current_position();
        if ( !cur.is_valid() || !g_heatStarts[0].is_valid() || cur < g_heatStarts[0] || g_heatEnd < cur )
            return -1;
        // The last slice starting at or before the position. Starts are in
        // order; unknown ones (none) are skipped.
        int found = 0;
        for ( size_t s = 1; s < g_heatStarts.size(); s++ )
        {
            if ( !g_heatStarts[s].is_valid() )
                continue;
            if ( cur < g_heatStarts[s] )
                break;
            found = (int)s;
        }
        return found;
    }

    void heatmap_session_ended()
    {
        g_heatJson.clear();
        g_heatStarts.clear();
        g_heatEnd = Position::none();
        // The title scripts/ida_ttd_heatmap.py gives its window.
        TWidget *w = find_widget("TTD memory heatmap");
        if ( w != nullptr )
            close_widget(w, 0);
    }

    int idaapi HeatmapHandler::activate(action_activation_ctx_t *)
    {
        if ( mgr() == nullptr || !mgr()->is_active() )
        {
            warning("The memory heatmap is only available while replaying a trace.");
            return 1;
        }
        qstring err;
        if ( !build_heatmap(mgr(), &err) )
        {
            if ( err != "cancelled" )
                warning("Could not build the memory heatmap: %s", err.c_str());
            return 1;
        }
        if ( !open_heatmap_window() )
            warning("The memory heatmap needs IDAPython with PySide6.");
        return 1;
    }
}
