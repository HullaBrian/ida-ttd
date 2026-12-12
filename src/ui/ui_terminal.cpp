// The terminal output window: what the program wrote to its console and
// standard streams up to the current position (scripts/ida_ttd_terminal.py
// draws it; this keeps the text and answers its polls).
#include "ui/ui.h"
#include "ui/graph_view.h"
#include "common/json_str.h"

namespace idattd
{
    static std::vector<TermChunk> g_term;
    static bool                   g_termBuilt = false;
    static qstring                g_termJson;

    static const char *stream_name(TermStream s)
    {
        switch ( s )
        {
            case TermStream::In:  return "in";
            case TermStream::Err: return "err";
            case TermStream::Out:
            default:              return "out";
        }
    }

    bool build_terminal(TraceManager *mgr, bool again, qstring *err)
    {
        if ( g_termBuilt && !again )
            return true;
        std::vector<TermChunk> v;
        bool cancelled = false;
        if ( !collect_terminal(mgr, &v, &cancelled, err) )
            return false;
        if ( cancelled )
        {
            *err = "cancelled";
            return false;
        }
        g_term = std::move(v);
        g_termBuilt = true;
        qstring &j = g_termJson;
        j = "[";
        for ( size_t i = 0; i < g_term.size(); i++ )
        {
            const TermChunk &c = g_term[i];
            if ( i != 0 )
                j.append(',');
            j.append("{\"pos\":");
            json_str(&j, format_position(c.pos).c_str());
            j.cat_sprnt(",\"stream\":\"%s\",\"tid\":%u,\"site\":\"0x%llX\",\"cut\":%s,\"api\":",
                        stream_name(c.stream), c.tid, (uint64_t)c.site, c.cut ? "true" : "false");
            json_str(&j, c.api.c_str());
            j.append(",\"text\":");
            json_str(&j, c.text.c_str());
            j.append('}');
        }
        j.append(']');
        return true;
    }

    const std::vector<TermChunk> &terminal_chunks() { return g_term; }
    const qstring &terminal_json() { return g_termJson; }

    int terminal_count_at(TraceManager *mgr)
    {
        if ( mgr == nullptr || !mgr->is_active() || !g_termBuilt )
            return -1;
        const Position cur = mgr->current_position();
        if ( !cur.is_valid() )
            return -1;
        // Chunks are in position order; a write shows from its call on.
        size_t lo = 0, hi = g_term.size();
        while ( lo < hi )
        {
            const size_t mid = (lo + hi) / 2;
            if ( g_term[mid].pos <= cur )
                lo = mid + 1;
            else
                hi = mid;
        }
        return (int)lo;
    }

    void terminal_session_ended()
    {
        g_term.clear();
        g_termJson.clear();
        g_termBuilt = false;
        // The title scripts/ida_ttd_terminal.py gives its window.
        TWidget *w = find_widget("TTD terminal output");
        if ( w != nullptr )
            close_widget(w, 0);
    }

    int idaapi TerminalHandler::activate(action_activation_ctx_t *)
    {
        if ( mgr() == nullptr || !mgr()->is_active() )
        {
            warning("The terminal output is only available while replaying a trace.");
            return 1;
        }
        qstring err;
        if ( !build_terminal(mgr(), false, &err) )
        {
            if ( err != "cancelled" )
                warning("Could not read the terminal output: %s", err.c_str());
            return 1;
        }
        msg("[ida-ttd] terminal output: %d write(s) and read(s).\n", (int)g_term.size());
        if ( !graph_window_available() || !run_python_window("ida_ttd_terminal", "show()", &err) )
            warning("The terminal output window needs IDAPython with PySide6.%s%s",
                    err.empty() ? "" : "\n", err.c_str());
        return 1;
    }
}
