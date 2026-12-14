// The ttd("...") IDC function: the merged command table, 'help',
// dispatch, and the registration. The commands are in script_session.cpp,
// script_analysis.cpp, script_fork.cpp, script_ui.cpp and script_drv.cpp.
#include "plugin/script_api.h"
#include "plugin/script_internal.h"

#include <expr.hpp>

namespace idattd
{
    // ------------------------------------------------------------------ state

    Plugin *g_plugin = nullptr;

    // ------------------------------------------------------------------ dispatch

    static void cmd_help(const Args &, JObj &out);

    static const Command API_COMMANDS[] = {
        { "help",           cmd_help,           "this list; every number is hex (0x optional), 0n10 is decimal ten" },
    };

    // Every file's rows, file by file: 'help' lists the commands grouped by
    // what they drive (the session, the analyses, the windows, forks, drv.*),
    // and a new command is added in one place, its own file's table.
    static std::vector<Command> merged_commands()
    {
        const std::span<const Command> parts[] =
        {
            API_COMMANDS, session_commands(), analysis_commands(), ui_commands(),
            fork_commands(), drv_commands(),
        };
        std::vector<Command> all;
        for ( const std::span<const Command> &part : parts )
            all.insert(all.end(), part.begin(), part.end());
        return all;
    }

    // Every row's handler and strings are constants, so the other files'
    // tables are ready before this runs at load.
    static const std::vector<Command> g_commands = merged_commands();

    static void cmd_help(const Args &, JObj &out)
    {
        JArr arr;
        for ( const Command &c : g_commands )
        {
            qstring line = c.name;
            line.append(' ');
            line.append(c.usage);
            qstring j;
            json_escape(&j, line.c_str());
            arr.add(j);
        }
        out.raw("commands", arr.done());
    }

    static qstring dispatch(const char *line)
    {
        JObj out;
        Args a;
        a.v = tokenize(line != nullptr ? line : "");
        if ( a.v.empty() )
            a.v.push_back("help");
        // A query's wait box pumps the UI, so the session can end under a
        // command (a timer, another script, the user). The query then comes
        // back as not run, which most commands report as the backend being
        // unable to answer: say what really happened instead.
        // Not for the commands that end the session themselves.
        const bool ends_session = a.v[0] == "stop" || a.v[0] == "switch" || a.v[0] == "start";
        const bool was_active = !ends_session && g_plugin != nullptr && mgr().is_active();
        auto why = [&](const char *what) -> qstring
        {
            if ( was_active && (g_plugin == nullptr || !mgr().is_active()) )
                return qstring("the replay session ended while the command ran");
            return qstring(what);
        };
        // No modal box from a stop this command waits for (the trace's edge,
        // a notice): the caller is a script.
        struct QuietStops
        {
            TraceManager *m;
            explicit QuietStops(TraceManager *t) : m(t) { if ( m != nullptr ) m->quiet_stops(true); }
            ~QuietStops() { if ( m != nullptr ) m->quiet_stops(false); }
        } quiet(g_plugin != nullptr ? &mgr() : nullptr);
        try
        {
            const Command *found = nullptr;
            for ( const Command &c : g_commands )
            {
                if ( a.v[0] == c.name )
                {
                    found = &c;
                    break;
                }
            }
            if ( found == nullptr )
                fail("unknown command '%s'; see 'help'", a.v[0].c_str());
            // Not from inside a movement's wait box (a script run while it
            // pumps): ending the session there would close the backend and
            // the cursor the movement is replaying.
            if ( ends_session && g_plugin != nullptr && mgr().is_navigating() )
                fail("a movement through the recording is in progress; try again when it stops");
            JObj body;
            found->fn(a, body);
            out.boolean("ok", true).str("command", a.v[0]);
            qstring s = out.done();
            qstring b = body.done();
            // Merge: {"ok":true,"command":...} + the command's own fields.
            s.remove_last();
            if ( b.length() > 2 )
            {
                s.append(',');
                s.append(b.c_str() + 1);
            }
            else
            {
                s.append('}');
            }
            return s;
        }
        catch ( const ScriptError &e )
        {
            out.boolean("ok", false).str("command", a.v[0]).str("error", why(e.what.c_str()));
        }
        catch ( const std::exception &e )
        {
            out.boolean("ok", false).str("command", a.v[0]).str("error", why(e.what()));
        }
        catch ( ... )
        {
            // Nothing may unwind into IDA's IDC evaluator.
            out.boolean("ok", false).str("command", a.v[0]).str("error", why("the command failed"));
        }
        return out.done();
    }

    // ------------------------------------------------------------------ IDC

    static error_t idaapi idc_ttd(idc_value_t *argv, idc_value_t *res)
    {
        qstring answer = dispatch(argv[0].vtype == VT_STR ? argv[0].c_str() : "help");
        res->_set_string(answer);
        return eOk;
    }

    static const char idc_ttd_args[] = { VT_STR, 0 };
    static const ext_idcfunc_t idc_ttd_desc = { "ttd", idc_ttd, idc_ttd_args, nullptr, 0, EXTFUN_BASE };

    void install_script_api(Plugin *plugin)
    {
        g_plugin = plugin;
        if ( !add_idc_func(idc_ttd_desc) )
            msg("[ida-ttd] could not register the IDC function ttd(); scripting is unavailable.\n");
    }

    void remove_script_api()
    {
        del_idc_func("ttd");
        g_drv.close();
        g_plugin = nullptr;
    }
}
