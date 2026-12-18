// Dump memory: a range at the playhead to a file, raw or as a PE image.
#include "ui/ui.h"
#include "analysis/memdump.h"
#include "analysis/address_space.h"

namespace idattd
{
    // The memory-map region holding 'ea' at the playhead, else its page.
    static void region_around(TraceManager *mgr, ea_t ea, ea_t *lo, ea_t *hi)
    {
        *lo = ea & ~(ea_t)0xFFF;
        *hi = *lo + 0x1000;
        std::vector<AddressRegion> regions;
        address_space_at(mgr, &regions);
        // The innermost: a reserved region can hold committed ones.
        for ( const AddressRegion &r : regions )
            if ( ea >= r.base && ea < r.end() && !r.reserved )
            {
                *lo = r.base;
                *hi = r.end();
            }
    }

    int idaapi MemDumpHandler::activate(action_activation_ctx_t *ctx)
    {
        if ( mgr() == nullptr || !mgr()->is_active() )
        {
            warning("Memory can only be dumped while replaying a recording.");
            return 1;
        }

        // A selection in the view the action came from, else the region
        // under the cursor (the row's, from the Memory map).
        TWidget *view = ctx != nullptr ? ctx->widget : nullptr;
        ea_t lo = BADADDR, hi = BADADDR;
        const bool from_map = view != nullptr && find_widget(MemoryMapChooser::TITLE) == view;
        if ( from_map || !read_range_selection(view, &lo, &hi) || lo >= hi )
        {
            ea_t here = ctx != nullptr && ctx->cur_ea != BADADDR ? ctx->cur_ea : get_screen_ea();
            if ( here == BADADDR )
                here = mgr()->current_pc_ea();
            if ( here == BADADDR )
            {
                warning("Put the cursor on an address, or select a range, first.");
                return 1;
            }
            region_around(mgr(), here, &lo, &hi);
        }

        // Asked again until the answers hold, or Cancel. No colon in the
        // labels' own text: ask_form misreads it.
        static const char form[] =
            "TTD dump memory\n"
            "\n"
            "Write memory as it is at this position to a file. Bytes the\n"
            "recording does not hold are written as zero and listed beside it.\n"
            "\n"
            "<~S~tart:$::16::>\n"
            "<~E~nd:$::16::>\n"
            "<~F~ile:f:1:60::>\n"
            "<#The range starts with a PE header. Make each section's file offset its address, and the image base where it was mapped, so the file loads with the recorded addresses#~R~ebuild the PE headers (image as mapped):C>>\n"
            "\n";
        // Named after the range, in the folder the last dump went to.
        static qstring last_dir;
        char path[QMAXPATH];
        qstring name;
        name.sprnt("dump_%llX.bin", (unsigned long long)lo);
        if ( last_dir.empty() )
            qstrncpy(path, name.c_str(), sizeof(path));
        else
            qmakepath(path, sizeof(path), last_dir.c_str(), name.c_str(), nullptr);
        ushort pe = starts_with_pe(mgr(), lo) ? 1 : 0;
        for ( ;; )
        {
            if ( ask_form(form, &lo, &hi, path, &pe) <= 0 )
                return 1;
            if ( lo >= hi )
            {
                warning("The end address must be above the start address.");
                continue;
            }
            if ( path[0] == '\0' )
            {
                warning("Choose the output file.");
                continue;
            }
            if ( (pe & 1) != 0 && !starts_with_pe(mgr(), lo) )
            {
                warning("The range does not start with a PE header the recording holds here. "
                        "Clear Rebuild the PE headers to dump the bytes as they are.");
                continue;
            }
            if ( qfileexist(path)
              && ask_yn(ASKBTN_NO, "HIDECANCEL\n%s already exists. Replace it?", path) != ASKBTN_YES )
                continue;
            break;
        }
        char dir[QMAXPATH];
        if ( qdirname(dir, sizeof(dir), path) )
            last_dir = dir;

        DumpResult r;
        if ( !dump_memory(mgr(), lo, hi, path, (pe & 1) != 0 ? DumpMode::Pe : DumpMode::Raw, &r) )
        {
            if ( r.cancelled )
                msg("[ida-ttd] the memory dump was cancelled; nothing was written.\n");
            else
                warning("The memory was not dumped: %s.", r.error.c_str());
            return 1;
        }
        msg("[ida-ttd] dumped 0x%llX..0x%llX (%llu bytes%s) to %s.\n", (unsigned long long)lo,
            (unsigned long long)hi, (unsigned long long)r.written,
            r.sections != 0 ? qstring().sprnt(", %d PE section header(s) rewritten", (int)r.sections).c_str() : "",
            path);
        if ( r.unknown != 0 )
            msg("[ida-ttd] %llu of those bytes (%d range(s)) are not in the recording at this position and "
                "were written as zero; they are listed in %s.\n", (unsigned long long)r.unknown,
                (int)r.unknown_ranges, r.unknown_path.c_str());
        return 1;
    }
}
