#include "analysis/memdump.h"
#include "debugger/trace_manager.h"

#include <diskio.hpp>

namespace idattd
{
    // One read at a time: the cursor stays at the playhead, so a dump of
    // any size is reads at one position, never a seek.
    static const size_t CHUNK = 1u << 20;

    static uint16_t rd16(const uint8_t *p) { return (uint16_t)(p[0] | (p[1] << 8)); }
    static uint32_t rd32(const uint8_t *p) { return (uint32_t)rd16(p) | ((uint32_t)rd16(p + 2) << 16); }
    static void wr32(uint8_t *p, uint32_t v)
    {
        for ( int i = 0; i < 4; i++ )
            p[i] = (uint8_t)(v >> (8 * i));
    }
    static void wr64(uint8_t *p, uint64_t v)
    {
        for ( int i = 0; i < 8; i++ )
            p[i] = (uint8_t)(v >> (8 * i));
    }

    // Where the PE headers are in 'buf' (the image's first bytes): the
    // optional header's offset and the section table's. False when 'buf'
    // does not hold a whole PE header and section table.
    struct PeLayout
    {
        size_t   opt = 0;           // optional header
        size_t   sections = 0;      // section table
        uint16_t nsections = 0;
        bool     is64 = false;
    };

    static bool pe_layout(const uint8_t *buf, size_t len, PeLayout *out)
    {
        if ( len < 0x40 || buf[0] != 'M' || buf[1] != 'Z' )
            return false;
        const uint32_t nt = rd32(buf + 0x3C);
        // Bounded: e_lfanew comes from the program's memory.
        if ( nt > len || len - nt < 24 || memcmp(buf + nt, "PE\0\0", 4) != 0 )
            return false;
        const uint8_t *fh = buf + nt + 4;
        const uint16_t nsec = rd16(fh + 2);
        const uint16_t optsize = rd16(fh + 16);
        const size_t opt = (size_t)nt + 24;
        if ( opt + 2 > len )
            return false;
        const uint16_t magic = rd16(buf + opt);
        if ( magic != 0x10B && magic != 0x20B )
            return false;
        if ( optsize < 40 || opt + optsize > len )
            return false;
        const size_t sec = opt + optsize;
        if ( nsec == 0 || sec + (size_t)nsec * 40 > len )
            return false;
        out->opt = opt;
        out->sections = sec;
        out->nsections = nsec;
        out->is64 = magic == 0x20B;
        return true;
    }

    // Rewrite the headers in 'buf' (the dump's first chunk) for an image
    // 'total' bytes long, as mapped at 'base'. The section count rewritten.
    static size_t rebuild_pe(uint8_t *buf, size_t len, uint64_t total, ea_t base)
    {
        PeLayout pe;
        if ( !pe_layout(buf, len, &pe) )
            return 0;
        uint8_t *opt = buf + pe.opt;
        uint32_t align = rd32(opt + 32);
        if ( align == 0 || (align & (align - 1)) != 0 )
            align = 0x1000;
        // The file is laid out as memory is: one alignment for both.
        wr32(opt + 36, align);
        if ( pe.is64 )
            wr64(opt + 24, (uint64_t)base);
        else
            wr32(opt + 28, (uint32_t)base);
        for ( uint16_t i = 0; i < pe.nsections; i++ )
        {
            uint8_t *s = buf + pe.sections + (size_t)i * 40;
            const uint32_t vsize = rd32(s + 8);
            const uint32_t va    = rd32(s + 12);
            const uint32_t raw   = rd32(s + 16);
            uint64_t span = vsize > raw ? vsize : raw;
            span = (span + align - 1) & ~(uint64_t)(align - 1);
            // Only what the dump holds: a section past its end has no bytes
            // in the file.
            if ( va >= total )
                span = 0;
            else if ( span > total - va )
                span = total - va;
            wr32(s + 16, (uint32_t)span);
            wr32(s + 20, span != 0 ? va : 0);
        }
        return pe.nsections;
    }

    bool starts_with_pe(TraceManager *mgr, ea_t ea)
    {
        if ( mgr == nullptr || mgr->cursor() == nullptr )
            return false;
        // The headers fit in a page or two; read enough for a large section
        // table.
        std::vector<uint8_t> buf(0x2000);
        std::vector<uint8_t> known;
        mgr->cursor()->read_memory(ea, buf.data(), buf.size(), &known);
        PeLayout pe;
        return pe_layout(buf.data(), buf.size(), &pe);
    }

    bool dump_memory(TraceManager *mgr, ea_t lo, ea_t hi, const char *path, DumpMode mode,
                     DumpResult *out)
    {
        DumpResult res;
        auto fail = [&](const char *why)
        {
            res.error = why;
            if ( out != nullptr )
                *out = res;
            return false;
        };
        if ( mgr == nullptr || !mgr->is_active() || mgr->cursor() == nullptr )
            return fail("memory can only be dumped while replaying a recording");
        if ( lo >= hi )
            return fail("the end address must be above the start address");
        if ( (uint64_t)(hi - lo) > DUMP_MAX_BYTES )
            return fail("the range is larger than 2 GiB");
        if ( path == nullptr || *path == '\0' )
            return fail("no output file");

        ITraceCursor *cur = mgr->cursor();
        const uint64_t total = (uint64_t)(hi - lo);

        // Refused before the file is opened, which would empty a file of the
        // same name that this dump then never writes.
        if ( mode == DumpMode::Pe && !starts_with_pe(mgr, lo) )
            return fail("the range does not start with a PE header the recording holds");

        FILE *f = qfopen(path, "wb");
        if ( f == nullptr )
        {
            res.error.sprnt("could not create %s", path);
            if ( out != nullptr )
                *out = res;
            return false;
        }

        // Runs of bytes the recording does not hold, for the list.
        std::vector<std::pair<ea_t, ea_t>> unknown;
        std::vector<uint8_t> buf(CHUNK), known;
        bool ok = true;
        show_wait_box("Dumping memory from the recording...");
        for ( uint64_t off = 0; off < total; off += CHUNK )
        {
            if ( user_cancelled() )
            {
                res.cancelled = true;
                break;
            }
            const size_t n = (size_t)qmin((uint64_t)CHUNK, total - off);
            const ea_t ea = lo + (ea_t)off;
            std::fill(buf.begin(), buf.begin() + n, 0);
            known.clear();
            cur->read_memory(ea, buf.data(), n, &known);
            for ( size_t i = 0; i < n; i++ )
            {
                const bool have = i < known.size() && known[i] == ITTD_KNOWN_YES;
                if ( have )
                    continue;
                // A placeholder is mapped memory of unknown value: zero, like
                // any byte the recording lacks.
                buf[i] = 0;
                res.unknown++;
                const ea_t at = ea + (ea_t)i;
                if ( !unknown.empty() && unknown.back().second == at )
                    unknown.back().second = at + 1;
                else
                    unknown.push_back({ at, at + 1 });
            }
            if ( off == 0 && mode == DumpMode::Pe )
            {
                res.sections = rebuild_pe(buf.data(), n, total, lo);
                if ( res.sections == 0 )
                {
                    hide_wait_box();
                    qfclose(f);
                    qunlink(path);
                    return fail("the range does not start with a PE header the recording holds");
                }
            }
            if ( qfwrite(f, buf.data(), n) != (ssize_t)n )
            {
                ok = false;
                break;
            }
            res.written += n;
            replace_wait_box("Dumping memory from the recording... %llu of %llu MiB",
                             (unsigned long long)((off + n) >> 20), (unsigned long long)(total >> 20));
        }
        hide_wait_box();
        qfclose(f);
        if ( !ok || res.cancelled )
        {
            qunlink(path);
            if ( res.cancelled )
            {
                if ( out != nullptr )
                    *out = res;
                return false;
            }
            res.error.sprnt("could not write %s", path);
            if ( out != nullptr )
                *out = res;
            return false;
        }

        // The list of unknown ranges beside the dump; an old one from an
        // earlier dump to the same file goes, or it would describe this one.
        qstring list;
        list.sprnt("%s.unknown.txt", path);
        res.unknown_ranges = unknown.size();
        if ( unknown.empty() )
        {
            qunlink(list.c_str());
        }
        else if ( FILE *lf = qfopen(list.c_str(), "w"); lf != nullptr )
        {
            qfprintf(lf, "# Bytes of %s the recording does not hold at %s, written as zero.\n"
                         "# start end bytes (addresses as recorded; the file offset is start - 0x%llX)\n",
                     path, format_position(mgr->current_position()).c_str(), (unsigned long long)lo);
            for ( const auto &r : unknown )
                qfprintf(lf, "0x%llX 0x%llX %llu\n", (unsigned long long)r.first, (unsigned long long)r.second,
                         (unsigned long long)(r.second - r.first));
            qfclose(lf);
            res.unknown_path = list;
        }
        if ( out != nullptr )
            *out = res;
        return true;
    }
}
