// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
//
// Dual-licensed, as common/write_scans.h is: compiled into the Microsoft
// backend (Apache-2.0) and into the Sogen backend (GPL-2.0-only), each taking
// it under its own license.
//
// The byte search both backends feed: a pattern (bytes, some of them
// wildcards) looked for in memory as the recording changed it. A backend
// replays the recording's writes and calls wrote() for each; the search reads
// the bytes around the write, as memory then held them, and keeps every
// address the pattern was found at with the first position it was seen there.
//
// Checking around every write finds everything, but a stack page is written
// millions of times. So, as ttd-yara bounds its scans per region, each page
// is checked after every write only until it has been checked
// 'checks_per_page' times; from then on the interval between its checks
// doubles each time it has been checked that many times again. Memory written
// rarely is always searched exactly; only the busiest pages are sampled, and
// what a sampled page held only between two of its checks can be missed.
// Bytes written but not yet checked are checked with the next check of their
// page, and at the end.
//
// Header-only and standard-library-only on purpose: the Sogen backend builds
// without the rest of the plugin.

#pragma once

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <map>
#include <unordered_map>
#include <vector>

namespace idattd::bytesearch
{
    inline constexpr uint64_t kPage = 0x1000;

    // Where a hit was found, as flags.
    inline constexpr uint32_t kFoundSystem = 0x1;   // in data the system wrote (a file read, a syscall's answer)
    inline constexpr uint32_t kFoundImage  = 0x2;   // in a module's image as it was loaded
    inline constexpr uint32_t kFoundStart  = 0x4;   // in memory as the recording began

    struct Pattern
    {
        std::vector<uint8_t> bytes;
        std::vector<uint8_t> mask;      // 0xFF where the byte must match, 0 for a wildcard

        size_t size() const { return bytes.size(); }

        // The first byte that must match, which the scan looks for with
        // memchr; size() when every byte is a wildcard (refused by callers).
        size_t anchor() const
        {
            for ( size_t i = 0; i < mask.size(); i++ )
                if ( mask[i] != 0 )
                    return i;
            return mask.size();
        }

        bool matches(const uint8_t *p) const
        {
            for ( size_t i = 0; i < bytes.size(); i++ )
                if ( (p[i] & mask[i]) != (bytes[i] & mask[i]) )
                    return false;
            return true;
        }
    };

    // Every offset in [0, n) where the whole pattern lies in buf and matches.
    template <typename F>
    void find_all(const uint8_t *buf, size_t n, const Pattern &pat, F &&found)
    {
        const size_t len = pat.size();
        const size_t a   = pat.anchor();
        if ( len == 0 || n < len || a >= len )
            return;
        const uint8_t first = pat.bytes[a];
        // Candidates are where the anchor byte is; the match starts 'a' bytes
        // before it.
        const uint8_t *p   = buf + a;
        const uint8_t *end = buf + (n - len) + a + 1;
        while ( p < end )
        {
            p = (const uint8_t *)memchr(p, first, size_t(end - p));
            if ( p == nullptr )
                return;
            const uint8_t *start = p - a;
            if ( pat.matches(start) )
                found(size_t(start - buf));
            ++p;
        }
    }

    struct Settings
    {
        // Checks a page gets at each interval before the interval doubles;
        // 0 checks every write.
        uint32_t checks_per_page = 0;
        // Addresses kept: the first this many found, in the order the
        // replay found them (not the lowest addresses); past it the answer
        // is flagged truncated.
        size_t   max_hits = 100000;
    };

    template <typename Pos>
    class Search
    {
    public:
        struct Hit
        {
            Pos      first{};           // where it was first seen
            uint64_t writer_ip = 0;     // the instruction whose write it was found after, or 0
            uint32_t flags = 0;         // kFound*, of every sighting
            // The bytes that matched at the first sighting, the first
            // kMatchMax of them (they differ where the pattern has wildcards).
            uint8_t  match[32] = {};
        };
        static constexpr size_t kMatchMax = sizeof(Hit::match);

        Search(const Pattern &pat, const Settings &s) : m_pat(pat), m_set(s) {}

        // [addr, addr + n) was just written by the instruction at 'ip', and
        // 'pos' is where the result can be seen. 'read(a, n, out)' fills out
        // with [a, a + n) as memory now holds it and returns false when any
        // of it is unreadable.
        template <typename R>
        void wrote(uint64_t addr, size_t n, const Pos &pos, uint64_t ip, R &&read)
        {
            if ( n == 0 )
                return;
            writes++;
            const uint64_t page = addr / kPage;
            PageState *st;
            if ( m_lastPage == page && m_last != nullptr )
                st = m_last;
            else
            {
                st = &m_pages[page];
                m_last     = st;
                m_lastPage = page;
            }
            if ( st->hi == 0 )
            {
                st->lo = addr;
                st->hi = addr + n;
            }
            else
            {
                st->lo = std::min(st->lo, addr);
                st->hi = std::max(st->hi, addr + n);
            }
            st->ip = ip;
            if ( ++st->pending < st->interval )
                return;
            check(*st, pos, ip, read);
        }

        // Search [lo, hi) now, as 'read' gives it: an image as it was loaded,
        // memory at the start, or data the system wrote.
        template <typename R>
        void search_range(uint64_t lo, uint64_t hi, const Pos &pos, uint32_t flags, R &&read)
        {
            scan(lo, hi, lo, hi, pos, 0, flags, read);
        }

        // What was written and not yet checked, read as memory stands at the
        // end ('pos'). A hit found here is credited to the page's last
        // unchecked write, at 'pos': where it was really first there is
        // somewhere between that write and the end.
        template <typename R>
        void finish(const Pos &pos, R &&read)
        {
            for ( auto &[page, st] : m_pages )
                if ( st.hi != 0 )
                    check(st, pos, st.ip, read, false);
        }

        // A hit found by another search (one whose sightings had to be
        // confirmed first), taken as if this one had found it.
        void absorb(uint64_t addr, const Hit &h)
        {
            note(addr, h.first, h.writer_ip, h.flags, h.match);
        }

        // A range unmapped: what was written there and not checked is gone.
        void unmapped(uint64_t addr, uint64_t size)
        {
            if ( size == 0 )
                return;
            for ( uint64_t p = addr / kPage; p <= (addr + size - 1) / kPage; p++ )
            {
                auto it = m_pages.find(p);
                if ( it != m_pages.end() )
                {
                    it->second.lo = it->second.hi = 0;
                    it->second.pending = 0;
                }
            }
        }

        // Pages whose checks became sampled: the answer may miss what they
        // held only briefly.
        size_t sampled_pages() const
        {
            size_t n = 0;
            for ( const auto &[page, st] : m_pages )
                if ( st.interval > 1 )
                    n++;
            return n;
        }

        std::map<uint64_t, Hit> hits;
        bool     truncated = false;
        uint64_t writes = 0;            // wrote() calls
        uint64_t checks = 0;            // reads searched

    private:
        struct PageState
        {
            uint64_t lo = 0, hi = 0;    // written since its last check; hi == 0: nothing
            uint32_t pending  = 0;      // writes since its last check
            uint32_t interval = 1;      // writes between checks
            uint32_t checked  = 0;      // checks at this interval
            uint64_t ip = 0;            // the last write's instruction
        };

        template <typename R>
        void check(PageState &st, const Pos &pos, uint64_t ip, R &read, bool count = true)
        {
            const uint64_t lo = st.lo, hi = st.hi;
            st.lo = st.hi = 0;
            st.pending = 0;
            if ( count && m_set.checks_per_page != 0 && ++st.checked >= m_set.checks_per_page )
            {
                st.checked = 0;
                if ( st.interval < (1u << 30) )
                    st.interval *= 2;
            }
            // The written bytes and the pattern's length less one on either
            // side: every placement that overlaps the write.
            const uint64_t reach = m_pat.size() - 1;
            scan(lo > reach ? lo - reach : 0, hi + reach, lo, hi, pos, ip, 0, read);
        }

        // Search [lo, hi), of which [core_lo, core_hi) was just written.
        template <typename R>
        void scan(uint64_t lo, uint64_t hi, uint64_t core_lo, uint64_t core_hi, const Pos &pos,
                  uint64_t ip, uint32_t flags, R &read)
        {
            if ( hi <= lo || hi - lo < m_pat.size() )
                return;
            checks++;
            m_buf.resize(size_t(hi - lo));
            if ( read(lo, m_buf.size(), m_buf.data()) )
            {
                look(lo, m_buf.data(), m_buf.size(), pos, ip, flags);
                return;
            }
            // Partly unreadable: the reach crossed into an unmapped page, or
            // (Microsoft TTD) into bytes the writing thread never saw, which
            // its callback cannot read. Read a page at a time, on page
            // boundaries, and search each run of readable pages as one, so
            // that a match across the boundary between two readable pages is
            // still found (only an unreadable page splits the range). Where
            // a page's piece is unreadable, the written bytes in it alone.
            uint64_t run = lo;                      // the readable run's start; == p: none
            for ( uint64_t p = lo; p < hi; )
            {
                const uint64_t next = std::min(hi, (p & ~(kPage - 1)) + kPage);
                const size_t   n    = size_t(next - p);
                uint8_t *at = m_buf.data() + size_t(p - lo);
                if ( !read(p, n, at) )
                {
                    if ( p > run )
                        look(run, m_buf.data() + size_t(run - lo), size_t(p - run), pos, ip, flags);
                    const uint64_t a = std::max(p, core_lo), b = std::min(next, core_hi);
                    if ( b > a && b - a >= m_pat.size() && read(a, size_t(b - a), m_buf.data() + size_t(a - lo)) )
                        look(a, m_buf.data() + size_t(a - lo), size_t(b - a), pos, ip, flags);
                    run = next;
                }
                p = next;
            }
            if ( hi > run )
                look(run, m_buf.data() + size_t(run - lo), size_t(hi - run), pos, ip, flags);
        }

        void look(uint64_t base, const uint8_t *b, size_t n, const Pos &pos, uint64_t ip, uint32_t flags)
        {
            find_all(b, n, m_pat, [&](size_t off) { note(base + off, pos, ip, flags, b + off); });
        }

        // A sighting at 'a' at 'pos'; 'm' the bytes there.
        void note(uint64_t a, const Pos &pos, uint64_t ip, uint32_t flags, const uint8_t *m)
        {
            auto it = hits.find(a);
            if ( it == hits.end() )
            {
                if ( hits.size() >= m_set.max_hits )
                {
                    truncated = true;
                    return;
                }
                Hit h;
                h.first     = pos;
                h.writer_ip = ip;
                h.flags     = flags;
                memcpy(h.match, m, std::min(m_pat.size(), kMatchMax));
                hits.emplace(a, h);
                return;
            }
            // Sightings come nearly in order; a backend's clock can put
            // one thread's write a little before another's.
            if ( pos < it->second.first )
            {
                it->second.first     = pos;
                it->second.writer_ip = ip;
                memcpy(it->second.match, m, std::min(m_pat.size(), kMatchMax));
            }
            it->second.flags |= flags;
        }

        Pattern                                  m_pat;
        Settings                                 m_set;
        std::unordered_map<uint64_t, PageState>  m_pages;
        PageState                               *m_last = nullptr;  // unordered_map nodes stay put
        uint64_t                                 m_lastPage = ~0ull;
        std::vector<uint8_t>                     m_buf;
    };
}
