// The Microsoft backend's byte search (common/byte_search.h): one replay
// with a watchpoint over the whole address space.
//
//   - The program's writes: at a Write callback memory already holds the
//     new bytes, so the search reads around the write there (as the
//     writing thread sees memory: a callback's reads are thread-local).
//   - What the system wrote (a file read, a syscall's answer) never comes
//     as a write. The engine reports it as DataMismatch or NewData where the
//     program first reads it, and at that callback memory still holds the
//     old bytes (ReplayAPI.md, pitfall 27). Once the instruction has read
//     them the thread knows them, so each piece is read at the thread's next
//     callback and kept, and a run of pieces (a buffer read in order) is
//     searched as one. Reading them afterwards from cursors instead took 13
//     of the 14 seconds on test-sample.run (a seek per place); this costs
//     nothing measurable.
//   - What memory held before any write: each module's image, read where
//     it was loaded. An image's pages also arrive as the system's data
//     where the program first reads them, and so does what a syscall wrote
//     into its .data or .bss (a ReadFile into a global buffer). Hits in
//     images from the system's data are kept apart and compared with the
//     image as loaded: the same bytes are the image's, others the system's.

#include "backend-msttd/msttd_backend.h"
#include "backend-msttd/msttd_sweep.h"
#include "backend-msttd/msttd_host.h"
#include "common/byte_search.h"

#include <unordered_set>

using namespace TTD;
using namespace TTD::Replay;

namespace idattd
{
    namespace
    {
        // The longest run of the system's data searched as one, and the runs
        // a thread reads at once (a comparison reads two buffers in turn).
        const uint64_t kMaxSystemRun  = 0x10000;
        const size_t   kOpenRuns      = 8;


        using Search = bytesearch::Search<TtdPosition>;

        // A run of the system's data one thread read, in order, before its
        // next sequence point: the bytes collected so far, and the pieces
        // read but not yet collected (at their own callback memory still
        // held the old bytes).
        struct SystemRun
        {
            uint64_t             lo = 0, hi = 0;
            uint64_t             seq = 0;
            TtdPosition          pos;                   // where the last piece was collected
            std::vector<uint8_t> bytes, have;           // [lo, hi), and which are collected
            struct Piece
            {
                uint64_t    a, n;
                TtdPosition pos;        // the instruction that read it
            };
            std::vector<Piece> pending;
        };

        // One thread's runs: those still being read, and those finished with
        // pieces still to collect (read by the instruction that ended them).
        struct ThreadRuns
        {
            std::vector<SystemRun> open, retired;
        };

        // One step on, on this thread (as next_on_thread in
        // msttd_queries.cpp): where the bytes an instruction wrote, or the
        // engine handed it, can be read.
        TtdPosition step_on(TtdPosition p)
        {
            p.Steps = (StepCount)((uint64_t)p.Steps + 1);
            return p;
        }

        // Whether [lo, hi) lies inside one of the sorted, disjoint ranges
        // 'skip'. Writes come in bursts to one place, so the last range
        // found is tried first.
        class SkipRanges
        {
        public:
            explicit SkipRanges(const std::vector<std::pair<ea_t, ea_t>> &r) : m_r(r) {}

            bool inside(uint64_t lo, uint64_t hi)
            {
                if ( m_r.empty() )
                    return false;
                if ( m_last != nullptr && m_last->first <= lo && hi <= m_last->second )
                    return true;
                auto it = std::upper_bound(m_r.begin(), m_r.end(), lo,
                                           [](uint64_t v, const std::pair<ea_t, ea_t> &x) { return v < (uint64_t)x.first; });
                if ( it == m_r.begin() )
                    return false;
                --it;
                if ( hi <= (uint64_t)it->second )
                {
                    m_last = &*it;
                    return true;
                }
                return false;
            }

        private:
            const std::vector<std::pair<ea_t, ea_t>> &m_r;
            const std::pair<ea_t, ea_t>              *m_last = nullptr;
        };
    }

    QueryResult MsTtdBackend::query_byte_search(const ByteSearchRequest &req, std::vector<ByteHit> *out,
                                                ProgressSink *progress)
    {
        QueryResult r;
        if ( !m_engine || out == nullptr || req.pattern.empty() || req.pattern.size() > 256 )
            return r;
        bytesearch::Pattern pat;
        pat.bytes = req.pattern;
        pat.mask  = req.mask.size() == req.pattern.size() ? req.mask : std::vector<uint8_t>(req.pattern.size(), 0xFF);
        if ( pat.anchor() >= pat.size() )
            return r;                   // nothing but wildcards
        bytesearch::Settings set;
        set.checks_per_page = req.checks_per_page;
        if ( req.max_hits != 0 )
            set.max_hits = (size_t)req.max_hits;
        Search search(pat, set);
        // Hits from the system's data inside module images, kept until the
        // images are read (below).
        Search img_sys(pat, set);

        // The span, on the engine's clock.
        TtdPosition first = req.when.first == Position::begin() ? m_engine->GetFirstPosition() : from_core(req.when.first);
        TtdPosition last  = req.when.last  == Position::end()   ? m_engine->GetLastPosition()  : from_core(req.when.last);
        if ( first < m_engine->GetFirstPosition() )
            first = m_engine->GetFirstPosition();
        if ( m_engine->GetLastPosition() < last )
            last = m_engine->GetLastPosition();
        if ( last < first )
            return r;
        UniqueCursor cur = new_engine_cursor();
        if ( !cur )
            return r;
        r.ran = true;

        const bool want_system  = (req.flags & ITTD_BSEARCH_SKIP_SYSTEM) == 0;
        const bool want_initial = (req.flags & ITTD_BSEARCH_SKIP_INITIAL) == 0;
        SkipRanges skip(req.skip);
        bool failed = false;

        // Module images, sorted: their pages arrive as the system's data as
        // they are first read, so what the system's data shows inside them
        // goes to img_sys first.
        const std::vector<ModuleInfo> mods = modules();
        std::vector<std::pair<uint64_t, uint64_t>> images;
        for ( const ModuleInfo &m : mods )
            images.emplace_back((uint64_t)m.base, (uint64_t)m.base + m.size);
        std::sort(images.begin(), images.end());
        auto in_image = [&](uint64_t lo, uint64_t hi)
        {
            auto it = std::upper_bound(images.begin(), images.end(), std::make_pair(lo, UINT64_MAX));
            return it != images.begin() && hi <= std::prev(it)->second;
        };

        std::unordered_map<uint32_t, ThreadRuns> threads;
        uint64_t system_pieces = 0, system_lost = 0, system_overwritten = 0;
        const bool reread = (req.flags & ITTD_BSEARCH_REREAD) != 0;
        // Pieces a write landed on before they were collected (an
        // instruction that reads a buffer and writes into it, memmove within
        // one buffer): what the thread knows afterwards is the write's. With
        // ITTD_BSEARCH_REREAD they are read afterwards from a cursor at the
        // reading instruction, where the engine has them; they are nearly
        // half of all pieces (mostly stacks and heaps), and those seeks took
        // the search from 1.3 to 8 s on test-sample.run, for 2% more hits.
        std::vector<SystemRun::Piece> deferred;
        // Move the uncollected pieces [lo, hi) overlaps to 'deferred'.
        auto written_over = [&](ThreadRuns &tr, uint64_t lo, uint64_t hi)
        {
            auto sweep_out = [&](SystemRun &run)
            {
                if ( run.pending.empty() || hi <= run.lo || run.hi <= lo )
                    return;
                size_t kept = 0;
                for ( const SystemRun::Piece &p : run.pending )
                {
                    if ( p.a < hi && lo < p.a + p.n )
                    {
                        // A read-modify-write (add [mem], cmpxchg) writes the
                        // very bytes it read: its result is searched as a
                        // write, and what it replaced was only there for an
                        // instant.
                        if ( reread && !(p.a == lo && p.a + p.n == hi) )
                            deferred.push_back(p);
                        else
                            system_overwritten++;
                    }
                    else
                        run.pending[kept++] = p;
                }
                run.pending.resize(kept);
            };
            for ( SystemRun &run : tr.open )
                sweep_out(run);
            for ( SystemRun &run : tr.retired )
                sweep_out(run);
        };
        // The pieces read by instructions before 'pos', which the thread now
        // knows. Not those of the instruction at 'pos': one instruction
        // (rep movs) raises a callback per piece, all before it has run.
        auto collect = [&](SystemRun &run, IThreadView const *t, const TtdPosition &pos)
        {
            size_t kept = 0;
            for ( const SystemRun::Piece &p : run.pending )
            {
                if ( !(p.pos < pos) )
                {
                    run.pending[kept++] = p;
                    continue;
                }
                const size_t off = size_t(p.a - run.lo);
                MemoryBuffer mb = t->QueryMemoryBuffer(GuestAddress{ p.a }, BufferView{ run.bytes.data() + off, (size_t)p.n });
                if ( mb.Memory.Size == p.n )
                {
                    memset(run.have.data() + off, 1, (size_t)p.n);
                    run.pos = pos;
                }
                else
                    system_lost++;
            }
            run.pending.resize(kept);
        };
        // Search what a run collected, a stretch of collected bytes at a time.
        auto search_run = [&](SystemRun &run)
        {
            system_lost += run.pending.size();
            for ( size_t i = 0; i < run.bytes.size(); )
            {
                if ( !run.have[i] )
                {
                    i++;
                    continue;
                }
                size_t j = i;
                while ( j < run.bytes.size() && run.have[j] )
                    j++;
                const uint8_t *base = run.bytes.data() + i;
                const uint64_t at = run.lo + i;
                auto read = [&](uint64_t a, size_t len, uint8_t *buf)
                {
                    memcpy(buf, base + (a - at), len);
                    return true;
                };
                (in_image(at, at + (j - i)) ? img_sys : search)
                    .search_range(at, at + (j - i), run.pos, bytesearch::kFoundSystem, read);
                i = j;
            }
        };
        // Collect what the thread now knows; search the finished runs whose
        // pieces are all in.
        auto service = [&](ThreadRuns &tr, IThreadView const *t, const TtdPosition &pos)
        {
            for ( SystemRun &run : tr.open )
                if ( !run.pending.empty() )
                    collect(run, t, pos);
            for ( size_t i = 0; i < tr.retired.size(); )
            {
                collect(tr.retired[i], t, pos);
                if ( tr.retired[i].pending.empty() )
                {
                    search_run(tr.retired[i]);
                    tr.retired.erase(tr.retired.begin() + (ptrdiff_t)i);
                }
                else
                    i++;
            }
        };
        auto retire = [&](ThreadRuns &tr, size_t i)
        {
            if ( tr.open[i].pending.empty() )
                search_run(tr.open[i]);
            else
                tr.retired.push_back(std::move(tr.open[i]));
            tr.open.erase(tr.open.begin() + (ptrdiff_t)i);
        };

        auto on_hit = [&](ICursorView::MemoryWatchpointResult const &w, IThreadView const *t) noexcept -> bool
        {
            try
            {
                const uint64_t a = (uint64_t)w.Address;
                const uint64_t n = w.Size;
                if ( n == 0 )
                    return false;
                const TtdPosition pos = t->GetPosition();
                if ( pos < first || last < pos )
                    return false;               // the sweep's edges, outside the span
                ThreadRuns *tr = nullptr;
                if ( want_system )
                {
                    tr = &threads[(uint32_t)t->GetThreadInfo().UniqueId];
                    if ( !tr->open.empty() || !tr->retired.empty() )
                    {
                        if ( w.AccessType == DataAccessType::Write )
                            written_over(*tr, a, a + n);
                        service(*tr, t, pos);
                    }
                }
                if ( skip.inside(a, a + n) )
                    return false;
                if ( w.AccessType == DataAccessType::Write )
                {
                    auto read = [t](uint64_t at, size_t len, uint8_t *buf)
                    {
                        MemoryBuffer mb = t->QueryMemoryBuffer(GuestAddress{ at }, BufferView{ buf, len });
                        return mb.Memory.Size == len;
                    };
                    search.wrote(a, (size_t)std::min<uint64_t>(n, 1 << 20), step_on(pos),
                                 (uint64_t)t->GetProgramCounter(), read);
                    return false;
                }
                if ( tr == nullptr
                  || (w.AccessType != DataAccessType::DataMismatch && w.AccessType != DataAccessType::NewData) )
                    return false;
                system_pieces++;
                // A run is what the thread read onwards through one buffer
                // before its next sequence point (the system writes only at
                // one); runs of an earlier sequence are finished.
                const uint64_t seq = (uint64_t)pos.Sequence;
                for ( size_t i = tr->open.size(); i-- > 0; )
                    if ( tr->open[i].seq != seq )
                        retire(*tr, i);
                SystemRun *run = nullptr;
                for ( SystemRun &x : tr->open )
                    if ( a >= x.lo && a <= x.hi + 64 && a + n - x.lo <= kMaxSystemRun )
                    {
                        run = &x;
                        break;
                    }
                if ( run == nullptr )
                {
                    if ( tr->open.size() >= kOpenRuns )
                        retire(*tr, 0);
                    tr->open.emplace_back();
                    run = &tr->open.back();
                    run->lo  = a;
                    run->hi  = a;
                    run->seq = seq;
                }
                if ( a + n > run->hi )
                {
                    run->hi = a + n;
                    run->bytes.resize(size_t(run->hi - run->lo));
                    run->have.resize(size_t(run->hi - run->lo), 0);
                }
                run->pending.push_back(SystemRun::Piece{ a, n, pos });
            }
            catch ( ... )
            {
                failed = true;
            }
            return false;
        };

        {
            ScaledProgress stage(progress, 0, 90);
            MemoryWatchpointData wp{};
            wp.Address    = GuestAddress{ 0 };
            wp.Size       = user_space_end();
            wp.AccessMask = want_system
                          ? (DataAccessMask)((uint8_t)DataAccessMask::Write | (uint8_t)DataAccessMask::DataMismatch
                                           | (uint8_t)DataAccessMask::NewData)
                          : DataAccessMask::Write;
            const bool whole = req.when.whole_trace();
            ArmedSweep arm(cur.get(), ReplayFlags::ReplaySegmentsSequentially, EventMask::MemoryWatchpoint);
            arm.watch(wp);
            arm.on_watchpoint(on_hit);
            if ( !arm.sweep(whole ? TtdPosition::Min : first, whole ? TtdPosition::Max : last, &stage) )
            {
                r.cancelled = true;
                return r;
            }
        }
        for ( auto &[utid, tr] : threads )
        {
            for ( SystemRun &run : tr.open )
                search_run(run);
            for ( SystemRun &run : tr.retired )
                search_run(run);
        }
        // The pieces written over before they were collected.
        if ( !deferred.empty() )
        {
            const uint64_t reach = pat.size() - 1;
            std::vector<MemAt> reads;
            size_t total = 0;
            for ( const SystemRun::Piece &p : deferred )
            {
                MemAt m;
                m.pos    = to_core(p.pos);
                m.addr   = (ea_t)(p.a > reach ? p.a - reach : 0);
                m.size   = size_t(p.a + p.n + reach - (uint64_t)m.addr);
                m.offset = total;
                total += m.size;
                reads.push_back(m);
            }
            std::vector<uint8_t> data, known;
            ScaledProgress stage(progress, 90, 3);
            QueryResult rr = read_memory_at(reads, &data, &known, &stage);
            if ( rr.cancelled )
            {
                r.cancelled = true;
                return r;
            }
            for ( size_t i = 0; i < reads.size(); i++ )
            {
                const MemAt &m = reads[i];
                auto read = [&](uint64_t at, size_t len, uint8_t *buf)
                {
                    const size_t off = m.offset + size_t(at - (uint64_t)m.addr);
                    for ( size_t k = 0; k < len; k++ )
                        if ( known[off + k] == ITTD_KNOWN_NO )
                            return false;
                    memcpy(buf, data.data() + off, len);
                    return true;
                };
                (in_image((uint64_t)m.addr, (uint64_t)m.addr + m.size) ? img_sys : search)
                    .search_range((uint64_t)m.addr, (uint64_t)m.addr + m.size, deferred[i].pos,
                                  bytesearch::kFoundSystem, read);
            }
        }
        // What was written and not yet checked, as it stands at the end.
        cur->SetPosition(last);
        {
            ICursorView *c = cur.get();
            auto read = [c](uint64_t at, size_t len, uint8_t *buf)
            {
                MemoryBuffer mb = c->QueryMemoryBuffer(GuestAddress{ at }, BufferView{ buf, len },
                                                       QueryMemoryPolicy::GloballyAggressive);
                return mb.Memory.Size == len;
            };
            search.finish(cur->GetPosition(), read);
        }

        // ---- each module's image, as it was loaded ---------------------------
        // img_sys's hits that the image as loaded already held there. Read
        // even when the images are not searched (SKIP_INITIAL): without the
        // comparison every image page the program first read would be
        // reported as the system's data.
        std::unordered_set<uint64_t> as_loaded;
        if ( want_initial || !img_sys.hits.empty() )
        {
            ScaledProgress stage(progress, 93, 7);
            std::vector<uint8_t> bytes;
            for ( size_t i = 0; i < mods.size(); i++ )
            {
                if ( progress != nullptr && progress->cancelled() )
                {
                    r.cancelled = true;
                    return r;
                }
                stage.report(uint32_t(i * 100 / std::max<size_t>(mods.size(), 1)));
                const ModuleInfo &m = mods[i];
                if ( !want_initial )
                {
                    auto h = img_sys.hits.lower_bound((uint64_t)m.base);
                    if ( h == img_sys.hits.end() || h->first >= (uint64_t)m.base + m.size )
                        continue;       // nothing of the system's here to compare
                }
                // A module loaded before the span (the program's own, loaded
                // before the recording's first position) is read where the
                // span begins.
                TtdPosition at = m.loaded.is_valid() ? from_core(m.loaded) : first;
                if ( at < first )
                    at = first;
                if ( last < at )
                    continue;
                cur->SetPosition(at);
                const TtdPosition here = cur->GetPosition();
                ICursorView *c = cur.get();
                auto read = [c](uint64_t a, size_t len, uint8_t *buf)
                {
                    MemoryBuffer mb = c->QueryMemoryBuffer(GuestAddress{ a }, BufferView{ buf, len },
                                                           QueryMemoryPolicy::GloballyAggressive);
                    return mb.Memory.Size == len;
                };
                // In chunks overlapping by the pattern's length.
                const uint64_t chunk = 0x10000, reach = pat.size() - 1;
                for ( uint64_t off = 0; want_initial && off < m.size; off += chunk )
                {
                    const uint64_t e = std::min<uint64_t>(m.size, off + chunk + reach);
                    search.search_range(m.base + off, m.base + e, here, bytesearch::kFoundImage, read);
                }
                // The system's data seen in this image: the image's own
                // bytes, or something a syscall put there.
                std::vector<uint8_t> at_load(pat.size());
                for ( auto it = img_sys.hits.lower_bound((uint64_t)m.base);
                      it != img_sys.hits.end() && it->first < (uint64_t)m.base + m.size; ++it )
                    if ( read(it->first, at_load.size(), at_load.data()) && pat.matches(at_load.data()) )
                        as_loaded.insert(it->first);
            }
        }
        // The rest are the system's: in an image not searched as loaded, or
        // not as it was loaded.
        for ( const auto &[a, h] : img_sys.hits )
            if ( as_loaded.count(a) == 0 )
                search.absorb(a, h);

        out->reserve(out->size() + search.hits.size());
        for ( const auto &[a, h] : search.hits )
        {
            ByteHit b;
            b.address   = (ea_t)a;
            b.first     = to_core(h.first);
            b.writer_ip = h.writer_ip != 0 ? (ea_t)h.writer_ip : BADADDR;
            b.flags     = h.flags;
            b.match.assign(h.match, h.match + std::min(pat.size(), sizeof(h.match)));
            out->push_back(b);
        }
        r.truncated = search.truncated || img_sys.truncated || failed;
        msttd_log("[ida-ttd] byte search: %llu write(s), %llu check(s), %d page(s) sampled; %llu piece(s) of "
                  "system data, %llu not readable, %d read afterwards; %d in images (%d as loaded); "
                  "%d address(es).\n", (unsigned long long)search.writes,
                  (unsigned long long)search.checks, (int)search.sampled_pages(),
                  (unsigned long long)system_pieces, (unsigned long long)system_lost, (int)deferred.size(),
                  (int)img_sys.hits.size(), (int)as_loaded.size(), (int)search.hits.size());
        return r;
    }
}
