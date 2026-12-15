// The Microsoft backend's whole-trace queries, each a replay with a
// watchpoint or the call/return callback armed. The analyses that ask them
// (memsearch, coverage, callsites, tracer) only present the answer.
//
// Every callback runs on the engine's replay thread and is noexcept: it
// writes plain memory only, caps what it keeps and guards its growth, so an
// allocation failure stops collecting instead of terminating IDA.

#include "backend-msttd/msttd_backend.h"
#include "backend-msttd/msttd_sweep.h"
#include "backend-msttd/msttd_host.h"

using namespace TTD;
using namespace TTD::Replay;

namespace idattd
{
    static TtdPosition range_first(PositionRange when)
    {
        return when.first == Position::begin() ? TtdPosition::Min : from_core(when.first);
    }

    static TtdPosition range_last(PositionRange when)
    {
        return when.last == Position::end() ? TtdPosition::Max : from_core(when.last);
    }

    // The position of the next instruction on the same thread: between two
    // sequence points the steps are one thread's, so it is one step on. Wrong
    // only when 'p' is the last instruction before a sequence point (the next
    // one is then in a later sequence), which a call or return rarely is;
    // exactness would cost a seek per call, and there can be millions.
    static Position next_on_thread(const TtdPosition &p)
    {
        TtdPosition n = p;
        n.Steps = (StepCount)((uint64_t)p.Steps + 1);
        return to_core(n);
    }

    //=======================================================================
    // Accesses to a range
    //=======================================================================

    // A busy loop over a watched range can produce millions of hits; past
    // this many the answer is "touched constantly".
    static const size_t kMaxHits = 200000;

    // Only the three access types the watchpoint asks for. CodeFetch and
    // Overwrite are not asked for (see query_accesses); the rest describe how
    // the recording stored a value rather than what the program did.
    static uint8_t kind_of(DataAccessType t)
    {
        switch ( t )
        {
            case DataAccessType::Read:    return ACCESS_READ;
            case DataAccessType::Write:   return ACCESS_WRITE;
            case DataAccessType::Execute: return ACCESS_EXEC;
            default:                      return 0;
        }
    }

    QueryResult MsTtdBackend::query_accesses(ea_t lo, ea_t hi, uint8_t kinds, PositionRange when,
                                             std::vector<Access> *out, ProgressSink *progress)
    {
        QueryResult r;
        if ( !m_engine || out == nullptr || lo >= hi || kinds == 0 )
            return r;
        UniqueCursor cur = new_engine_cursor();
        if ( !cur )
            return r;

        // Segment filtering stays on: a watchpoint is maskable, so the engine
        // skips the parts of the recording that never touch the range.
        // Read, Write and Execute only, as query_executed and the scans ask.
        // Execute is exact, one hit per executed instruction; CodeFetch is
        // the engine's lossy coverage aggregate (hits vary run to run, may
        // repeat or cover many executions at once). Overwrite is the
        // pre-write companion of every Write, so asking for it would report
        // each store twice and halve what kMaxHits holds.
        DataAccessMask am = DataAccessMask::None;
        if ( kinds & ACCESS_READ )
            am |= DataAccessMask::Read;
        if ( kinds & ACCESS_WRITE )
            am |= DataAccessMask::Write;
        if ( kinds & ACCESS_EXEC )
            am |= DataAccessMask::Execute;
        MemoryWatchpointData wp{};
        wp.Address    = GuestAddress{ (uint64_t)lo };
        wp.Size       = (uint64_t)(hi - lo);
        wp.AccessMask = am;

        // In parallel, keeping the earliest kMaxHits as a sequential replay
        // would (sweep_earliest): the hits are sorted below in any case.
        auto sweep = [&](TtdPosition first, TtdPosition last, EarliestEvents<Access> &hits,
                         ProgressSink *sink) -> bool
        {
            auto on_hit = [&hits, kinds](ICursorView::MemoryWatchpointResult const &w,
                                         IThreadView const *t) noexcept -> bool
            {
                uint8_t k = kind_of(w.AccessType);
                if ( k == 0 || (k & kinds) == 0 )
                    return false;
                try
                {
                    Access a;
                    a.pos  = to_core(t->GetPosition());
                    a.tid  = (uint32_t)t->GetThreadInfo().Id;
                    a.pc   = (ea_t)(uint64_t)t->GetProgramCounter();
                    a.addr = (ea_t)(uint64_t)w.Address;
                    a.size = (uint32_t)w.Size;
                    a.kind = k;
                    hits.add(a);
                }
                catch ( ... )
                {
                }
                return false;       // collecting them, not stopping on them
            };
            ArmedSweep arm(cur.get(), kParallelSweep, EventMask::MemoryWatchpoint);
            arm.watch(wp);
            arm.on_watchpoint(on_hit);
            return arm.sweep(first, last, sink);
        };
        std::vector<Access> hits;
        bool hit_cap = false;
        const bool complete = sweep_earliest<Access>(range_first(when), range_last(when), kMaxHits,
                                                     [](const Access &a) { return from_core(a.pos); },
                                                     sweep, progress, &hits, &hit_cap);

        // A timeline must not depend on how the engine scheduled the work, and
        // sorting on the whole tuple groups duplicates for the pass below.
        auto key = [](const Access &a) { return std::tie(a.pos, a.addr, a.kind, a.size, a.tid); };
        std::sort(hits.begin(), hits.end(), [&key](const Access &a, const Access &b) { return key(a) < key(b); });
        // Exact duplicates are dropped all the same, which costs nothing
        // after the sort and keeps the list clean whatever the engine reports.
        hits.erase(std::unique(hits.begin(), hits.end(),
                               [&key](const Access &a, const Access &b) { return key(a) == key(b); }),
                   hits.end());
        out->insert(out->end(), hits.begin(), hits.end());

        r.ran       = true;
        r.cancelled = !complete;
        r.truncated = hit_cap;
        return r;
    }

    //=======================================================================
    // Executed addresses
    //=======================================================================
    QueryResult MsTtdBackend::query_executed(const std::vector<std::pair<ea_t, ea_t>> &ranges,
                                             std::vector<ea_t> *out, ProgressSink *progress)
    {
        QueryResult r;
        if ( !m_engine || out == nullptr )
            return r;

        // Sorted, merged spans, so the callback's lookup is a binary search.
        std::vector<std::pair<ea_t, ea_t>> spans;
        for ( const auto &x : ranges )
            if ( x.first < x.second )
                spans.push_back(x);
        std::sort(spans.begin(), spans.end());
        std::vector<std::pair<ea_t, ea_t>> merged;
        for ( const auto &x : spans )
        {
            if ( !merged.empty() && x.first <= merged.back().second )
                merged.back().second = std::max(merged.back().second, x.second);
            else
                merged.push_back(x);
        }
        if ( merged.empty() )
            return r;

        // One bit per byte of scope, so the scope is capped: a caller passing
        // a whole address space would otherwise ask for terabytes of bitmap.
        // The core's coverage command already stops at 512 MiB.
        static const uint64_t kMaxScopeBytes = 1ull << 30;
        uint64_t total = 0;
        for ( const auto &x : merged )
            total += (uint64_t)(x.second - x.first);
        if ( total > kMaxScopeBytes )
        {
            set_error("the coverage scope spans %llu MiB, more than the %llu MiB "
                      "this backend maps at once", total >> 20, kMaxScopeBytes >> 20);
            return r;
        }

        UniqueCursor cur = new_engine_cursor();
        if ( !cur )
            return r;

        // One bit per byte of scope: compact where a set of millions of
        // addresses is not.
        struct Bin
        {
            ea_t lo = 0, hi = 0;
            std::vector<uint8_t> bits;
        };
        std::vector<Bin> bins;
        try
        {
            bins.resize(merged.size());
            for ( size_t i = 0; i < merged.size(); i++ )
            {
                bins[i].lo = merged[i].first;
                bins[i].hi = merged[i].second;
                bins[i].bits.assign((size_t)(((uint64_t)(merged[i].second - merged[i].first) + 7) / 8), 0);
            }
        }
        catch ( const std::bad_alloc & )
        {
            set_error("not enough memory for a coverage map of %llu MiB", total >> 23);
            return r;
        }

        // Cached last hit, per engine thread: consecutive instructions almost
        // always land in the same span, so the search is only paid at module
        // changes. The replay is parallel (a set of addresses does not
        // depend on order), so the bits are set atomically; a bit already
        // set, by far the common case in a loop, is only read.
        struct Cache
        {
            Bin *b = nullptr;
        };
        PerThread<Cache> caches;
        auto on_exec = [&bins, &caches](ICursorView::MemoryWatchpointResult const &w,
                                        IThreadView const *) noexcept -> bool
        {
            uint64_t a = (uint64_t)w.Address;
            Cache *cache = nullptr;
            try
            {
                cache = &caches.local();
            }
            catch ( ... )
            {
            }
            Bin *b = cache != nullptr ? cache->b : nullptr;
            if ( b == nullptr || a < (uint64_t)b->lo || a >= (uint64_t)b->hi )
            {
                size_t lo = 0, hi = bins.size();
                while ( lo < hi )
                {
                    size_t mid = lo + (hi - lo) / 2;
                    if ( a < (uint64_t)bins[mid].lo )
                        hi = mid;
                    else
                        lo = mid + 1;
                }
                if ( lo == 0 )
                    return false;
                b = &bins[lo - 1];
                if ( a >= (uint64_t)b->hi )
                    return false;
                if ( cache != nullptr )
                    cache->b = b;
            }
            uint64_t off = a - (uint64_t)b->lo;
            std::atomic_ref<uint8_t> byte(b->bits[(size_t)(off >> 3)]);
            const uint8_t bit = (uint8_t)(1u << (off & 7));
            if ( (byte.load(std::memory_order_relaxed) & bit) == 0 )
                byte.fetch_or(bit, std::memory_order_relaxed);
            // Counting executions, not stopping on them: accepting would end
            // the replay at the first instruction that ran.
            return false;
        };

        // Segment filtering stays on: a narrow scope lets the engine skip the
        // parts of the recording that never touch it.
        bool complete;
        {
            ArmedSweep arm(cur.get(), kParallelSweep, EventMask::MemoryWatchpoint);
            for ( const auto &x : merged )
            {
                MemoryWatchpointData wp{};
                wp.Address    = GuestAddress{ (uint64_t)x.first };
                wp.Size       = (uint64_t)(x.second - x.first);
                wp.AccessMask = DataAccessMask::Execute;
                arm.watch(wp);
            }
            arm.on_watchpoint(on_exec);
            complete = arm.sweep(TtdPosition::Min, TtdPosition::Max, progress);
        }

        for ( const Bin &b : bins )
            for ( size_t i = 0; i < b.bits.size(); i++ )
                if ( b.bits[i] != 0 )
                    for ( int k = 0; k < 8; k++ )
                        if ( b.bits[i] & (1u << k) )
                            out->push_back(b.lo + (ea_t)(i * 8 + k));

        r.ran       = true;
        r.cancelled = !complete;
        return r;
    }

    //=======================================================================
    // Where calls from a range went
    //=======================================================================
    static const size_t kMaxTargetsPerSite = 16;
    static const size_t kMaxSites          = 20000;

    // Every call made from inside 'ranges', with each target it reached. The
    // engine says where a call went, not whether it was indirect (this
    // backend does not decode the instruction), so direct calls are reported
    // too and the caller keeps the indirect ones. Indirect jumps are not
    // reported.
    QueryResult MsTtdBackend::query_indirect_targets(const std::vector<std::pair<ea_t, ea_t>> &ranges,
                                                     bool jumps,
                                                     std::map<ea_t, std::vector<IndirectTarget>> *out,
                                                     ProgressSink *progress)
    {
        qnotused(jumps);
        QueryResult r;
        if ( !m_engine || out == nullptr )
            return r;
        std::vector<std::pair<ea_t, ea_t>> spans;
        for ( const auto &x : ranges )
            if ( x.first < x.second )
                spans.push_back(x);
        std::sort(spans.begin(), spans.end());
        if ( spans.empty() )
            return r;
        UniqueCursor cur = new_engine_cursor();
        if ( !cur )
            return r;

        struct Seen
        {
            uint64_t hits = 0;
            Position first;
        };
        using Sites = std::map<ea_t, std::map<ea_t, Seen>>;
        struct Shard
        {
            Sites  sites;
            size_t entries = 0;
        };
        bool hit_cap = false;

        auto in_scope = [&spans](ea_t a) noexcept -> bool
        {
            size_t lo = 0, hi = spans.size();
            while ( lo < hi )
            {
                size_t mid = lo + (hi - lo) / 2;
                if ( a < spans[mid].first )
                    hi = mid;
                else
                    lo = mid + 1;
            }
            return lo != 0 && a < spans[lo - 1].second;
        };

        // A site that reaches a great many targets is a dispatcher, and
        // listing hundreds of them helps nobody: the first few are kept, and
        // the first kMaxSites sites. "First" is by the recording's order. A
        // parallel replay (the answer is counts and earliest positions,
        // which do not depend on order) keeps every site and target, each
        // engine thread its own, and the merge below keeps the earliest, the
        // same ones a sequential replay keeps as it meets them. Past
        // kMaxEntries in one thread (a recording full of dispatchers) it
        // stops, and a sequential replay keeps them as it goes instead.
        static const size_t kMaxEntries = 1000000;
        PerThread<Shard>  shards;
        Shard             in_order;     // the sequential replay's, whichever thread calls back
        std::atomic<bool> overflow{ false };
        auto collect = [&](bool sequential) -> bool
        {
            auto on_call_ret = [&](GuestAddress target, GuestAddress fall_through, IThreadView const *t) noexcept
            {
                if ( (uint64_t)fall_through == 0 )
                    return;                         // a return, not a call
                // The callback fires on the call instruction, so the thread's
                // program counter is the call site.
                ea_t site = (ea_t)(uint64_t)t->GetProgramCounter();
                if ( !in_scope(site) )
                    return;
                try
                {
                    Shard &sh = sequential ? in_order : shards.local();
                    auto it = sh.sites.find(site);
                    if ( it == sh.sites.end() )
                    {
                        if ( sequential && sh.sites.size() >= kMaxSites )
                        {
                            hit_cap = true;
                            return;
                        }
                        it = sh.sites.emplace(site, std::map<ea_t, Seen>()).first;
                    }
                    const ea_t     tgt = (ea_t)(uint64_t)target;
                    const Position pos = to_core(t->GetPosition());
                    auto tt = it->second.find(tgt);
                    if ( tt == it->second.end() )
                    {
                        if ( sequential ? it->second.size() >= kMaxTargetsPerSite : sh.entries >= kMaxEntries )
                        {
                            if ( !sequential )
                                overflow.store(true, std::memory_order_relaxed);
                            return;
                        }
                        tt = it->second.emplace(tgt, Seen{ 0, pos }).first;
                        sh.entries++;
                    }
                    else if ( pos < tt->second.first )
                    {
                        tt->second.first = pos;     // met out of order
                    }
                    tt->second.hits++;
                }
                catch ( ... )
                {
                }
            };
            // A call/return callback is not a maskable event, so there is
            // nothing for segment filtering to work with.
            ArmedSweep arm(cur.get(), ReplayFlags::ReplayAllSegmentsWithoutFiltering
                                    | (sequential ? kSequentialSweep : kParallelSweep));
            arm.on_call_return(on_call_ret);
            StopFlagProgress sink(progress, overflow);
            return arm.sweep(TtdPosition::Min, TtdPosition::Max, &sink);
        };
        bool complete = collect(false);
        if ( overflow.load() && (progress == nullptr || !progress->cancelled()) )
        {
            shards.each([](Shard &sh) { Sites().swap(sh.sites); sh.entries = 0; });
            overflow = false;
            complete = collect(true);
        }

        // One map, each target's hits summed and its first time the earliest.
        Sites seen;
        auto merge = [&seen](Shard &sh)
        {
            for ( auto &[site, targets] : sh.sites )
            {
                if ( targets.empty() )
                    continue;           // its target was not kept
                std::map<ea_t, Seen> &into = seen[site];
                for ( auto &[tgt, s] : targets )
                {
                    auto [it, fresh] = into.emplace(tgt, s);
                    if ( fresh )
                        continue;
                    it->second.hits += s.hits;
                    if ( s.first < it->second.first )
                        it->second.first = s.first;
                }
            }
            Sites().swap(sh.sites);
        };
        shards.each(merge);
        merge(in_order);
        // The caps, as a sequential replay applies them: the earliest
        // targets of each site, and the sites first reached earliest.
        auto first_of = [](const std::map<ea_t, Seen> &targets)
        {
            Position p = targets.begin()->second.first;
            for ( const auto &[tgt, s] : targets )
                if ( s.first < p )
                    p = s.first;
            return p;
        };
        for ( auto &[site, targets] : seen )
        {
            if ( targets.size() <= kMaxTargetsPerSite )
                continue;
            std::vector<std::pair<Position, ea_t>> order;
            for ( const auto &[tgt, s] : targets )
                order.emplace_back(s.first, tgt);
            std::sort(order.begin(), order.end());
            for ( size_t i = kMaxTargetsPerSite; i < order.size(); i++ )
                targets.erase(order[i].second);
        }
        if ( seen.size() > kMaxSites )
        {
            std::vector<std::pair<Position, ea_t>> order;
            for ( const auto &[site, targets] : seen )
                order.emplace_back(first_of(targets), site);
            std::sort(order.begin(), order.end());
            for ( size_t i = kMaxSites; i < order.size(); i++ )
                seen.erase(order[i].second);
            hit_cap = true;
        }

        for ( const auto &[site, targets] : seen )
            for ( const auto &[tgt, s] : targets )
            {
                IndirectTarget it;
                it.target  = tgt;
                it.hits    = s.hits;
                it.first   = s.first;
                it.is_call = true;
                (*out)[site].push_back(it);
            }

        r.ran       = true;
        r.cancelled = !complete;
        r.truncated = hit_cap;
        return r;
    }

    //=======================================================================
    // Calls to functions
    //=======================================================================

    // Two parallel replays, where one sequential replay used to pair each
    // call with its return as it went (a stack of open calls per thread):
    //
    //   1. The call/return callback keeps the calls to the targets, with the
    //      address each returns to and the stack pointer at the call.
    //   2. The returns to those addresses. Few: an execute watchpoint on
    //      each, which segment filtering makes cheap. Many: the call/return
    //      callback again, keeping the returns to them.
    //
    // Then each call takes the first return to its address on its thread
    // with the stack back where it was at the call (a recursive call's
    // return comes first, deeper), before the thread's next call made at
    // that depth or above: by then the call has been left another way (an
    // exception, a longjmp), and it has no return of its own. That is the
    // sequential pairing's answer, which the order of a parallel replay's
    // callbacks cannot give directly.
    //
    // A broad pattern over a long trace produces tens of millions of calls;
    // the earliest kMaxRecords are kept.
    static const size_t kMaxRecords = 2000000;
    // Up to this many return addresses get an execute watchpoint each.
    static const size_t kMaxReturnWatchpoints = 4096;

    QueryResult MsTtdBackend::query_calls(const std::vector<ea_t> &targets, PositionRange when,
                                          std::vector<CallEvent> *out, ProgressSink *progress)
    {
        QueryResult r;
        if ( !m_engine || out == nullptr )
            return r;
        UniqueCursor cur = new_engine_cursor();
        if ( !cur )
            return r;

        const std::set<ea_t> wanted(targets.begin(), targets.end());
        struct Rec
        {
            CallEvent   ev;
            TtdPosition pos;            // the call instruction, as the engine has it
            uint64_t    ret_addr = 0;
            uint64_t    sp       = 0;   // at the call instruction, before its push
            uint32_t    utid     = 0;
            TtdPosition bound;          // its return, if any, comes before this
        };

        // ---- 1: the calls ----
        auto sweep_calls = [&](TtdPosition first, TtdPosition last, EarliestEvents<Rec> &recs,
                               ProgressSink *sink) -> bool
        {
            auto on_call_ret = [&](GuestAddress instr, GuestAddress fall_through, IThreadView const *t) noexcept
            {
                if ( (uint64_t)fall_through == 0 )
                    return;                     // a return
                // CALL: instr == callee.
                const ea_t callee = (ea_t)(uint64_t)instr;
                if ( !wanted.empty() && wanted.find(callee) == wanted.end() )
                    return;
                try
                {
                    Rec rec;
                    rec.pos          = t->GetPosition();
                    // The callback fires at the call instruction: the ABI's
                    // 'pos', where arguments are read with the call-site
                    // stack layout.
                    rec.ev.pos       = to_core(rec.pos);
                    rec.ev.entry_pos = next_on_thread(rec.pos);
                    rec.ev.ret_pos   = Position::none();
                    rec.ev.tid       = (uint32_t)t->GetThreadInfo().Id;
                    rec.ev.site      = (ea_t)(uint64_t)t->GetProgramCounter();
                    rec.ev.target    = callee;
                    rec.ev.is_call   = true;
                    rec.ret_addr     = (uint64_t)fall_through;
                    rec.sp           = (uint64_t)t->GetStackPointer();
                    rec.utid         = (uint32_t)t->GetThreadInfo().UniqueId;
                    recs.add(rec);
                }
                catch ( ... )
                {
                }
            };
            ArmedSweep arm(cur.get(), ReplayFlags::ReplayAllSegmentsWithoutFiltering | kParallelSweep);
            arm.on_call_return(on_call_ret);
            return arm.sweep(first, last, sink);
        };
        std::vector<Rec> recs;
        bool truncated = false;
        const TtdPosition last = range_last(when);
        bool complete;
        {
            ScaledProgress stage(progress, 0, 70);
            complete = sweep_earliest<Rec>(range_first(when), last, kMaxRecords,
                                           [](const Rec &x) { return x.pos; }, sweep_calls, &stage,
                                           &recs, &truncated);
        }

        // ---- 2: their returns ----
        if ( complete && !recs.empty() )
        {
            // Each call's bound: the thread's next call made at the same
            // depth or above (the stack pointer no lower), found with a stack
            // of the calls still waiting for one. 'recs' is in position
            // order, so each thread's calls are in its own order.
            std::unordered_map<uint32_t, std::vector<size_t>> waiting;
            for ( size_t i = 0; i < recs.size(); i++ )
            {
                recs[i].bound = last;
                std::vector<size_t> &w = waiting[recs[i].utid];
                while ( !w.empty() && recs[w.back()].sp <= recs[i].sp )
                {
                    recs[w.back()].bound = recs[i].pos;
                    w.pop_back();
                }
                w.push_back(i);
            }
            // The calls by thread and return address, in position order.
            struct Key
            {
                uint32_t utid;
                uint64_t to;
                bool operator==(const Key &o) const { return utid == o.utid && to == o.to; }
            };
            struct KeyHash
            {
                size_t operator()(const Key &k) const { return std::hash<uint64_t>()(k.to * 31 + k.utid); }
            };
            std::unordered_map<Key, std::vector<size_t>, KeyHash> by_key;
            std::set<uint64_t> ret_addrs;
            for ( size_t i = 0; i < recs.size(); i++ )
            {
                by_key[Key{ recs[i].utid, recs[i].ret_addr }].push_back(i);
                ret_addrs.insert(recs[i].ret_addr);
            }

            // A return worth keeping is one some call could take: that
            // call's thread and address, inside its window, with the stack
            // back up to the call's. A pure test, so the returns of a
            // parallel replay are kept or dropped whatever their order; a
            // return that can belong to no call (most of them, when the
            // call/return callback reports every return) costs a lookup.
            struct Ret
            {
                TtdPosition pos;        // back at the return address
                uint64_t    sp = 0;     // there
                uint32_t    utid = 0;
                uint64_t    to = 0;
            };
            auto could_take = [&](const Ret &x) -> bool
            {
                auto it = by_key.find(Key{ x.utid, x.to });
                if ( it == by_key.end() )
                    return false;
                const std::vector<size_t> &calls = it->second;
                auto after = std::lower_bound(calls.begin(), calls.end(), x.pos,
                                              [&](size_t i, const TtdPosition &p) { return recs[i].pos < p; });
                // The calls before it, innermost first; recursion nests
                // their windows, so a few are looked at.
                size_t looked = 0;
                for ( auto k = after; k != calls.begin() && looked < 64; looked++ )
                {
                    const Rec &c = recs[*--k];
                    if ( x.pos < c.bound && c.sp <= x.sp )
                        return true;
                }
                return false;
            };
            // Each a return per call or so; past this, a pattern this broad
            // goes without the rest of its returns.
            const size_t kMaxReturns = recs.size() * 4 + 1024;
            std::atomic<size_t> nrets{ 0 };
            std::atomic<bool>   rets_capped{ false };
            PerThread<std::vector<Ret>> rets;
            auto keep = [&](const Ret &x)
            {
                if ( !could_take(x) )
                    return;
                if ( nrets.fetch_add(1, std::memory_order_relaxed) >= kMaxReturns )
                {
                    rets_capped.store(true, std::memory_order_relaxed);
                    return;
                }
                rets.local().push_back(x);
            };

            TtdPosition from = recs.front().pos;
            ScaledProgress stage(progress, 70, 30);
            const uint64_t ptr_size = m_info.is64 ? 8 : 4;
            if ( ret_addrs.size() <= kMaxReturnWatchpoints )
            {
                // Execute watchpoints: the position is the first instruction
                // back in the caller, and the stack pointer is there.
                auto on_exec = [&](ICursorView::MemoryWatchpointResult const &w, IThreadView const *t) noexcept -> bool
                {
                    try
                    {
                        Ret x;
                        x.pos  = t->GetPosition();
                        x.sp   = (uint64_t)t->GetStackPointer();
                        x.utid = (uint32_t)t->GetThreadInfo().UniqueId;
                        x.to   = (uint64_t)w.Address;
                        keep(x);
                    }
                    catch ( ... )
                    {
                    }
                    return false;
                };
                ArmedSweep arm(cur.get(), kParallelSweep, EventMask::MemoryWatchpoint);
                for ( uint64_t a : ret_addrs )
                {
                    MemoryWatchpointData wp{};
                    wp.Address    = GuestAddress{ a };
                    wp.Size       = 1;
                    wp.AccessMask = DataAccessMask::Execute;
                    arm.watch(wp);
                }
                arm.on_watchpoint(on_exec);
                complete = arm.sweep(from, last, &stage);
            }
            else
            {
                // The call/return callback: it fires at the return
                // instruction, with the return address still on the stack.
                auto on_call_ret = [&](GuestAddress instr, GuestAddress fall_through, IThreadView const *t) noexcept
                {
                    if ( (uint64_t)fall_through != 0 || ret_addrs.count((uint64_t)instr) == 0 )
                        return;                 // a call, or a return to no call kept
                    try
                    {
                        Ret x;
                        x.pos  = from_core(next_on_thread(t->GetPosition()));
                        x.sp   = (uint64_t)t->GetStackPointer() + ptr_size;
                        x.utid = (uint32_t)t->GetThreadInfo().UniqueId;
                        x.to   = (uint64_t)instr;
                        keep(x);
                    }
                    catch ( ... )
                    {
                    }
                };
                ArmedSweep arm(cur.get(), ReplayFlags::ReplayAllSegmentsWithoutFiltering | kParallelSweep);
                arm.on_call_return(on_call_ret);
                complete = arm.sweep(from, last, &stage);
            }

            // Pair: each call takes the first return it could.
            std::unordered_map<Key, std::vector<Ret>, KeyHash> rets_by_key;
            rets.each([&](std::vector<Ret> &v)
            {
                for ( const Ret &x : v )
                    rets_by_key[Key{ x.utid, x.to }].push_back(x);
                std::vector<Ret>().swap(v);
            });
            for ( auto &[key, v] : rets_by_key )
                std::sort(v.begin(), v.end(), [](const Ret &a, const Ret &b) { return a.pos < b.pos; });
            for ( Rec &c : recs )
            {
                auto it = rets_by_key.find(Key{ c.utid, c.ret_addr });
                if ( it == rets_by_key.end() )
                    continue;
                const std::vector<Ret> &v = it->second;
                auto k = std::upper_bound(v.begin(), v.end(), c.pos,
                                          [](const TtdPosition &p, const Ret &x) { return p < x.pos; });
                for ( ; k != v.end() && k->pos < c.bound; ++k )
                    if ( c.sp <= k->sp )
                    {
                        c.ev.ret_pos = to_core(k->pos);
                        break;
                    }
            }
            if ( rets_capped.load() )
                msttd_log("[ida-ttd] calls: more than %llu returns to pair; the rest have none.\n",
                          (unsigned long long)kMaxReturns);
        }

        out->reserve(out->size() + recs.size());
        for ( const Rec &rec : recs )
            out->push_back(rec.ev);
        r.ran       = true;
        r.cancelled = !complete;
        r.truncated = truncated;
        return r;
    }
}
