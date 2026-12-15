#pragma once

#include "backend-msttd/msttd_pch.h"
#include "core/backend.h"

#include <condition_variable>
#include <memory>
#include <thread>

namespace idattd
{
    // How a sweep's segments are replayed, beside the filtering flag.
    //
    // Sequential: one segment at a time, so the callbacks never run at once
    // and each thread's events come in that thread's order. Whatever
    // carries a thread's state from one event to the next (its open calls)
    // needs it. Across threads the order is nearly but not quite the
    // positions' (measured 2026-12-15: 12 of 1,212,958 writes in
    // test-sample.run came after a later position of another thread), so
    // "the latest of all threads" is decided by position, not by arrival.
    //
    // Parallel: the engine's default, segments on as many threads as it
    // likes, so the callbacks run concurrently and out of order. Measured
    // 2026-12-15 on 24 hardware threads, whole-recording sweeps ran 3 to 6
    // times faster (wmplayer01.run, 528 MB: call/return 13.2 s -> 3.2 s, a
    // write watchpoint over user space 19.8 s -> 4.9 s, an execute
    // watchpoint over ntdll 13.2 s -> 2.3 s). For a callback whose answer
    // does not depend on order: a set, counts, or events sorted afterwards,
    // kept per engine thread (PerThread) and merged after the replay.
    constexpr TTD::Replay::ReplayFlags kSequentialSweep = TTD::Replay::ReplayFlags::ReplaySegmentsSequentially;
    constexpr TTD::Replay::ReplayFlags kParallelSweep   = TTD::Replay::ReplayFlags::None;

    // Replay a Microsoft recording from 'first' to 'last' on 'cursor' for a
    // query, with progress and Cancel through 'progress' (nothing of IDA's).
    //
    // The caller owns the cursor and what the sweep looks for (watchpoints,
    // event mask, callbacks, and the replay flags, kSequentialSweep or
    // kParallelSweep), set before and detached after. This adds what every
    // sweep needs: a worker thread, the percentage, and InterruptReplay on
    // Cancel.
    //
    // The progress callback is installed here; the caller must not set one.
    // Returns true when the replay ran to the end, false when it was stopped.
    bool msttd_sweep(TTD::Replay::ICursorView *cursor, TTD::Replay::Position first,
                     TTD::Replay::Position last, ProgressSink *progress);

    // One T for each thread that calls local(): the state a parallel sweep's
    // callback keeps, so the engine's threads never share it and need no
    // lock per event. After the replay, each() visits all of them, for the
    // caller to merge. local() takes a lock only the first time a thread
    // asks (and when the thread last asked another PerThread of the same
    // type), and may throw (bad_alloc), which a noexcept callback catches.
    template <typename T>
    class PerThread
    {
    public:
        PerThread() : m_id(next_id()) {}
        PerThread(const PerThread &) = delete;
        PerThread &operator=(const PerThread &) = delete;

        T &local()
        {
            Slot &s = slot();
            if ( s.owner == m_id )
                return *static_cast<T *>(s.p);
            const std::thread::id me = std::this_thread::get_id();
            std::lock_guard<std::mutex> lock(m_mu);
            T *mine = nullptr;
            for ( auto &e : m_all )
                if ( e.first == me )
                    mine = e.second.get();
            if ( mine == nullptr )
            {
                m_all.emplace_back(me, std::make_unique<T>());
                mine = m_all.back().second.get();
            }
            s.owner = m_id;
            s.p     = mine;
            return *mine;
        }

        // Only once the replay is over: no callback may still be running.
        template <typename F> void each(F &&f)
        {
            for ( auto &e : m_all )
                f(*e.second);
        }

    private:
        // The last PerThread<T> this thread used. Ids are never reused, so a
        // slot left by an object that has since died never matches another.
        struct Slot
        {
            uint64_t owner = 0;
            void    *p     = nullptr;
        };
        static Slot &slot()
        {
            thread_local Slot s;
            return s;
        }
        static uint64_t next_id()
        {
            static std::atomic<uint64_t> n{ 0 };
            return ++n;
        }

        const uint64_t m_id;
        std::mutex     m_mu;
        std::vector<std::pair<std::thread::id, std::unique_ptr<T>>> m_all;
    };

    // A progress sink that also stops the sweep once 'stop' is set: how a
    // parallel sweep that gathered more than it may keep ends early. Whether
    // the user cancelled is still the inner sink's to say.
    class StopFlagProgress : public ProgressSink
    {
    public:
        StopFlagProgress(ProgressSink *to, const std::atomic<bool> &stop) : m_to(to), m_stop(stop) {}
        void report(uint32_t pct) override
        {
            if ( m_to != nullptr )
                m_to->report(pct);
        }
        bool cancelled() override
        {
            return m_stop.load(std::memory_order_relaxed) || (m_to != nullptr && m_to->cancelled());
        }
    private:
        ProgressSink            *m_to;
        const std::atomic<bool> &m_stop;
    };

    // Events a parallel sweep gathers for a list capped at 'cap', where a
    // sequential sweep kept the first 'cap' in the recording's order and the
    // parallel one gets them in any order. It keeps a little more than the
    // cap (the guard), then says it is full; sweep_earliest() then knows the
    // earliest 'cap' it holds end at some position, so at least 'cap' events
    // lie before it, and replays only that far again. The answer is the
    // sequential sweep's, at a parallel sweep's speed, and a sweep whose
    // cap is reached early ends early instead of replaying on to the end.
    template <typename Ev>
    class EarliestEvents
    {
    public:
        explicit EarliestEvents(size_t cap) : m_guard(cap + std::max<size_t>(cap / 4, 1024)) {}

        // From the callback, on any thread. False once the guard is reached:
        // the event was not kept, and the sweep is being stopped. May throw.
        bool add(const Ev &e)
        {
            if ( m_full.load(std::memory_order_relaxed) )
                return false;
            if ( m_count.fetch_add(1, std::memory_order_relaxed) >= m_guard )
            {
                m_full.store(true, std::memory_order_relaxed);
                return false;
            }
            m_shards.local().push_back(e);
            return true;
        }
        bool full() const { return m_full.load(std::memory_order_relaxed); }
        const std::atomic<bool> &full_flag() const { return m_full; }

        // After the sweep: everything kept, in no particular order.
        std::vector<Ev> take()
        {
            std::vector<Ev> all;
            size_t n = 0;
            m_shards.each([&n](std::vector<Ev> &v) { n += v.size(); });
            all.reserve(n);
            m_shards.each([&all](std::vector<Ev> &v)
            {
                all.insert(all.end(), v.begin(), v.end());
                std::vector<Ev>().swap(v);
            });
            return all;
        }

    private:
        const size_t              m_guard;
        std::atomic<size_t>       m_count{ 0 };
        std::atomic<bool>         m_full{ false };
        PerThread<std::vector<Ev>> m_shards;
    };

    // Up to 'cap' events from [first, last), the earliest ones, gathered by
    // parallel sweeps. 'sweep(first, last, events, progress)' arms a cursor
    // with a callback that hands each event to 'events.add' and replays
    // [first, last) through msttd_sweep with 'progress'; it returns whether
    // the replay ran to the end. 'pos_of(ev)' is an event's TTD position.
    // '*out' gets the events sorted by position; '*capped' says the cap cut
    // the list. Returns false when cancelled, or when a sweep could not run
    // (then '*out' holds what was gathered).
    template <typename Ev, typename PosOf, typename Sweep>
    bool sweep_earliest(TTD::Replay::Position first, TTD::Replay::Position last, size_t cap,
                        PosOf pos_of, Sweep sweep, ProgressSink *progress,
                        std::vector<Ev> *out, bool *capped)
    {
        using TTD::Replay::Position;
        auto earlier = [&pos_of](const Ev &a, const Ev &b) { return pos_of(a) < pos_of(b); };
        *capped = false;
        for ( ;; )
        {
            EarliestEvents<Ev> events(cap);
            StopFlagProgress sink(progress, events.full_flag());
            const bool complete = sweep(first, last, events, &sink);
            std::vector<Ev> got = events.take();
            if ( !events.full() || got.size() < cap )
            {
                std::stable_sort(got.begin(), got.end(), earlier);
                if ( got.size() > cap )
                {
                    got.resize(cap);
                    *capped = true;
                }
                *out = std::move(got);
                return complete;
            }
            if ( progress != nullptr && progress->cancelled() )
            {
                *out = std::move(got);
                return false;
            }
            // Full: the 'cap' earliest gathered end at 'cut', so at least
            // 'cap' events lie in [first, cut], and none after it is kept.
            std::nth_element(got.begin(), got.begin() + (ptrdiff_t)(cap - 1), got.end(), earlier);
            Position next = pos_of(got[cap - 1]);
            next.Steps = (TTD::Replay::StepCount)((uint64_t)next.Steps + 1);
            *capped = true;
            if ( !(next < last) )
            {
                // Over 'cap / 4' events at one position: no shorter stretch
                // to replay. What was gathered is the answer.
                std::stable_sort(got.begin(), got.end(), earlier);
                got.resize(cap);
                *out = std::move(got);
                return true;
            }
            last = next;
        }
    }

    // What one replay arms on a cursor (its flags, event mask, watchpoints
    // and callbacks). The watchpoints and callbacks are taken off again, and
    // the event mask put back, when this goes out of scope or at disarm();
    // the replay flags stay as set. The engine keeps a pointer to each callable, not a copy, so
    // a callback left set when its lambda dies is called through a dangling
    // pointer by the next replay on that cursor; declaring the lambdas
    // before this object makes the order right by construction. The event
    // mask is put back as it was, so a cursor reused for one slot after
    // another (query_out_values) keeps its own. Replays run through sweep()
    // (msttd_sweep), or straight on cursor() when no progress is wanted.
    class ArmedSweep
    {
    public:
        // A call/return callback needs no event: that sweep leaves the mask
        // alone.
        ArmedSweep(TTD::Replay::ICursorView *cursor, TTD::Replay::ReplayFlags flags);
        ArmedSweep(TTD::Replay::ICursorView *cursor, TTD::Replay::ReplayFlags flags,
                   TTD::Replay::EventMask events);
        ~ArmedSweep() { disarm(); }
        ArmedSweep(const ArmedSweep &) = delete;
        ArmedSweep &operator=(const ArmedSweep &) = delete;

        // Removed again at disarm().
        bool watch(const TTD::Replay::MemoryWatchpointData &wp);

        template <typename F> void on_watchpoint(F &f)
        {
            m_cursor->SetMemoryWatchpointCallback(f);
            m_watchCb = true;
        }
        template <typename F> void on_call_return(F &f)
        {
            m_cursor->SetCallReturnCallback(f);
            m_callRetCb = true;
        }
        template <typename F> void on_gap(F &f, TTD::Replay::GapKindMask kinds, TTD::Replay::GapEventMask events)
        {
            m_cursor->SetGapKindMask(kinds);
            m_cursor->SetGapEventMask(events);
            m_cursor->SetGapEventCallback(f);
            m_gapCb = true;
        }
        // Reports only changes made outside execution (a syscall's results,
        // and the recorded results of cpuid and the like), and only from
        // segments the replay visits: it has no event to filter on, so it
        // needs ReplayAllSegmentsWithoutFiltering or another event there.
        template <typename F> void on_register_changed(F &f)
        {
            m_cursor->SetRegisterChangedCallback(f);
            m_regCb = true;
        }

        bool sweep(TTD::Replay::Position first, TTD::Replay::Position last, ProgressSink *progress)
        {
            return msttd_sweep(m_cursor, first, last, progress);
        }
        TTD::Replay::ICursorView *cursor() const { return m_cursor; }

        // Everything off, now rather than at the end of the scope: before the
        // cursor is used for something else.
        void disarm();

    private:
        TTD::Replay::ICursorView *m_cursor;
        TTD::Replay::EventMask    m_oldEvents;
        std::vector<TTD::Replay::MemoryWatchpointData> m_watched;
        bool m_watchCb   = false;
        bool m_callRetCb = false;
        bool m_gapCb     = false;
        bool m_regCb     = false;
        bool m_events    = false;   // the mask was set, and is put back
        bool m_armed     = true;
    };

    // One whole-recording replay whose answer is kept (the syscall census,
    // the write scans), shared between callers that ask at the same time:
    // the first runs it and the others wait for its answer instead of each
    // replaying the whole recording too. A waiter still polls its own
    // Cancel, and sees the runner's percentage. When the runner gives up
    // (cancelled, or failed), the next waiter runs its own.
    class SharedRun
    {
    public:
        enum class Turn
        {
            Run,        // the caller runs it, wrapping its progress in a Runner
            Ready,      // the answer is kept: take it
            Cancelled,  // the caller's own Cancel, while it waited
        };
        // 'ready' says whether the answer is kept. It is asked with this
        // object's lock held, so it takes no lock that a runner holds while
        // it calls back in here.
        Turn enter(ProgressSink *progress, const std::function<bool()> &ready);

        // The runner's side, from enter() returning Run until it goes out of
        // scope, which lets the waiters look again: the runner keeps its
        // answer first. Its progress is passed on and shown to the waiters.
        class Runner : public ProgressSink
        {
        public:
            Runner(SharedRun &run, ProgressSink *progress) : m_run(run), m_to(progress) {}
            ~Runner() { m_run.leave(); }
            Runner(const Runner &) = delete;
            Runner &operator=(const Runner &) = delete;
            void report(uint32_t pct) override
            {
                m_run.m_pct.store(pct, std::memory_order_relaxed);
                if ( m_to != nullptr )
                    m_to->report(pct);
            }
            bool cancelled() override { return m_to != nullptr && m_to->cancelled(); }
        private:
            SharedRun    &m_run;
            ProgressSink *m_to;
        };

    private:
        void leave();

        std::mutex              m_mu;
        std::condition_variable m_cv;
        bool                    m_running = false;
        std::atomic<uint32_t>   m_pct{ 0 };
    };

    // Independent work on 'items' things that each need the engine at a
    // position of their own (a seek costs about 17 ms however near, so a
    // query that visits thousands of positions spends minutes seeking). The
    // engine serves separate cursors concurrently, so the items are shared
    // out between worker threads, each making its own cursors once:
    // work(next, done, stop) takes contiguous stretches with next(&begin,
    // &end) until it returns false, does each, adds one to 'done' per item
    // and returns early once 'stop' is set. Stretches are handed out as
    // workers ask, a few per worker, so one that meets slow seeks does not
    // hold up the rest, and neighbors (callers sort by position) still
    // share a cursor. At least 'min_per_worker' items a worker: a cursor is
    // free to make, but its first seek costs about 6 ms more than one near
    // where it already is (measured 2026-12-15). Progress and Cancel
    // through 'progress' from the calling thread. An exception from 'work'
    // ends that worker only, and is how a worker that cannot start (no
    // engine cursor) says so. Returns false when cancelled, or when a worker
    // threw (its items were not done).
    using ParallelNext = std::function<bool(size_t *begin, size_t *end)>;
    using ParallelWork = std::function<void(const ParallelNext &next, std::atomic<size_t> &done,
                                            const std::atomic<bool> &stop)>;
    bool msttd_parallel(size_t items, size_t min_per_worker, ProgressSink *progress, const ParallelWork &work);

    // One stage of a query made of several (replays, a scan of the modules),
    // reported as its share of one percentage: 'span' percent from 'from'.
    class ScaledProgress : public ProgressSink
    {
    public:
        ScaledProgress(ProgressSink *to, uint32_t from, uint32_t span) : m_to(to), m_from(from), m_span(span) {}
        void report(uint32_t pct) override
        {
            if ( m_to != nullptr )
                m_to->report(m_from + pct * m_span / 100);
        }
        bool cancelled() override { return m_to != nullptr && m_to->cancelled(); }
    private:
        ProgressSink *m_to;
        uint32_t      m_from, m_span;
    };
}
