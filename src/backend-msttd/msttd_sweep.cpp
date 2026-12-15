#include "backend-msttd/msttd_sweep.h"

#include <condition_variable>

using namespace TTD;
using namespace TTD::Replay;

namespace idattd
{
    static const int POLL_MS = 50;

    bool msttd_sweep(ICursorView *cursor, TTD::Replay::Position first, TTD::Replay::Position last,
                     ProgressSink *progress)
    {
        if ( cursor == nullptr )
            return false;

        // The replay flags are the caller's (ArmedSweep): filtering (a
        // maskable watchpoint lets the engine skip segments, a call/return
        // callback does not), and whether the segments replay one at a time
        // (kSequentialSweep) or in parallel (kParallelSweep).

        // A percentage over sequence numbers. The engine calls back on the
        // replaying thread, so it only stores a number; a parallel replay
        // reports segments as they finish, not in order, so the percentage
        // only ever rises.
        const uint64_t from = first.IsValid() && first != TTD::Replay::Position::Min ? (uint64_t)first.Sequence : 0;
        // 'last' may be Position::Max; the cursor clamps a seek to the trace's
        // real end, which is the number a percentage needs. A real position
        // already says it: the seek (about 17 ms) is only for Max, since
        // callers such as query_register_change run many short sweeps.
        uint64_t to = 0;
        if ( last.IsValid() && last != TTD::Replay::Position::Max )
        {
            to = (uint64_t)last.Sequence;
        }
        else
        {
            cursor->SetPosition(last);
            to = (uint64_t)cursor->GetPosition().Sequence;
        }
        std::atomic<uint32_t> pct{ 0 };
        auto on_progress = [&pct, from, to](TTD::Replay::Position const &p) noexcept
        {
            uint64_t seq = (uint64_t)p.Sequence;
            if ( to <= from )
                return;
            const uint32_t now = (uint32_t)(seq >= to ? 100 : seq <= from ? 0 : (seq - from) * 100 / (to - from));
            if ( now > pct.load(std::memory_order_relaxed) )
                pct.store(now, std::memory_order_relaxed);
        };
        cursor->SetReplayProgressCallback(on_progress);
        cursor->SetPosition(first);

        std::mutex              mu;
        std::condition_variable cv;
        bool                    done = false;
        // A replay that threw did not reach 'last': reported like a stop, so
        // a partial answer is not kept as the whole one.
        std::atomic<bool>       threw{ false };
        std::thread worker([cursor, last, &mu, &cv, &done, &threw]()
        {
            try { cursor->ReplayForward(last); } catch ( ... ) { threw = true; }
            {
                std::lock_guard<std::mutex> lock(mu);
                done = true;
            }
            cv.notify_one();
        });

        // Woken as soon as the replay ends, not at the next poll: callers such
        // as query_register_change run many short sweeps in a row, and a fixed
        // sleep would cost each one a whole interval.
        bool stopped = false;
        uint32_t shown = 101;
        std::unique_lock<std::mutex> lock(mu);
        while ( !done )
        {
            lock.unlock();
            if ( !stopped && progress != nullptr && progress->cancelled() )
            {
                stopped = true;
                cursor->InterruptReplay();
            }
            uint32_t now = pct.load(std::memory_order_relaxed);
            if ( progress != nullptr && now != shown )
            {
                progress->report(now);
                shown = now;
            }
            lock.lock();
            cv.wait_for(lock, std::chrono::milliseconds(POLL_MS), [&done] { return done; });
        }
        lock.unlock();
        worker.join();
        cursor->SetReplayProgressCallback(nullptr, 0);
        return !stopped && !threw;
    }

    ArmedSweep::ArmedSweep(ICursorView *cursor, ReplayFlags flags)
        : m_cursor(cursor), m_oldEvents(cursor->GetEventMask())
    {
        m_cursor->SetReplayFlags(flags);
    }

    ArmedSweep::ArmedSweep(ICursorView *cursor, ReplayFlags flags, EventMask events)
        : ArmedSweep(cursor, flags)
    {
        m_cursor->SetEventMask(events);
        m_events = true;
    }

    bool ArmedSweep::watch(const MemoryWatchpointData &wp)
    {
        if ( !m_cursor->AddMemoryWatchpoint(wp) )
            return false;
        try
        {
            m_watched.push_back(wp);
        }
        catch ( ... )
        {
            // Not removable later, so not left behind either.
            m_cursor->RemoveMemoryWatchpoint(wp);
            return false;
        }
        return true;
    }

    void ArmedSweep::disarm()
    {
        if ( !m_armed )
            return;
        m_armed = false;
        if ( m_watchCb )
            m_cursor->SetMemoryWatchpointCallback(nullptr, 0);
        if ( m_callRetCb )
            m_cursor->SetCallReturnCallback(nullptr, 0);
        if ( m_gapCb )
            m_cursor->SetGapEventCallback(nullptr, 0);
        if ( m_regCb )
            m_cursor->SetRegisterChangedCallback(nullptr, 0);
        for ( const MemoryWatchpointData &wp : m_watched )
            m_cursor->RemoveMemoryWatchpoint(wp);
        m_watched.clear();
        if ( m_events )
            m_cursor->SetEventMask(m_oldEvents);
    }

    SharedRun::Turn SharedRun::enter(ProgressSink *progress, const std::function<bool()> &ready)
    {
        std::unique_lock<std::mutex> lock(m_mu);
        for ( ;; )
        {
            if ( ready() )
                return Turn::Ready;
            if ( !m_running )
            {
                m_running = true;
                m_pct.store(0, std::memory_order_relaxed);
                return Turn::Run;
            }
            // The caller's sink is not called with the lock held: it calls
            // into the core, which the runner may be calling too. Each turn
            // of the loop looks at 'ready' and 'm_running' again under the
            // lock, so a runner that finishes meanwhile is not missed.
            lock.unlock();
            if ( progress != nullptr )
            {
                if ( progress->cancelled() )
                    return Turn::Cancelled;
                progress->report(m_pct.load(std::memory_order_relaxed));
            }
            lock.lock();
            if ( m_running )
                m_cv.wait_for(lock, std::chrono::milliseconds(POLL_MS));
        }
    }

    void SharedRun::leave()
    {
        {
            std::lock_guard<std::mutex> lock(m_mu);
            m_running = false;
        }
        m_cv.notify_all();
    }

    // More workers than this gain little (measured: 16 workers on a 24-thread
    // machine cut 41 s of seeks and reads to 3 s) and each cursor holds its
    // own cache.
    static const size_t kMaxWorkers = 16;

    bool msttd_parallel(size_t items, size_t min_per_worker, ProgressSink *progress, const ParallelWork &work)
    {
        if ( items == 0 )
            return true;
        size_t workers = std::max<size_t>(1, std::thread::hardware_concurrency());
        workers = std::min(workers, kMaxWorkers);
        workers = std::min(workers, std::max<size_t>(1, items / std::max<size_t>(1, min_per_worker)));

        // About eight stretches a worker: enough to even out, few enough
        // that a worker's items stay mostly together.
        const size_t chunk = std::max<size_t>(1, items / (workers * 8));
        std::atomic<size_t> next_item{ 0 };
        const ParallelNext next = [&next_item, chunk, items](size_t *begin, size_t *end) -> bool
        {
            const size_t b = next_item.fetch_add(chunk);
            if ( b >= items )
                return false;
            *begin = b;
            *end   = std::min(items, b + chunk);
            return true;
        };

        std::atomic<size_t> done{ 0 };
        std::atomic<size_t> finished{ 0 };
        std::atomic<bool>   stop{ false };
        std::atomic<bool>   threw{ false };
        std::mutex              mu;
        std::condition_variable cv;
        std::vector<std::thread> pool;
        pool.reserve(workers);
        for ( size_t w = 0; w < workers; w++ )
        {
            pool.emplace_back([&]()
            {
                // A worker that threw left its items undone: the whole is
                // reported as stopped, as if cancelled, never as complete.
                // The others take what is left of the work.
                try { work(next, done, stop); } catch ( ... ) { threw = true; }
                {
                    std::lock_guard<std::mutex> lock(mu);
                    finished++;
                }
                cv.notify_one();
            });
        }
        bool stopped = false;
        std::unique_lock<std::mutex> lock(mu);
        while ( finished.load() < workers )
        {
            lock.unlock();
            if ( progress != nullptr )
            {
                if ( !stopped && progress->cancelled() )
                {
                    stopped = true;
                    stop = true;
                }
                progress->report(uint32_t(std::min(done.load(), items) * 100 / items));
            }
            lock.lock();
            cv.wait_for(lock, std::chrono::milliseconds(POLL_MS), [&] { return finished.load() >= workers; });
        }
        lock.unlock();
        for ( std::thread &t : pool )
            t.join();
        return !stopped && !threw;
    }
}
