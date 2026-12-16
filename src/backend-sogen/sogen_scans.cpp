// SPDX-License-Identifier: GPL-2.0-only
//
// ida-ttd's Sogen backend: the string and buffer scans, by a replay or
// from the recorded writes, and read_memory_at, which shares their pass.
// See sogen_state.h.

#include "backend-sogen/sogen_state.h"

#include <common/write_scans.h>
#include <common/byte_search.h>

#include <windows_emulator.hpp>
#include <ttd_session.hpp>
#include <ttd_string_scan.hpp>
#include <ttd_buffer_scan.hpp>

#include <condition_variable>
#include <deque>
#include <thread>

namespace idattd::sogen
{
    // ------------------------------------------------------------ replay scans

    // The position of text that appeared at 'step'. A step at or before the
    // recording's start means "there from the start"; for a fork's recording,
    // which starts at the fork position, before_step would give a position
    // before its first.
    ittd_position appeared_at(const ttd::trace &t, uint64_t step)
    {
        return step <= first_position(t) ? at(first_position(t)) : before_step(step);
    }

    // Replay the whole recording with a scanner attached. A divergence
    // (typically this machine's files differing from those a host recording
    // ran against) does not end the scan: the next checkpoint holds the
    // recording's own state, so the scan restores it and goes on. 'leaving'
    // runs before the restore and 'restored' after it. A scanner that cannot
    // watch a restore (the buffer scanner owns the emulator's only
    // mapping-change callback, which seek needs) is put away and a new one
    // attached; one that can is shown the restored memory. Returns what was
    // skipped, in words, or "" when nothing was. Strict replays still fail at
    // the first divergence.
    std::string replay_scan(::sogen::windows_emulator &emu, ttd::trace &t, const std::function<void()> &attach,
                            const std::function<void()> &leaving, const std::function<void()> &restored,
                            bool strict, const ittd_progress *progress)
    {
        try
        {
            ttd::replay_to_end(emu, t, attach, strict, true, control(progress));
            return std::string();
        }
        catch ( const ttd::divergence_error &e )
        {
            if ( strict )
                throw;
            std::string first = e.what();
            const uint64_t end = t.metadata().instruction_count;
            uint64_t skipped = 0;
            int gaps = 0;
            for ( ;; )
            {
                const uint64_t at = emu.get_executed_instructions();
                uint64_t next = end;
                for ( const auto &c : t.checkpoints() )
                    if ( c.step > at )
                    {
                        next = c.step;
                        break;
                    }
                skipped += next - at;
                gaps++;
                if ( next >= end )
                    break;
                leaving();
                ttd::seek(emu, t, next, strict, control(progress));
                restored();
                try
                {
                    ttd::run_to(emu, t, end, strict, control(progress));
                    break;
                }
                catch ( const ttd::divergence_error & )
                {
                }
            }
            // A fork's recording starts where it was forked, not at 0.
            const uint64_t total = end - std::min(end, t.start_position());
            char head[160];
            snprintf(head, sizeof(head), "the replay diverged from the recording %d time%s; %llu of %llu "
                     "instructions (%.1f%%) were skipped up to the next checkpoint. First: ",
                     gaps, gaps == 1 ? "" : "s", (unsigned long long)skipped, (unsigned long long)total,
                     total == 0 ? 0.0 : 100.0 * (double)skipped / (double)total);
            return head + first;
        }
    }

    // ------------------------------------------------------------ scans of the recorded writes
    //
    // A recording with write events and their bytes (the chunked formats, 7
    // on) already holds everything a string or buffer scan looks at: every
    // write, its step, the instruction that made it and what it stored. Read
    // from there, the scans run nothing (no registry, no emulation root, no
    // program re-run on this machine) and cannot diverge. The scanners
    // (common/write_scans.h) apply Sogen's rules, fed what its emulator hooks
    // would see:
    //
    //   - buffers: every guest write with its bytes, each execution and each
    //     mapping change, in recording order;
    //   - strings: after each instruction that wrote, the bytes around the
    //     write as memory then held them; and at the start, all committed
    //     memory.
    //
    // A recording without write data falls back to the replay.

    bool scans_from_recording(ttd::trace &t)
    {
        const uint64_t W = (uint64_t)ttd::access_kind::write;
        return t.has_access_data() && (t.access_mask() & W) == W;
    }

    // Guest memory as it stood after some step, for the string scan's reads.
    // A page is fetched from the recording when first read, then kept current
    // by every later write.
    class ShadowMemory
    {
    public:
        explicit ShadowMemory(ttd::trace &t) : m_t(t) {}

        // [addr, addr + n) as of 'position'. False when any of it is not
        // mapped (the emulator's read would fail); those bytes read as 0xFF.
        bool read(uint64_t addr, size_t n, uint8_t *out, uint64_t position)
        {
            bool all = true;
            while ( n != 0 )
            {
                const uint64_t page = addr / kPage;
                const size_t   off  = size_t(addr % kPage);
                const size_t   take = std::min<size_t>(n, kPage - off);
                const Page &p = fetch(page, position);
                memcpy(out, p.bytes.data() + off, take);
                if ( all && !p.all_mapped(off, take) )
                    all = false;
                out += take;
                addr += take;
                n -= take;
            }
            return all;
        }

        // As cursor_read_memory answers: [addr, addr + n) as of 'position',
        // known[i] 1 where the byte is mapped (out[i] its value), else 0
        // (out[i] 0).
        void read_known(uint64_t addr, size_t n, uint8_t *out, uint8_t *known, uint64_t position)
        {
            while ( n != 0 )
            {
                const uint64_t page = addr / kPage;
                const size_t   off  = size_t(addr % kPage);
                const size_t   take = std::min<size_t>(n, kPage - off);
                const Page &p = fetch(page, position);
                for ( size_t i = 0; i < take; i++ )
                {
                    const bool k = p.all_mapped(off + i, 1);
                    known[i] = k ? 1 : 0;
                    out[i]   = k ? p.bytes[off + i] : 0;
                }
                out += take;
                known += take;
                addr += take;
                n -= take;
            }
        }

        // A write, applied to the pages held; pages not held already have it
        // when fetched later.
        void apply(uint64_t addr, const uint8_t *b, size_t n)
        {
            while ( n != 0 )
            {
                const uint64_t page = addr / kPage;
                const size_t   off  = size_t(addr % kPage);
                const size_t   take = std::min<size_t>(n, kPage - off);
                auto it = m_pages.find(page);
                if ( it != m_pages.end() )
                {
                    memcpy(it->second.bytes.data() + off, b, take);
                    it->second.set_mapped(off, take);
                }
                b += take;
                addr += take;
                n -= take;
            }
        }

        // A mapping change: what the pages held is no longer there.
        void drop(uint64_t addr, uint64_t size)
        {
            if ( size == 0 )
                return;
            const uint64_t first = addr / kPage;
            const uint64_t last  = (addr + size - 1) / kPage;
            for ( auto it = m_pages.lower_bound(first); it != m_pages.end() && it->first <= last; )
                it = m_pages.erase(it);
        }

    private:
        // Every page read stays held for the rest of the pass (the scan of
        // the start reads all committed memory), so which bytes are mapped
        // is a bitmap: an eighth of the size of a flag per byte.
        struct Page
        {
            std::vector<uint8_t> bytes;
            uint64_t mapped[kPage / 64] = {};

            // The bits of word 'w' that [off, off + n) covers.
            static uint64_t word_mask(size_t w, size_t off, size_t n)
            {
                const size_t lo = std::max(off, w * 64) - w * 64;
                const size_t hi = std::min(off + n, w * 64 + 64) - w * 64;
                const uint64_t upto = hi == 64 ? ~0ull : (1ull << hi) - 1;
                return upto & ~((1ull << lo) - 1);
            }

            void set_mapped(size_t off, size_t n)
            {
                if ( n == 0 )
                    return;
                for ( size_t w = off / 64; w <= (off + n - 1) / 64; w++ )
                    mapped[w] |= word_mask(w, off, n);
            }

            bool all_mapped(size_t off, size_t n) const
            {
                if ( n == 0 )
                    return true;
                for ( size_t w = off / 64; w <= (off + n - 1) / 64; w++ )
                {
                    const uint64_t m = word_mask(w, off, n);
                    if ( (mapped[w] & m) != m )
                        return false;
                }
                return true;
            }
        };
        ttd::trace &m_t;
        std::map<uint64_t, Page> m_pages;

        const Page &fetch(uint64_t page, uint64_t position)
        {
            auto it = m_pages.find(page);
            if ( it != m_pages.end() )
                return it->second;
            Page p;
            p.bytes.assign(kPage, 0xFF);
            std::vector<std::optional<uint8_t>> got = m_t.memory_at(position, page * kPage, kPage);
            for ( size_t i = 0; i < got.size() && i < kPage; i++ )
            {
                if ( got[i] )
                {
                    p.bytes[i] = *got[i];
                    p.set_mapped(i, 1);
                }
            }
            return m_pages.emplace(page, std::move(p)).first->second;
        }
    };

    // A forward pass over the recording's writes, which read_memory_at and
    // visit_positions share, instead of a cursor seek and read per position.
    // A cursor read at a position walks back from it to the writes there,
    // which for the stack pages a syscall decoder reads is a fresh walk per
    // syscall (about 6 ms each: 35 s for the 5,599 syscalls of a test
    // recording). Here each page is read once, where it is first needed, and
    // kept up to date by applying the writes that follow, as the string scan
    // does (ShadowMemory).
    //
    // Exact only with checkpoint memory, where a position's bytes are the
    // latest write or host write before it, else the checkpoint's: a pass of
    // writes reproduces that. Without it memory_at also takes bytes from reads
    // and executions, which the pass would not see, so such a recording is
    // refused (ITTD_E_UNSUPPORTED) and the core reads per position as
    // before. MMIO pages, which no write describes, are read directly.
    class ForwardPass
    {
    public:
        // The pass's own readers: one for the events, one for memory_at, so
        // neither disturbs the other (as scan_recorded_writes).
        ForwardPass(const std::filesystem::path &path, std::vector<std::pair<uint64_t, uint64_t>> mmio)
            : m_events(open_forward_trace(path)), m_memory(open_forward_trace(path)), m_shadow(*m_memory),
              m_mmio(std::move(mmio))
        {
        }

        ttd::trace &events() { return *m_events; }

        // Calls visit(k) for each of 'stops' (positions, ascending) once
        // memory stands as memory_at shows it there: after the instruction at
        // the position. Stops as soon as every one is visited.
        void run(const std::vector<uint64_t> &stops, const std::function<void(size_t)> &visit,
                 const ttd::operation_control &ctl)
        {
            size_t next = 0;
            // Every stop before 'limit' (all of them for UINT64_MAX): the
            // writes at or before it are applied by now.
            auto answer = [&](uint64_t limit)
            {
                for ( ; next < stops.size() && stops[next] < limit; next++ )
                    visit(next);
            };

            ttd::trace &t = *m_events;
            std::span<const ttd::mapping_change> maps =
                t.has_mapping_changes() ? t.mapping_changes() : std::span<const ttd::mapping_change>();
            size_t next_map = 0;
            const uint64_t kinds = (uint64_t)ttd::access_kind::write | (uint64_t)ttd::access_kind::host_write;
            const uint64_t total_events = std::max<uint64_t>(t.metadata().event_count, 1);
            ttd::event_reader reader(t, 0);
            uint64_t seen = 0;
            while ( next < stops.size() )
            {
                std::optional<ttd::access_event> ev = reader.next(kinds);
                if ( !ev )
                    break;
                const uint64_t number = reader.last_number();
                if ( (++seen & 0xFFFF) == 0 )
                {
                    ctl.check();
                    ctl.report(number, total_events);
                }
                // Mapping changes up to this event drop what the pages held.
                // The stops before each change are visited first: a page
                // fetched again for one of them would show the memory before
                // the change, and the stops after it would then read that.
                // Never past this event's step, whose writes are not applied
                // yet.
                while ( next_map < maps.size() && maps[next_map].event_number <= number )
                {
                    const ttd::mapping_change &m = maps[next_map++];
                    answer(std::min(m.step, ev->step));
                    m_shadow.drop(m.address, m.size);
                }
                // The stops before this write's instruction see everything up
                // to and including their own.
                answer(ev->step);
                if ( ev->size == 0 )
                    continue;
                std::vector<std::byte> data = t.access_data(*ev);
                if ( data.size() != ev->size )
                    continue;
                m_shadow.apply(ev->address, reinterpret_cast<const uint8_t *>(data.data()), data.size());
            }
            while ( next_map < maps.size() )
            {
                const ttd::mapping_change &m = maps[next_map++];
                answer(m.step);
                m_shadow.drop(m.address, m.size);
            }
            answer(UINT64_MAX);
        }

        // [addr, addr + n) at 'pos', the stop being visited, as
        // cursor_read_memory answers: out[i] the byte and known[i] 1 where it
        // is mapped, else 0 and 0.
        void read(uint64_t pos, uint64_t addr, size_t n, uint8_t *out, uint8_t *known)
        {
            if ( !in_mmio(addr, addr + n) )
            {
                m_shadow.read_known(addr, n, out, known, pos);
                return;
            }
            std::vector<std::optional<uint8_t>> v = m_memory->memory_at(pos, addr, n);
            for ( size_t k = 0; k < n; k++ )
            {
                const bool have = k < v.size() && v[k].has_value();
                out[k]   = have ? *v[k] : 0;
                known[k] = have ? 1 : 0;
            }
        }

    private:
        std::unique_ptr<ttd::trace> m_events;
        std::unique_ptr<ttd::trace> m_memory;
        ShadowMemory m_shadow;
        std::vector<std::pair<uint64_t, uint64_t>> m_mmio;

        bool in_mmio(uint64_t lo, uint64_t hi) const
        {
            for ( const auto &[mlo, mhi] : m_mmio )
                if ( lo < mhi && mlo < hi )
                    return true;
            return false;
        }
    };

    // The MMIO ranges a forward pass reads directly; false (and the error set)
    // when the recording has no checkpoint memory, which the pass needs.
    static bool forward_pass_mmio(backend_t *b, const char *query, std::vector<std::pair<uint64_t, uint64_t>> *mmio)
    {
        std::lock_guard<std::mutex> lock(b->mtx);
        if ( !b->trace->has_checkpoint_memory() )
        {
            b->error.set(std::string(query) + " needs checkpoint memory; read per position instead");
            return false;
        }
        *mmio = b->mmio;
        return true;
    }

    // ittd_backend_api::read_memory_at: many reads, each at its own position,
    // in one forward pass.
    int read_memory_at(ittd_backend *hb, const ittd_mem_read *reads, size_t count,
                       uint8_t *buf, uint8_t *known, const ittd_progress *progress)
    {
        backend_t *b = B(hb);
        if ( b == nullptr || (count != 0 && (reads == nullptr || buf == nullptr || known == nullptr)) )
            return ITTD_E_BAD_ARG;
        return guarded(b->error, [&]()
        {
            std::vector<std::pair<uint64_t, uint64_t>> mmio;
            if ( !forward_pass_mmio(b, "read_memory_at", &mmio) )
                return ITTD_E_UNSUPPORTED;
            if ( count == 0 )
                return ITTD_OK;
            ForwardPass pass(b->path, std::move(mmio));

            struct Item
            {
                uint64_t pos = 0;
                size_t   index = 0;
            };
            std::vector<Item> items;
            items.reserve(count);
            for ( size_t i = 0; i < count; i++ )
            {
                if ( reads[i].size == 0 )
                    continue;
                memset(known + reads[i].offset, 0, (size_t)reads[i].size);
                Item it;
                if ( !resolve(pass.events(), reads[i].pos, &it.pos) )
                    continue;           // not a position: stays unknown
                it.index = i;
                items.push_back(it);
            }
            std::stable_sort(items.begin(), items.end(), [](const Item &x, const Item &y) { return x.pos < y.pos; });
            std::vector<uint64_t> stops(items.size());
            for ( size_t k = 0; k < items.size(); k++ )
                stops[k] = items[k].pos;

            pass.run(stops, [&](size_t k)
            {
                const ittd_mem_read &r = reads[items[k].index];
                pass.read(items[k].pos, r.addr, (size_t)r.size, buf + r.offset, known + r.offset);
            }, control(progress));
            return ITTD_OK;
        });
    }

    // ittd_backend_api::visit_positions: every visit in one forward pass, with
    // 'fn' called while the pass stands at the visit's position. A reader that
    // follows pointers (a syscall's arguments to a structure to a string)
    // then costs one pass, where read_memory_at costs one per level of
    // pointers and another for the results read just after each call. 'fn'
    // runs on this thread, in position order, a visit's phase 1 after its
    // phase 0.
    int visit_positions(ittd_backend *hb, const ittd_position *at, const ittd_position *after, size_t count,
                        ittd_visit_fn fn, void *ud, const ittd_progress *progress)
    {
        backend_t *b = B(hb);
        if ( b == nullptr || fn == nullptr || (count != 0 && at == nullptr) )
            return ITTD_E_BAD_ARG;
        return guarded(b->error, [&]()
        {
            std::vector<std::pair<uint64_t, uint64_t>> mmio;
            if ( !forward_pass_mmio(b, "visit_positions", &mmio) )
                return ITTD_E_UNSUPPORTED;
            if ( count == 0 )
                return ITTD_OK;
            ForwardPass pass(b->path, std::move(mmio));

            struct Visit
            {
                uint64_t pos = 0;
                size_t   index = 0;
                int      phase = 0;
            };
            std::vector<Visit> visits;
            visits.reserve(after != nullptr ? 2 * count : count);
            for ( size_t i = 0; i < count; i++ )
            {
                uint64_t pos = 0, later = 0;
                if ( !resolve(pass.events(), at[i], &pos) )
                    continue;
                visits.push_back(Visit{ pos, i, 0 });
                // An 'after' before its visit would have to be made first,
                // which the pass cannot do; the decoder only steps forward.
                if ( after != nullptr && resolve(pass.events(), after[i], &later) && later >= pos )
                    visits.push_back(Visit{ later, i, 1 });
            }
            std::stable_sort(visits.begin(), visits.end(), [](const Visit &x, const Visit &y)
            {
                return x.pos != y.pos ? x.pos < y.pos : x.phase < y.phase;
            });
            std::vector<uint64_t> stops(visits.size());
            for ( size_t k = 0; k < visits.size(); k++ )
                stops[k] = visits[k].pos;

            struct ReadContext
            {
                ForwardPass *pass;
                uint64_t pos;
            };
            // As the Microsoft backend's visit reads: buf zeroed, then the
            // bytes, returning how many leading ones are known. Nothing may
            // unwind into the caller's callback.
            const ittd_read_fn read = [](void *ctx, uint64_t addr, void *buf, size_t size) -> size_t
            {
                if ( buf == nullptr || size == 0 )
                    return 0;
                memset(buf, 0, size);
                if ( addr + size < addr )
                    size = (size_t)(0 - addr);
                try
                {
                    const ReadContext &rc = *static_cast<const ReadContext *>(ctx);
                    std::vector<uint8_t> known(size);
                    rc.pass->read(rc.pos, addr, size, static_cast<uint8_t *>(buf), known.data());
                    size_t n = 0;
                    while ( n < size && known[n] != 0 )
                        n++;
                    return n;
                }
                catch ( ... )
                {
                    memset(buf, 0, size);
                    return 0;
                }
            };
            pass.run(stops, [&](size_t k)
            {
                ReadContext ctx{ &pass, visits[k].pos };
                fn(ud, visits[k].index, visits[k].phase, read, &ctx);
            }, control(progress));
            return ITTD_OK;
        });
    }

    // A buffer the scanners found, as the ABI lists it.
    ittd_buffer_hit buffer_hit(uint64_t address, uint64_t size, uint64_t first_step, uint64_t last_step,
                               uint64_t writer_ip, uint64_t writes, const std::string &kind,
                               const std::string &preview)
    {
        ittd_buffer_hit h{};
        h.address   = address;
        h.size      = size;
        h.first_pos = before_step(first_step);
        h.last_pos  = before_step(last_step);
        h.writer_ip = writer_ip;
        h.writes    = writes;
        copy_str(h.kind, sizeof(h.kind), kind);
        copy_str(h.preview, sizeof(h.preview), preview);
        return h;
    }

    // A kept string as the ABI lists it.
    ittd_string_hit string_hit(const kept_string &s)
    {
        ittd_string_hit h{};
        h.address = s.address;
        h.pos     = s.pos;
        h.wide    = s.wide ? 1 : 0;
        h.length  = s.length;
        copy_str(h.text, sizeof(h.text), s.text);
        return h;
    }

    // The text a string's listing shows: what copy_str would put in its
    // ittd_string_hit, and no more.
    std::string listed_text(const std::string &value)
    {
        return value.substr(0, fitted_length(value, sizeof(ittd_string_hit::text)));
    }

    // The string scanner's search of each window, on worker threads.
    //
    // scan_recorded_writes reads some 1 KiB of memory around every write the
    // program made and searches it for strings: over 4 GB searched on
    // test-sample.sogttd, two thirds of the pass's time. The search depends
    // only on the bytes (StringScan::find), so the windows go out in batches
    // to workers while the pass reads on, and what each batch found is
    // offered on this thread in the order the windows were read: the same
    // offers in the same order as searching each window where it was read.
    class ParallelStringFind
    {
      public:
        ParallelStringFind(scans::StringScan<uint64_t> &scan, size_t workers) : m_scan(scan)
        {
            for ( size_t i = 0; i < workers; i++ )
                m_threads.emplace_back([this]() { work(); });
            m_cur = std::make_unique<Batch>();
        }

        ~ParallelStringFind()
        {
            {
                std::lock_guard<std::mutex> lock(m_mtx);
                m_stop = true;
            }
            m_ready.notify_all();
            for ( std::thread &th : m_threads )
                th.join();
        }

        // Room for a window of 'n' bytes at 'address', read as memory held
        // them at 'step'. keep() searches it, drop() forgets it.
        uint8_t *window(uint64_t address, size_t n, uint64_t step)
        {
            Batch &b = *m_cur;
            const size_t off = b.bytes.size();
            b.bytes.resize(off + n);
            b.wins.push_back(Window{ address, off, n, step });
            return b.bytes.data() + off;
        }

        void keep()
        {
            if ( m_cur->bytes.size() >= kBatchBytes )
                submit();
        }

        void drop()
        {
            Batch &b = *m_cur;
            b.bytes.resize(b.wins.back().off);
            b.wins.pop_back();
        }

        // Every window searched and its strings offered.
        void finish()
        {
            if ( !m_cur->wins.empty() )
                submit();
            offer_done(0);
        }

      private:
        static constexpr size_t kBatchBytes = 1u << 20;

        struct Window
        {
            uint64_t address = 0;
            size_t   off = 0, size = 0;
            uint64_t step = 0;
        };
        struct Found
        {
            uint64_t    address = 0, step = 0;
            bool        wide = false;
            std::string value;
        };
        struct Batch
        {
            std::vector<uint8_t> bytes;
            std::vector<Window>  wins;
            std::vector<Found>   found;
            std::exception_ptr   failure;
            bool                 done = false;
        };

        scans::StringScan<uint64_t>        &m_scan;
        std::vector<std::thread>            m_threads;
        std::unique_ptr<Batch>              m_cur;
        std::deque<std::unique_ptr<Batch>>  m_inflight;     // submitted, in order (this thread's)
        std::mutex                          m_mtx;
        std::condition_variable             m_ready;        // a batch to search, or stop
        std::condition_variable             m_finished;     // a batch searched
        std::deque<Batch *>                 m_queue;        // submitted, not yet taken
        bool                                m_stop = false;

        void search(Batch &b) const
        {
            for ( const Window &w : b.wins )
                m_scan.find(w.address, b.bytes.data() + w.off, w.size,
                            [&](uint64_t address, bool wide, std::string &&value)
                {
                    b.found.push_back(Found{ address, w.step, wide, std::move(value) });
                });
        }

        void work()
        {
            for ( ;; )
            {
                Batch *b = nullptr;
                {
                    std::unique_lock<std::mutex> lock(m_mtx);
                    m_ready.wait(lock, [this]() { return m_stop || !m_queue.empty(); });
                    if ( m_queue.empty() )
                        return;
                    b = m_queue.front();
                    m_queue.pop_front();
                }
                try
                {
                    search(*b);
                }
                catch ( ... )
                {
                    b->failure = std::current_exception();
                }
                {
                    std::lock_guard<std::mutex> lock(m_mtx);
                    b->done = true;
                }
                m_finished.notify_all();
            }
        }

        void submit()
        {
            std::unique_ptr<Batch> b = std::move(m_cur);
            m_cur = std::make_unique<Batch>();
            if ( m_threads.empty() )
            {
                search(*b);
                b->done = true;
                m_inflight.push_back(std::move(b));
            }
            else
            {
                {
                    std::lock_guard<std::mutex> lock(m_mtx);
                    m_queue.push_back(b.get());
                }
                m_inflight.push_back(std::move(b));
                m_ready.notify_one();
            }
            // A few batches a worker in flight: enough to keep them busy,
            // without holding the pass's whole output.
            offer_done(m_threads.size() * 4);
        }

        // Offer what the oldest batches found, waiting while more than
        // 'keep' are in flight; with 0, until none is.
        void offer_done(size_t keep)
        {
            while ( !m_inflight.empty() )
            {
                Batch &b = *m_inflight.front();
                {
                    std::unique_lock<std::mutex> lock(m_mtx);
                    if ( m_inflight.size() > keep )
                        m_finished.wait(lock, [&b]() { return b.done; });
                    else if ( !b.done )
                        return;
                }
                if ( b.failure )
                    std::rethrow_exception(b.failure);
                for ( const Found &f : b.found )
                    m_scan.offer(f.address, f.step, f.wide, f.value);
                m_inflight.pop_front();
            }
        }
    };

    // One pass over the recording for both answers. 'string_minimum' is the
    // shortest string kept. Without 'strings_out' the string scanner does not
    // run: it is most of the pass's work (a read of memory around every
    // write), which a listing of buffers alone has no use for.
    // '*strings_truncated' and '*buffers_truncated' say whether a scanner hit
    // its own limit on results, so the answer is a prefix.
    void scan_recorded_writes(const std::filesystem::path &path, size_t string_minimum,
                              const ittd_progress *progress,
                              std::vector<kept_string> *strings_out,
                              std::vector<ittd_buffer_hit> *buffers_out,
                              bool *strings_truncated, bool *buffers_truncated)
    {
        const bool want_strings = strings_out != nullptr;
        std::unique_ptr<ttd::trace> own = open_forward_trace(path);
        ttd::trace &t = *own;
        // The shadow's page reads use a reader of their own, so they never
        // disturb the event stream's.
        std::unique_ptr<ttd::trace> mem_trace = open_forward_trace(path);
        ShadowMemory shadow(*mem_trace);

        using namespace idattd::scans;
        StringScan<uint64_t> strings(string_minimum);
        BufferScan<uint64_t> buffers(250000);       // Sogen's: instructions
        // The search beside this thread's reading: up to 6 workers, more
        // than keep up with it.
        const size_t hw = std::max<size_t>(std::thread::hardware_concurrency(), 1);
        ParallelStringFind finder(strings, want_strings ? std::min<size_t>(hw - 1, 6) : 0);

        const uint64_t start = t.start_position();
        const uint64_t last  = last_position(t);

        // Cancel is checked per chunk while the start's memory is scanned:
        // every committed region, which can be hundreds of megabytes, before
        // the event loop's own checks begin.
        const ttd::operation_control start_ctl = control(progress);
        bool at_start = false;
        auto scan_range = [&](uint64_t address, uint64_t size, uint64_t read_at, uint64_t step)
        {
            for ( uint64_t off = 0; off < size; off += kScanChunk )
            {
                if ( at_start )
                    start_ctl.check();
                const uint64_t b = off > kStringContext ? off - kStringContext : 0;
                const uint64_t e = std::min<uint64_t>(size, off + kScanChunk + kStringContext);
                uint8_t *window = finder.window(address + b, size_t(e - b), step);
                if ( shadow.read(address + b, size_t(e - b), window, read_at) )
                {
                    finder.keep();
                    continue;
                }
                finder.drop();
                // Part of the window is unreadable: read it a page at a time,
                // on whole-page boundaries. Pieces taken from the window's
                // own (unaligned) start would each straddle the unmapped page
                // and fail too, losing everything near it.
                const uint64_t hi = address + e;
                for ( uint64_t p = address + b; p < hi; )
                {
                    const uint64_t next = std::min<uint64_t>(hi, (p & ~uint64_t(kPage - 1)) + kPage);
                    window = finder.window(p, size_t(next - p), step);
                    if ( shadow.read(p, size_t(next - p), window, read_at) )
                        finder.keep();
                    else
                        finder.drop();
                    p = next;
                }
            }
        };

        // ---- what memory held at the start ------------------------------------
        if ( want_strings && t.has_memory_regions() )
        {
            at_start = true;
            for ( const ttd::memory_region &r : t.memory_regions().regions )
            {
                if ( r.event_number != 0 || r.step != start )
                    continue;                           // a change, not the start map
                static const uint32_t MEM_COMMIT_ = 0x1000;
                if ( r.state != MEM_COMMIT_ || r.kind == 5 || r.kind == 6 )
                    continue;                           // MMIO, host-reserved
                scan_range(r.address, r.size, start, start);
            }
            at_start = false;
        }

        // ---- the writes, in order ----------------------------------------------
        const std::span<const ttd::mapping_change> maps =
            t.has_mapping_changes() ? t.mapping_changes() : std::span<const ttd::mapping_change>();
        size_t next_map = 0;

        // The guest writes of the current instruction, scanned for strings
        // once it is done, as Sogen does at the next instruction.
        std::vector<std::pair<uint64_t, uint64_t>> pending;
        uint64_t pending_step = 0;
        auto flush = [&]()
        {
            if ( pending.empty() )
                return;
            // The step after the writes, as the emulator counts it there.
            const uint64_t step = std::min(pending_step + 1, std::max<uint64_t>(last, pending_step));
            for ( const auto &[addr, size] : pending )
            {
                const uint64_t begin = addr > kStringContext ? addr - kStringContext : 0;
                const uint64_t end   = addr + size;
                scan_range(begin, end - begin + kStringContext, pending_step, step);
            }
            pending.clear();
        };

        const uint64_t kinds = (uint64_t)ttd::access_kind::write | (uint64_t)ttd::access_kind::host_write
                             | (uint64_t)ttd::access_kind::execute;
        const uint64_t total_events = std::max<uint64_t>(t.metadata().event_count, 1);
        const ttd::operation_control ctl = control(progress);
        ttd::event_reader reader(t, 0);
        uint64_t seen = 0;
        while ( std::optional<ttd::access_event> ev = reader.next(kinds) )
        {
            const uint64_t number = reader.last_number();
            if ( (++seen & 0xFFFF) == 0 )
                ctl.report(number, total_events);
            if ( ev->step != pending_step )
                flush();
            while ( next_map < maps.size() && maps[next_map].event_number <= number )
            {
                const ttd::mapping_change &m = maps[next_map++];
                shadow.drop(m.address, m.size);
                buffers.mapping_changed(m.address, m.size);
            }
            pending_step = ev->step;

            if ( ev->kind == ttd::access_kind::execute )
            {
                buffers.executed(ev->address, (size_t)ev->size);
                continue;
            }
            if ( ev->size == 0 )
                continue;
            std::vector<std::byte> data = t.access_data(*ev);
            if ( data.size() != ev->size )
                continue;
            const uint8_t *bytes = reinterpret_cast<const uint8_t *>(data.data());
            if ( want_strings )
                shadow.apply(ev->address, bytes, data.size());
            // Sogen's scanners hook the guest CPU's writes, not those Sogen
            // makes for the program (a syscall filling a buffer).
            if ( ev->kind != ttd::access_kind::write )
                continue;
            if ( want_strings )
                pending.emplace_back(ev->address, ev->size);
            for ( size_t off = 0; off < data.size(); off += kMaximumRegion )
            {
                const size_t n = std::min(kMaximumRegion, data.size() - off);
                buffers.ingest(ev->address + off, bytes + off, n, ev->step, ev->step, ev->ip);
            }
        }
        flush();
        finder.finish();
        buffers.finish();
        if ( strings_truncated != nullptr )
            *strings_truncated = strings.truncated;
        if ( buffers_truncated != nullptr )
            *buffers_truncated = buffers.truncated;

        if ( strings_out != nullptr )
        {
            strings.for_each([&](uint64_t address, const StringScan<uint64_t>::Entry &e)
            {
                kept_string s;
                s.address = address;
                s.pos     = appeared_at(t, e.pos);
                s.wide    = e.wide;
                s.length  = (uint32_t)e.value.size();
                s.text    = listed_text(e.value);
                strings_out->push_back(std::move(s));
            });
        }
        if ( buffers_out != nullptr )
            for ( const FoundBuffer<uint64_t> &r : buffers.results )
                buffers_out->push_back(buffer_hit(r.address, r.size, r.first, r.last, r.writer_ip, r.writes,
                                                  r.kind, r.preview));
    }

    // The byte search (common/byte_search.h) over the recorded writes, in
    // one pass, as scan_recorded_writes reads them: the shadow gives the
    // bytes around each write as memory then held them. The program's writes
    // are checked as the search's settings say; what the system wrote (Sogen
    // records it as host writes) and memory at the start are searched whole.
    std::vector<ittd_byte_hit> byte_search_recorded(const std::filesystem::path &path,
                                                    const ittd_byte_search &req,
                                                    const ittd_progress *progress, bool *cut)
    {
        std::unique_ptr<ttd::trace> own = open_forward_trace(path);
        ttd::trace &t = *own;
        if ( !scans_from_recording(t) )
            throw std::runtime_error("this recording has no write data to search (record it with access "
                                     "recording, as the strings and buffers listings need)");
        std::unique_ptr<ttd::trace> mem_trace = open_forward_trace(path);
        ShadowMemory shadow(*mem_trace);

        bytesearch::Pattern pat;
        pat.bytes.assign(req.pattern, req.pattern + req.length);
        if ( req.mask != nullptr )
            pat.mask.assign(req.mask, req.mask + req.length);
        else
            pat.mask.assign(req.length, 0xFF);
        if ( pat.anchor() >= pat.size() )
            throw std::runtime_error("the pattern has no byte that must match");
        bytesearch::Settings set;
        set.checks_per_page = req.checks_per_page;
        if ( req.max_hits != 0 )
            set.max_hits = (size_t)req.max_hits;
        // Positions are kept as the step after which a hit was seen.
        bytesearch::Search<uint64_t> search(pat, set);

        uint64_t s0 = 0, s1 = 0;
        step_range(t, req.when, &s0, &s1);
        const uint64_t start = t.start_position();
        const bool want_system  = (req.flags & ITTD_BSEARCH_SKIP_SYSTEM) == 0;
        const bool want_initial = (req.flags & ITTD_BSEARCH_SKIP_INITIAL) == 0;
        std::vector<std::pair<uint64_t, uint64_t>> skip;
        for ( size_t i = 0; req.skip != nullptr && i < req.skip_count; i++ )
            skip.emplace_back(req.skip[i].start, req.skip[i].end);
        auto skipped = [&](uint64_t lo, uint64_t hi)
        {
            auto it = std::upper_bound(skip.begin(), skip.end(), std::make_pair(lo, UINT64_MAX));
            return it != skip.begin() && hi <= std::prev(it)->second;
        };

        // ---- what memory held at the start --------------------------------------
        const ttd::operation_control ctl = control(progress);
        if ( want_initial && s0 <= start + 1 && t.has_memory_regions() )
        {
            for ( const ttd::memory_region &r : t.memory_regions().regions )
            {
                if ( r.event_number != 0 || r.step != start )
                    continue;                           // a change, not the start map
                static const uint32_t MEM_COMMIT_ = 0x1000;
                if ( r.state != MEM_COMMIT_ || r.kind == 5 || r.kind == 6 )
                    continue;                           // MMIO, host-reserved
                for ( uint64_t off = 0; off < r.size; off += scans::kScanChunk )
                {
                    ctl.check();
                    const uint64_t e = std::min<uint64_t>(r.size, off + scans::kScanChunk + pat.size() - 1);
                    search.search_range(r.address + off, r.address + e, start, bytesearch::kFoundStart,
                                        [&](uint64_t a, size_t n, uint8_t *out) { return shadow.read(a, n, out, start); });
                }
            }
        }

        // ---- the writes, in order ----------------------------------------------
        const std::span<const ttd::mapping_change> maps =
            t.has_mapping_changes() ? t.mapping_changes() : std::span<const ttd::mapping_change>();
        size_t next_map = 0;
        const uint64_t kinds = (uint64_t)ttd::access_kind::write | (uint64_t)ttd::access_kind::host_write;
        const uint64_t total_events = std::max<uint64_t>(t.metadata().event_count, 1);
        ttd::event_reader reader(t, 0);
        uint64_t seen = 0;
        while ( std::optional<ttd::access_event> ev = reader.next(kinds) )
        {
            const uint64_t number = reader.last_number();
            if ( (++seen & 0xFFFF) == 0 )
                ctl.report(number, total_events);
            while ( next_map < maps.size() && maps[next_map].event_number <= number )
            {
                const ttd::mapping_change &m = maps[next_map++];
                shadow.drop(m.address, m.size);
                search.unmapped(m.address, m.size);
            }
            if ( ev->step > s1 )
                break;
            if ( ev->size == 0 )
                continue;
            std::vector<std::byte> data = t.access_data(*ev);
            if ( data.size() != ev->size )
                continue;
            shadow.apply(ev->address, reinterpret_cast<const uint8_t *>(data.data()), data.size());
            if ( ev->step < s0 || skipped(ev->address, ev->address + ev->size) )
                continue;
            const uint64_t read_at = ev->step;
            auto read = [&](uint64_t a, size_t n, uint8_t *out) { return shadow.read(a, n, out, read_at); };
            if ( ev->kind == ttd::access_kind::write )
                search.wrote(ev->address, data.size(), ev->step + 1, ev->ip, read);
            else if ( want_system )
            {
                const uint64_t reach = pat.size() - 1;
                search.search_range(ev->address > reach ? ev->address - reach : 0,
                                    ev->address + ev->size + reach, ev->step + 1, bytesearch::kFoundSystem, read);
            }
        }
        const uint64_t end = std::min(s1, last_position(t));
        search.finish(end + 1, [&](uint64_t a, size_t n, uint8_t *out) { return shadow.read(a, n, out, end); });

        *cut = search.truncated;
        std::vector<ittd_byte_hit> v;
        v.reserve(search.hits.size());
        for ( const auto &[a, h] : search.hits )
        {
            ittd_byte_hit x{};
            x.address   = a;
            x.first     = appeared_at(t, h.first);
            x.writer_ip = h.writer_ip != 0 ? h.writer_ip : ITTD_BADADDR;
            x.flags     = h.flags;
            x.match_length = (uint32_t)std::min(pat.size(), sizeof(x.match));
            memcpy(x.match, h.match, x.match_length);
            v.push_back(x);
        }
        return v;
    }

    // What a replay scan's answer depends on besides the recording.
    std::string scan_key(const ittd_fork_settings *settings)
    {
        std::string key;
        if ( const uint32_t *v = setting_flags(settings); v != nullptr )
            key += std::to_string(*v);
        key += '|';
        if ( const char *const *v = setting_registry_dir(settings); v != nullptr && *v != nullptr )
            key += *v;
        key += '|';
        if ( const char *const *v = setting_emulation_root(settings); v != nullptr && *v != nullptr )
            key += *v;
        return key;
    }

    // Whether the open recording's scans read its writes (scans_from_recording).
    bool recorded_scans(backend_t *b)
    {
        std::lock_guard<std::mutex> lock(b->mtx);
        return scans_from_recording(*b->trace);
    }

    // The scan of the recorded writes for 'scan_min', run once and kept. The
    // same pass also fills the buffer answer.
    // '*truncated', when given, says whether the scan hit the string scanner's
    // own limit.
    const std::vector<kept_string> &recorded_strings(backend_t *b, size_t scan_min, const ittd_progress *progress,
                                                     bool *truncated)
    {
        const std::string key = "recorded|" + std::to_string(scan_min);
        auto found = b->scans.strings.find(key);
        if ( found == b->scans.strings.end() )
        {
            std::vector<kept_string> s;
            std::vector<ittd_buffer_hit> v;
            bool s_cut = false, v_cut = false;
            scan_recorded_writes(b->path, scan_min, progress, &s, &v, &s_cut, &v_cut);
            // The first scan's buffers are kept, so is the first scan's flag.
            if ( b->scans.buffers.emplace("recorded", std::move(v)).second )
                b->scans.buffers_truncated["recorded"] = v_cut;
            b->scans.strings_truncated[key] = s_cut;
            found = b->scans.strings.emplace(key, std::move(s)).first;
        }
        if ( truncated != nullptr )
            *truncated = b->scans.strings_truncated[key];
        return found->second;
    }

    // The buffers of the recorded writes, from a string scan that ran, or
    // else from a pass of their own without the string scanner.
    const std::vector<ittd_buffer_hit> &recorded_buffers(backend_t *b, const ittd_progress *progress, bool *truncated)
    {
        auto found = b->scans.buffers.find("recorded");
        if ( found == b->scans.buffers.end() )
        {
            std::vector<ittd_buffer_hit> v;
            bool v_cut = false;
            scan_recorded_writes(b->path, 4, progress, nullptr, &v, nullptr, &v_cut);
            b->scans.buffers_truncated["recorded"] = v_cut;
            found = b->scans.buffers.emplace("recorded", std::move(v)).first;
        }
        *truncated = b->scans.buffers_truncated["recorded"];
        return found->second;
    }

    // Count the strings of 'all' at least 'min_length' long, and convert the
    // first 'cap' of them into 'buf' (when given) on the way.
    size_t fill_strings(const std::vector<kept_string> &all, uint32_t min_length, ittd_string_hit *buf, size_t cap)
    {
        size_t n = 0;
        for ( const kept_string &s : all )
        {
            if ( s.length < min_length )
                continue;
            if ( buf != nullptr && n < cap )
                buf[n] = string_hit(s);
            n++;
        }
        return n;
    }

    // set_truncated, also reporting a scanner that stopped at its own limit.
    void set_scan_truncated(int *out_truncated, size_t have, size_t cap, bool buf_given, bool scanner_cut)
    {
        set_truncated(out_truncated, have, cap, buf_given);
        if ( out_truncated != nullptr && scanner_cut )
            *out_truncated = 1;
    }

    int query_strings(ittd_backend *hb, const ittd_fork_settings *settings, uint32_t min_length,
                      ittd_string_hit *buf, size_t cap, size_t *out_count,
                      int *out_truncated, const ittd_progress *progress)
    {
        backend_t *b = B(hb);
        if ( b == nullptr )
            return ITTD_E_BAD_ARG;
        if ( min_length < 2 )
            min_length = 2;
        return guarded(b->error, [&]()
        {
            std::lock_guard<std::mutex> lock(b->scans.mtx);
            if ( recorded_scans(b) )
            {
                // Scanned at the shortest length likely to be asked for, and
                // filtered for this request.
                bool cut = false;
                const std::vector<kept_string> *scanned =
                    &recorded_strings(b, std::min<size_t>(min_length, 4), progress, &cut);
                // The short scan filled the scanner's cap: 4 to 7 character
                // strings may have crowded out longer ones asked for. A scan
                // at the length asked for has the cap to itself. Only then,
                // as it is another full pass.
                if ( cut && min_length > 4 )
                    scanned = &recorded_strings(b, min_length, progress, &cut);
                const size_t n = fill_strings(*scanned, min_length, buf, cap);
                b->scan_note.clear();
                set_scan_truncated(out_truncated, n, cap, buf != nullptr, cut);
                if ( out_count != nullptr )
                    *out_count = n;
                return ITTD_OK;
            }
            const std::string key = std::to_string(min_length) + "|" + scan_key(settings);
            auto found = b->scans.strings.find(key);
            if ( found == b->scans.strings.end() )
            {
                std::unique_ptr<ttd::trace> t = open_forward_trace(b->path);
                bool strict = false;
                auto emu = replay_emulator(*t, settings, &strict);
                std::optional<ttd::string_scanner> scanner;
                b->scans.notes[key] = replay_scan(*emu, *t, [&]()
                {
                    scanner.emplace(*emu, min_length);
                    scanner->scan_initial_memory();
                }, []() {}, [&]()
                {
                    // Attached by now, unless the replay failed before it
                    // started.
                    if ( !scanner )
                        scanner.emplace(*emu, min_length);
                    scanner->scan_initial_memory();
                }, strict, progress);
                if ( !scanner )
                    throw std::runtime_error("the replay did not start");
                scanner->finish();
                std::vector<kept_string> v;
                for ( const ttd::recovered_string &s : scanner->results() )
                {
                    kept_string k;
                    k.address = s.address;
                    k.pos     = appeared_at(*t, s.step);
                    k.wide    = s.encoding.find("16") != std::string::npos;
                    k.text    = listed_text(s.value);
                    // Characters, not bytes: UTF-8 continuation bytes do not count.
                    for ( unsigned char ch : s.value )
                        if ( (ch & 0xC0) != 0x80 )
                            k.length++;
                    v.push_back(std::move(k));
                }
                found = b->scans.strings.emplace(key, std::move(v)).first;
            }
            b->scan_note.set(b->scans.notes[key]);
            set_truncated(out_truncated, found->second.size(), cap, buf != nullptr);
            return fill(found->second, buf, cap, out_count, string_hit);
        });
    }

    int query_buffers(ittd_backend *hb, const ittd_fork_settings *settings,
                      ittd_buffer_hit *buf, size_t cap, size_t *out_count,
                      int *out_truncated, const ittd_progress *progress)
    {
        backend_t *b = B(hb);
        if ( b == nullptr )
            return ITTD_E_BAD_ARG;
        return guarded(b->error, [&]()
        {
            std::lock_guard<std::mutex> lock(b->scans.mtx);
            if ( recorded_scans(b) )
            {
                bool cut = false;
                const std::vector<ittd_buffer_hit> &v = recorded_buffers(b, progress, &cut);
                b->scan_note.clear();
                set_scan_truncated(out_truncated, v.size(), cap, buf != nullptr, cut);
                return fill(v, buf, cap, out_count, [](const ittd_buffer_hit &h) { return h; });
            }
            const std::string key = scan_key(settings);
            auto found = b->scans.buffers.find(key);
            if ( found == b->scans.buffers.end() )
            {
                std::unique_ptr<ttd::trace> t = open_forward_trace(b->path);
                bool strict = false;
                auto emu = replay_emulator(*t, settings, &strict);
                std::optional<ttd::buffer_scanner> scanner;
                // What each scanner put away at a restore found, then the
                // last one's.
                std::vector<ttd::recovered_buffer> found_before;
                // A scanner checks every write against the recording and, at
                // the end, that none is missing. One put away at a divergence
                // fails both checks by definition; its results are kept
                // (finish hands them out before it throws).
                auto put_away = [&](bool diverged)
                {
                    if ( !scanner )
                        return;
                    try
                    {
                        scanner->finish();
                    }
                    catch ( const std::runtime_error & )
                    {
                        if ( !diverged )
                            throw;
                    }
                    found_before.insert(found_before.end(), scanner->results().begin(), scanner->results().end());
                    scanner.reset();
                };
                b->scans.notes[key] = replay_scan(*emu, *t, [&]() { scanner.emplace(*emu, *t); },
                                                 [&]() { put_away(true); }, [&]() { scanner.emplace(*emu, *t); },
                                                 strict, progress);
                // The last scanner ran to the end unless the last divergence
                // had no checkpoint after it.
                put_away(!b->scans.notes[key].empty());
                std::vector<ittd_buffer_hit> v;
                for ( const ttd::recovered_buffer &r : found_before )
                    v.push_back(buffer_hit(r.address, r.size, r.first_step, r.last_step, r.writer_ip, r.writes,
                                           r.kind, r.preview));
                found = b->scans.buffers.emplace(key, std::move(v)).first;
            }
            b->scan_note.set(b->scans.notes[key]);
            set_truncated(out_truncated, found->second.size(), cap, buf != nullptr);
            return fill(found->second, buf, cap, out_count, [](const ittd_buffer_hit &h) { return h; });
        });
    }
}
