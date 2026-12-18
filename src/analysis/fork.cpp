#include "analysis/fork.h"
#include "analysis/query_runner.h"
#include "debugger/trace_manager.h"
#include "analysis/fork_registry.h"
#include "analysis/replay_scans.h"
#include "core/backend_module.h"
#include "core/backend_registry.h"

#include <filesystem>
#include <fstream>

namespace idattd
{
    static const struct { const char *name; int index; } g_fork_regs[] = {
        { "rax", ITTD_REG_RAX }, { "rcx", ITTD_REG_RCX }, { "rdx", ITTD_REG_RDX },
        { "rbx", ITTD_REG_RBX }, { "rsp", ITTD_REG_RSP }, { "rbp", ITTD_REG_RBP },
        { "rsi", ITTD_REG_RSI }, { "rdi", ITTD_REG_RDI },
        { "r8", ITTD_REG_R8 }, { "r9", ITTD_REG_R8 + 1 }, { "r10", ITTD_REG_R8 + 2 },
        { "r11", ITTD_REG_R8 + 3 }, { "r12", ITTD_REG_R8 + 4 }, { "r13", ITTD_REG_R8 + 5 },
        { "r14", ITTD_REG_R8 + 6 }, { "r15", ITTD_REG_R15 }, { "rip", ITTD_REG_RIP },
        { "rflags", FORK_REG_RFLAGS }, { "eflags", FORK_REG_RFLAGS },
    };

    static bool is_sep(char c)
    {
        return c == ' ' || c == '\t' || c == ',' || c == ';' || c == '\r' || c == '\n';
    }

    // Hex, as IDA shows values ("140001000", "0x10"); "0n" or "#" prefix for
    // decimal. Never base 0, which would read "140001000" as decimal or
    // "0000000000401000" as octal.
    static bool parse_u64(const qstring &s, uint64_t *out)
    {
        if ( s.empty() )
            return false;
        const char *p = s.c_str();
        int base = 16;
        if ( p[0] == '0' && (p[1] == 'x' || p[1] == 'X') )
            p += 2;
        else if ( p[0] == '0' && (p[1] == 'n' || p[1] == 'N') )
            p += 2, base = 10;
        else if ( p[0] == '#' )
            p += 1, base = 10;
        // A minus sign is two's complement ("-1" is all ones). Leading blanks,
        // a plus sign and overflow, which strtoull would accept, are refused.
        const char d = *p == '-' ? p[1] : *p;
        if ( base == 16 ? !qisxdigit(d) : !qisdigit(d) )
            return false;
        char *end = nullptr;
        errno = 0;
        unsigned long long v = strtoull(p, &end, base);
        if ( end == nullptr || *end != '\0' || errno == ERANGE )
            return false;
        *out = v;
        return true;
    }

    static qstring trimmed(const qstring &s)
    {
        size_t a = 0, b = s.length();
        while ( a < b && (s[a] == ' ' || s[a] == '\t' || s[a] == '\r' || s[a] == '\n') )
            a++;
        while ( b > a && (s[b - 1] == ' ' || s[b - 1] == '\t' || s[b - 1] == '\r' || s[b - 1] == '\n') )
            b--;
        return s.substr(a, b);
    }

    bool parse_fork_registers(const char *text, std::vector<std::pair<int, uint64_t>> *out, qstring *err)
    {
        out->clear();
        qstring t(text != nullptr ? text : "");
        size_t i = 0;
        while ( i < t.length() )
        {
            while ( i < t.length() && is_sep(t[i]) )
                i++;
            if ( i >= t.length() )
                break;
            size_t j = i;
            while ( j < t.length() && !is_sep(t[j]) )
                j++;
            qstring item = t.substr(i, j);
            i = j;
            ssize_t eq = item.find('=');
            if ( eq <= 0 )
            {
                err->sprnt("\"%s\" is not REGISTER=VALUE", item.c_str());
                return false;
            }
            qstring name = item.substr(0, eq);
            qstring value = item.substr(eq + 1);
            for ( size_t k = 0; k < name.length(); k++ )
                name[k] = qtolower(name[k]);
            int index = -1;
            for ( const auto &r : g_fork_regs )
                if ( name == r.name )
                    index = r.index;
            if ( index < 0 )
            {
                err->sprnt("unknown register \"%s\" (the 64-bit general registers, rip and rflags "
                           "can be changed)", name.c_str());
                return false;
            }
            uint64_t v = 0;
            if ( !parse_u64(value, &v) )
            {
                err->sprnt("\"%s\" is not a number", value.c_str());
                return false;
            }
            out->emplace_back(index, v);
        }
        return true;
    }

    bool parse_fork_memory(const char *text, std::vector<std::pair<ea_t, bytevec_t>> *out, qstring *err)
    {
        out->clear();
        qstring t(text != nullptr ? text : "");
        size_t i = 0;
        while ( i <= t.length() )
        {
            size_t j = i;
            while ( j < t.length() && t[j] != ';' && t[j] != '\n' )
                j++;
            qstring item = trimmed(t.substr(i, j));
            i = j + 1;
            if ( item.empty() )
                continue;
            ssize_t eq = item.find('=');
            uint64_t ea = 0;
            if ( eq <= 0 || !parse_u64(trimmed(item.substr(0, eq)), &ea) )
            {
                err->sprnt("\"%s\" is not ADDRESS=VALUE", item.c_str());
                return false;
            }
            qstring value = trimmed(item.substr(eq + 1));
            bytevec_t bytes;
            if ( value.length() > 2 && (value[0] == 'q' || value[0] == 'd') && value[1] == ':' )
            {
                uint64_t v = 0;
                if ( !parse_u64(trimmed(value.substr(2)), &v) )
                {
                    err->sprnt("\"%s\" is not a number", value.c_str() + 2);
                    return false;
                }
                size_t n = value[0] == 'q' ? 8 : 4;
                // Unsigned, or negative as a 32-bit two's complement ("d:-1").
                const int64_t sv = (int64_t)v;
                if ( n == 4 && v > 0xFFFFFFFFull && !(sv < 0 && sv >= INT32_MIN) )
                {
                    err->sprnt("\"%s\" does not fit in 32 bits", value.c_str() + 2);
                    return false;
                }
                for ( size_t k = 0; k < n; k++ )
                    bytes.push_back((uchar)(v >> (8 * k)));
            }
            else
            {
                qstring hex;
                for ( char c : value )
                    if ( c != ' ' && c != '\t' )
                        hex.append(c);
                if ( hex.empty() || hex.length() % 2 != 0 )
                {
                    err->sprnt("\"%s\" is not hex bytes (write them as 90 90 C3)", value.c_str());
                    return false;
                }
                for ( size_t k = 0; k < hex.length(); k += 2 )
                {
                    // Both digits checked: strtoul would take "-1" or "+1".
                    if ( !qisxdigit(hex[k]) || !qisxdigit(hex[k + 1]) )
                    {
                        err->sprnt("\"%s\" is not hex bytes", value.c_str());
                        return false;
                    }
                    char pair[3] = { hex[k], hex[k + 1], '\0' };
                    bytes.push_back((uchar)strtoul(pair, nullptr, 16));
                }
            }
            out->emplace_back((ea_t)ea, std::move(bytes));
        }
        return true;
    }

    qstring default_fork_path(TraceManager *mgr, Position at)
    {
        if ( mgr == nullptr || mgr->trace_path().empty() )
            return qstring("fork.sogttd");
        std::filesystem::path p = std::filesystem::u8path(mgr->trace_path().c_str());
        qstring pos = format_position(at);
        for ( size_t k = 0; k < pos.length(); k++ )
            if ( pos[k] == ':' )
                pos[k] = '-';
        std::u8string base = p.stem().u8string();
        base += u8"-fork-";
        base += reinterpret_cast<const char8_t *>(pos.c_str());
        // Another fork at the same position gets -2, -3, ...
        for ( int n = 1; ; n++ )
        {
            std::u8string name = base;
            if ( n > 1 )
                name += reinterpret_cast<const char8_t *>(("-" + std::to_string(n)).c_str());
            name += u8".sogttd";
            std::u8string out = (p.parent_path() / std::filesystem::path(name)).u8string();
            qstring q(reinterpret_cast<const char *>(out.c_str()));
            if ( !qfileexist(q.c_str()) || n >= 1000 )
                return q;
        }
    }

    qstring describe_fork_changes(const ForkRequest &req)
    {
        qstring s;
        for ( const auto &[idx, v] : req.regs )
        {
            const char *name = "?";
            for ( const auto &r : g_fork_regs )
                if ( r.index == idx )
                {
                    name = r.name;
                    break;
                }
            s.cat_sprnt("%s%s=0x%llX", s.empty() ? "" : ", ", name, (unsigned long long)v);
        }
        for ( const auto &[ea, bytes] : req.memory )
            s.cat_sprnt("%s%u byte%s at 0x%llX", s.empty() ? "" : ", ", (uint)bytes.size(),
                        bytes.size() == 1 ? "" : "s", (unsigned long long)ea);
        return s.empty() ? qstring("no changes") : s;
    }

    ForkResult run_fork(TraceManager *mgr, const ForkRequest &req)
    {
        ForkResult result;
        if ( mgr == nullptr || !mgr->is_active() || mgr->backend() == nullptr )
        {
            result.error = "no recording is being replayed";
            return result;
        }
        ITraceBackend *backend = mgr->backend();
        if ( !backend->capabilities().fork )
        {
            result.error = "this recording's backend cannot fork it";
            return result;
        }
        // Fill in the hives and root when the request lacks them: the Fork
        // dialog sets them, a script may not.
        ForkRequest full = req;
        if ( full.registry_dir.empty() )
            full.registry_dir = find_registry_dir(mgr);
        if ( full.emulation_root.empty() )
            full.emulation_root = chosen_emulation_root(mgr);
        bool started = false;
        // As for a new recording (run_record): how long it has run, and
        // what the emulator last said, whether or not the log also goes to
        // the output window.
        full.rec.log_tail = true;
        QueryShow show;
        show.elapsed   = true;
        show.log_lines = 8;
        show.title     = "Recording the fork";
        show.pausable  = true;
        clear_emulator_log_tail();
        const QueryResult qr = run_query("Replaying to the fork position, then recording from there", [&](ProgressSink *p)
        {
            started = true;
            result = backend->record_fork(full, p);
            QueryResult q;
            q.ran = result.ok;
            q.cancelled = result.cancelled;
            return q;
        }, true, &show);
        // Stopped by the session's end (stop_running_query) counts as
        // cancelled, whatever the backend said.
        if ( started && qr.cancelled && !result.ok )
            result.cancelled = true;
        // Refused before it ran (another query, a movement), or the session
        // ended during it: the backend's last error is not this fork's.
        if ( !started )
        {
            result.ok    = false;
            result.error = "not started: another trace query or a movement is in progress";
        }
        else if ( !result.ok && (qr.session_ended || !mgr->is_active()) )
        {
            result.error = "the replay session ended during the fork";
        }
        // A failure without a message (the backend threw, say) still needs one.
        if ( !result.ok && !result.cancelled && result.error.empty() )
        {
            result.error = backend->last_error();
            if ( result.error.empty() )
                result.error = "the fork did not complete";
        }
        // Recorded for the Fork manager, whoever started the fork.
        if ( result.ok )
        {
            ForkRecord rec;
            rec.path         = req.path;
            rec.parent       = mgr->trace_path();
            rec.at           = format_position(req.at);
            rec.changes      = describe_fork_changes(req);
            rec.instructions = result.instructions;
            rec.time         = (uint64_t)qtime64();
            add_fork_record(rec);
        }
        return result;
    }

    ITraceBackend *find_recorder()
    {
        load_backend_modules();
        for ( ITraceBackend *b : BackendRegistry::instance().all() )
            if ( b->can_record() )
                return b;
        return nullptr;
    }

    static std::filesystem::path wide_path(const char *utf8)
    {
        qwstring w;
        utf8_utf16(&w, utf8 != nullptr ? utf8 : "");
        return std::filesystem::path(w.c_str());
    }

    static qstring utf8_of(const std::filesystem::path &p)
    {
        qstring s;
        utf16_utf8(&s, p.wstring().c_str());
        return s;
    }

    static qstring root_filesys(const char *root)
    {
        qstring fs = root;
        while ( !fs.empty() && (fs.last() == '\\' || fs.last() == '/') )
            fs.remove_last();
        fs.append("\\filesys\\");
        return fs;
    }

    bool visible_in_emulation_root(const char *root, const char *path)
    {
        const qstring fs = root_filesys(root);
        if ( strnicmp(path, fs.c_str(), fs.length()) == 0 )
            return true;
        if ( qisalpha(path[0]) && path[1] == ':' )
        {
            qstring mapped = fs;
            mapped.append((char)qtolower(path[0]));
            mapped.append(path + 2);
            return qfileexist(mapped.c_str()) || qisdir(mapped.c_str());
        }
        return false;
    }

    // The path a program in emulation root 'root' sees for 'path', which
    // visible_in_emulation_root accepts: <root>\filesys\c\x\y.dll is
    // C:\x\y.dll; a guest path is already one.
    static qstring guest_path_in_root(const char *root, const char *path)
    {
        const qstring fs = root_filesys(root);
        if ( strnicmp(path, fs.c_str(), fs.length()) != 0 )
            return path;
        const char *rest = path + fs.length();
        qstring out;
        if ( qisalpha(rest[0]) && (rest[1] == '\\' || rest[1] == '/' || rest[1] == '\0') )
        {
            out.sprnt("%c:%s", qtoupper(rest[0]), rest + 1);
            if ( out.length() == 2 )
                out.append('\\');
        }
        else
        {
            out.sprnt("C:\\%s", rest);
        }
        out.replace("/", "\\");
        return out;
    }

    PeFileKind pe_file_kind(const char *path, bool *is64)
    {
        FILE *f = qfopen(path, "rb");
        if ( f == nullptr )
            return PeFileKind::NotPe;
        uint8_t h[0x1000] = {};
        const ssize_t n = qfread(f, h, sizeof(h));
        qfclose(f);
        if ( n < 0x40 || h[0] != 'M' || h[1] != 'Z' )
            return PeFileKind::NotPe;
        const uint32_t nt = (uint32_t)h[0x3C] | ((uint32_t)h[0x3D] << 8) | ((uint32_t)h[0x3E] << 16)
                          | ((uint32_t)h[0x3F] << 24);
        if ( nt > (uint32_t)n - 26 || memcmp(h + nt, "PE\0\0", 4) != 0 )
            return PeFileKind::NotPe;
        const uint8_t *fh = h + nt + 4;
        const uint16_t characteristics = (uint16_t)(fh[18] | (fh[19] << 8));
        if ( is64 != nullptr )
        {
            const uint16_t magic = (uint16_t)(fh[20] | (fh[21] << 8));
            *is64 = magic == 0x20B;
        }
        return (characteristics & 0x2000) != 0 ? PeFileKind::Dll : PeFileKind::Exe;   // IMAGE_FILE_DLL
    }

    qstring dllhost_path()
    {
        HMODULE self = nullptr;
        wchar_t buf[MAX_PATH * 2];
        if ( !GetModuleHandleExW(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS
                               | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
                                 reinterpret_cast<LPCWSTR>(&dllhost_path), &self)
          || GetModuleFileNameW(self, buf, qnumber(buf)) == 0 )
            return qstring();
        const std::filesystem::path host = std::filesystem::path(buf).parent_path()
                                         / L"ida-ttd-tools" / L"ida-ttd-dllhost.exe";
        std::error_code ec;
        return std::filesystem::is_regular_file(host, ec) ? utf8_of(host) : qstring();
    }

    bool host_dll_request(RecordRequest *req, const char *export_name, qstring *err)
    {
        bool is64 = false;
        if ( pe_file_kind(req->application.c_str(), &is64) != PeFileKind::Dll )
        {
            err->sprnt("%s is not a DLL", req->application.c_str());
            return false;
        }
        if ( !is64 )
        {
            *err = "this is a 32-bit DLL, and ida-ttd records DLLs in a 64-bit host program only";
            return false;
        }
        qstring host = dllhost_path();
        if ( host.empty() )
        {
            *err = "ida-ttd-tools\\ida-ttd-dllhost.exe, which runs a DLL for recording, is not beside the "
                   "plugin; reinstall ida-ttd";
            return false;
        }
        qstring dll = req->application;
        const char *root = req->emulation_root.c_str();
        if ( !req->emulation_root.empty() )
        {
            // Beside the DLL, so the guest sees it; ours, so an older copy
            // is replaced without asking.
            const qstring guest_dll = guest_path_in_root(root, dll.c_str());
            qstring guest_dir = guest_dll;
            const ssize_t slash = guest_dir.rfind('\\');
            guest_dir.resize(slash > 0 ? (size_t)slash : 0);
            qstring placed;
            const PlaceResult pr = place_in_emulation_root(root, host.c_str(), guest_dir.c_str(), true, &placed, err);
            if ( pr == PlaceResult::Failed )
                return false;
            host = placed;
            dll  = guest_dll;
        }
        qstring line;
        line.sprnt("\"%s\"", dll.c_str());
        if ( export_name != nullptr && *export_name != '\0' )
        {
            line.append(' ');
            line.append(export_name);
            if ( !req->arguments.empty() )
            {
                line.append(' ');
                line.append(req->arguments);
            }
        }
        else if ( !req->arguments.empty() )
        {
            *err = "arguments go to a DLL's export: name the export too, or leave the arguments empty";
            return false;
        }
        req->application = host;
        req->arguments   = line;
        return true;
    }

    // Two files with the same bytes.
    static bool same_file_contents(const std::filesystem::path &a, const std::filesystem::path &b)
    {
        std::error_code ec;
        if ( std::filesystem::file_size(a, ec) != std::filesystem::file_size(b, ec) || ec )
            return false;
        std::ifstream fa(a, std::ios::binary), fb(b, std::ios::binary);
        std::vector<char> ba(1 << 16), bb(1 << 16);
        while ( fa && fb )
        {
            fa.read(ba.data(), (std::streamsize)ba.size());
            fb.read(bb.data(), (std::streamsize)bb.size());
            if ( fa.gcount() != fb.gcount() || memcmp(ba.data(), bb.data(), (size_t)fa.gcount()) != 0 )
                return false;
        }
        return fa.eof() && fb.eof();
    }

    PlaceResult place_in_emulation_root(const char *root, const char *program, const char *guest_dir,
                                        bool replace, qstring *placed, qstring *err)
    {
        // "C:\samples" -> drive c, "samples"; "\samples" and "samples" are on C:.
        qstring dir = guest_dir != nullptr ? guest_dir : "";
        dir.trim2();
        char drive = 'c';
        if ( dir.length() >= 2 && qisalpha(dir[0]) && dir[1] == ':' )
        {
            drive = (char)qtolower(dir[0]);
            dir.remove(0, 2);
        }
        dir.replace("/", "\\");
        std::filesystem::path rel = wide_path(dir.c_str()).relative_path();
        for ( const auto &part : rel )
        {
            if ( part == L".." )
            {
                err->sprnt("the folder %s climbs out of the emulation root", guest_dir);
                return PlaceResult::Failed;
            }
        }
        const std::filesystem::path src = wide_path(program);
        const std::filesystem::path folder = wide_path(root) / L"filesys" / std::wstring(1, (wchar_t)drive) / rel;
        const std::filesystem::path dst = folder / src.filename();
        *placed = utf8_of(dst.lexically_normal());
        std::error_code ec;
        if ( std::filesystem::exists(dst, ec) )
        {
            if ( same_file_contents(src, dst) )
                return PlaceResult::Same;
            if ( !replace )
                return PlaceResult::Differs;
        }
        std::filesystem::create_directories(folder, ec);
        if ( ec )
        {
            err->sprnt("could not create %s: %s", utf8_of(folder).c_str(), ec.message().c_str());
            return PlaceResult::Failed;
        }
        std::filesystem::copy_file(src, dst, std::filesystem::copy_options::overwrite_existing, ec);
        if ( ec )
        {
            err->sprnt("could not copy %s to %s: %s", program, placed->c_str(), ec.message().c_str());
            return PlaceResult::Failed;
        }
        return PlaceResult::Placed;
    }

    ForkResult run_record(const RecordRequest &req)
    {
        ForkResult result;
        ITraceBackend *recorder = find_recorder();
        if ( recorder == nullptr )
        {
            result.error = "no installed backend can record programs (the Sogen backend can: "
                           "TTD > Backends > Install the Sogen backend...)";
            return result;
        }
        bool started = false;
        // A recording can run for hours with nothing to count towards, so
        // the box says how long it has run and what the emulator last said
        // (Sogen's log is a few lines a recording, not one per instruction).
        // req.rec.log only decides whether the whole log also goes to the
        // output window.
        RecordRequest full = req;
        full.rec.log_tail = true;
        QueryShow show;
        show.elapsed   = true;
        show.log_lines = 8;
        show.title     = "Recording with Sogen";
        show.pausable  = true;
        clear_emulator_log_tail();
        run_query("Recording the program in Sogen's emulator", [&](ProgressSink *p)
        {
            started = true;
            result = recorder->record_program(full, p);
            QueryResult q;
            q.ran = result.ok;
            q.cancelled = result.cancelled;
            return q;
        }, true, &show);
        if ( !started )
        {
            result.ok    = false;
            result.error = "not started: another trace query or a movement is in progress";
        }
        return result;
    }

    bool open_in_new_ida(const char *path)
    {
        wchar_t exe[MAX_PATH] = {};
        if ( GetModuleFileNameW(nullptr, exe, MAX_PATH) == 0 )
            return false;
        qwstring wpath;
        utf8_utf16(&wpath, path);
        std::wstring cmd = L"\"";
        cmd += exe;
        cmd += L"\" \"";
        cmd += wpath.c_str();
        cmd += L"\"";
        STARTUPINFOW si{};
        si.cb = sizeof(si);
        PROCESS_INFORMATION pi{};
        if ( !CreateProcessW(exe, cmd.data(), nullptr, nullptr, FALSE, 0, nullptr, nullptr, &si, &pi) )
            return false;
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
        return true;
    }
}
