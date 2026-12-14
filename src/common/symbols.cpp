#include "common/symbols.h"
#include "common/local_path.h"
#include "common/strings.h"

namespace idattd
{
    // Open a module file named by the recording. The path is the recording
    // machine's and the recording may be crafted, so only a local drive path
    // is opened (a UNC path would send the user's credentials to its host).
    // The path is UTF-8; the wide open keeps non-ASCII names working, which
    // the narrow (ANSI code page) open does not.
    static bool open_recorded_file(const char *path, std::ifstream &f, std::ios::openmode mode)
    {
        if ( !is_local_drive_path(path) )
            return false;
        std::wstring wpath = to_wstring(path);
        if ( wpath.empty() )
            return false;
        f.open(wpath.c_str(), mode);
        return f.is_open();
    }

    size_t apply_module_exports(const GuestRead &cursor, ea_t base, bool is64)
    {
        std::vector<std::pair<ea_t, std::string>> exports;
        read_guest_exports(cursor, base, is64, &exports);
        size_t named = 0;
        for ( const auto &e : exports )
            if ( apply_export_name(e.first, e.second.c_str()) )
                named++;
        return named;
    }

    bool apply_export_name(ea_t va, const char *name)
    {
        if ( va == BADADDR || name == nullptr || name[0] == '\0' )
            return false;
        // ntdll exports every syscall stub twice, as NtXxx and ZwXxx, and the
        // sorted name table delivers Zw second; naively it would rename every
        // call site to ZwXxx. So the first real name keeps the address, except
        // that Zw gives way to the Nt spelling of the same stub. Dummy
        // sub_/loc_ names are always replaced.
        if ( has_user_name(get_flags(va)) )
        {
            qstring cur;
            if ( get_name(&cur, va) <= 0 )
                return false;
            size_t n = strlen(name);
            bool zw_to_nt = cur.length() == n
                         && n > 2
                         && strncmp(cur.c_str(), "Zw", 2) == 0
                         && strncmp(name, "Nt", 2) == 0
                         && strcmp(cur.c_str() + 2, name + 2) == 0;
            if ( !zw_to_nt )
                return false;
        }
        return set_name_forced(va, name, SN_NOWARN | SN_NOCHECK);
    }

    bool set_name_forced(ea_t va, const char *name, int flags)
    {
        flags = (flags & ~SN_FORCE) | SN_NOWARN;
        if ( set_name(va, name, flags) )
            return true;
        // Taken elsewhere: SN_FORCE names it name_0, name_1, ... But a past
        // session may have left one of those listed here with no flag, and
        // SN_FORCE would then "succeed" without naming the address. Such a
        // leftover is set again by its own spelling, without SN_FORCE.
        for ( int k = 0; k < 16; k++ )
        {
            qstring variant;
            variant.sprnt("%s_%d", name, k);
            const ea_t at = get_name_ea(BADADDR, variant.c_str());
            if ( at == va )
                return set_name(va, variant.c_str(), flags);
            if ( at == BADADDR )
                break;          // SN_FORCE takes the first free one
        }
        return set_name(va, name, flags | SN_FORCE);
    }

    size_t parse_pdata_functions(const GuestRead &cursor, ea_t base, bool is64,
                                 std::vector<std::pair<ea_t, ea_t>> &out)
    {
        out.clear();
        // The RUNTIME_FUNCTION table only exists for x64 (x86 SEH is different).
        if ( cursor == nullptr || base == BADADDR || !is64 )
            return 0;

        uint64_t b = (uint64_t)base;
        IMAGE_DOS_HEADER dos{};
        if ( !pe_read_val(cursor, b, &dos) || dos.e_magic != IMAGE_DOS_SIGNATURE )
            return 0;

        // The same e_lfanew bound as guest_pe. The magic check matters too: a
        // PE32 image read as PE32+ puts the data directories 16 bytes off.
        if ( dos.e_lfanew < 0 || (uint32_t)dos.e_lfanew > 0x10000000u )
            return 0;
        IMAGE_NT_HEADERS64 nt{};
        if ( !pe_read_val(cursor, b + (uint32_t)dos.e_lfanew, &nt) || nt.Signature != IMAGE_NT_SIGNATURE
          || nt.OptionalHeader.Magic != IMAGE_NT_OPTIONAL_HDR64_MAGIC
          || nt.OptionalHeader.NumberOfRvaAndSizes <= IMAGE_DIRECTORY_ENTRY_EXCEPTION )
            return 0;

        const IMAGE_DATA_DIRECTORY &dd = nt.OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXCEPTION];
        uint32_t rva  = dd.VirtualAddress;
        uint32_t size = dd.Size;
        if ( rva == 0 || size == 0 )
            return 0;

        // RUNTIME_FUNCTION = { uint32 BeginRva; uint32 EndRva; uint32 UnwindRva; }.
        struct RtFunc { uint32_t Begin, End, Unwind; };
        // 'size' is attacker-controlled (the image may be malware); cap it so
        // a corrupt directory cannot ask for a multi-gigabyte buffer.
        static const size_t kMaxFuncs = 1u << 22;   // 4M functions ~ 48 MB
        size_t maxEntries = size / sizeof(RtFunc);
        if ( maxEntries == 0 )
            return 0;
        if ( maxEntries > kMaxFuncs )
            maxEntries = kMaxFuncs;

        std::vector<RtFunc> buf(maxEntries);
        size_t mb = cursor(b + rva, buf.data(), maxEntries * sizeof(RtFunc));
        size_t got = mb / sizeof(RtFunc);

        out.reserve(got);
        for ( size_t i = 0; i < got; i++ )
        {
            const RtFunc &rf = buf[i];
            // Inside the image: a table the program rewrote must not make a
            // function of another module's code, or one gigabytes long.
            if ( rf.Begin == 0 || rf.End <= rf.Begin
              || (nt.OptionalHeader.SizeOfImage != 0 && rf.End > nt.OptionalHeader.SizeOfImage) )
                continue;
            out.emplace_back((ea_t)(b + rf.Begin), (ea_t)(b + rf.End));
        }
        std::sort(out.begin(), out.end());
        return out.size();
    }

    size_t parse_pdata_functions_from_file(const char *path, ea_t base, bool is64,
                                           uint32_t want_timestamp, uint32_t want_checksum,
                                           std::vector<std::pair<ea_t, ea_t>> &out)
    {
        out.clear();
        if ( path == nullptr || *path == '\0' || base == BADADDR || !is64 )
            return 0;

        std::ifstream f;
        if ( !open_recorded_file(path, f, std::ios::binary) )
            return 0;

        IMAGE_DOS_HEADER dos{};
        f.read((char *)&dos, sizeof(dos));
        if ( !f || dos.e_magic != IMAGE_DOS_SIGNATURE )
            return 0;

        // The same e_lfanew bound and directory-count check as the guest
        // reader above: entries past NumberOfRvaAndSizes are not directories.
        if ( dos.e_lfanew < 0 || (uint32_t)dos.e_lfanew > 0x10000000u )
            return 0;
        f.seekg((std::streamoff)(uint32_t)dos.e_lfanew, std::ios::beg);
        IMAGE_NT_HEADERS64 nt{};
        f.read((char *)&nt, sizeof(nt));
        if ( !f || nt.Signature != IMAGE_NT_SIGNATURE
          || nt.OptionalHeader.Magic != IMAGE_NT_OPTIONAL_HDR64_MAGIC
          || nt.OptionalHeader.NumberOfRvaAndSizes <= IMAGE_DIRECTORY_ENTRY_EXCEPTION )
            return 0;

        // The path is the recording machine's; a local file there with other
        // headers is a different build whose bounds would be silently wrong.
        if ( (want_timestamp != 0 && nt.FileHeader.TimeDateStamp != want_timestamp)
          || (want_checksum  != 0 && nt.OptionalHeader.CheckSum  != want_checksum) )
            return 0;

        const IMAGE_DATA_DIRECTORY &dd = nt.OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXCEPTION];
        uint32_t rva  = dd.VirtualAddress;
        uint32_t size = dd.Size;
        if ( rva == 0 || size == 0 )
            return 0;

        // Map the .pdata RVA to a file offset via the section headers (which
        // follow the optional header).
        uint64_t secOff = (uint64_t)(uint32_t)dos.e_lfanew + 4
                        + sizeof(IMAGE_FILE_HEADER) + nt.FileHeader.SizeOfOptionalHeader;
        f.seekg((std::streamoff)secOff, std::ios::beg);

        uint64_t fileOff = 0;
        bool     found   = false;
        for ( uint16_t i = 0; i < nt.FileHeader.NumberOfSections; i++ )
        {
            IMAGE_SECTION_HEADER sec{};
            f.read((char *)&sec, sizeof(sec));
            if ( !f )
                break;
            uint32_t vsize = sec.Misc.VirtualSize != 0 ? sec.Misc.VirtualSize : sec.SizeOfRawData;
            // Differences, not sums: header fields near 4 GB must not wrap.
            if ( rva >= sec.VirtualAddress && rva - sec.VirtualAddress < vsize )
            {
                fileOff = sec.PointerToRawData + (uint64_t)(rva - sec.VirtualAddress);
                found   = true;
                break;
            }
        }
        if ( !found )
            return 0;

        struct RtFunc { uint32_t Begin, End, Unwind; };
        // 'size' is untrusted: bound it by a hard cap and by the file length.
        static const size_t kMaxFuncs = 1u << 22;
        size_t count = size / sizeof(RtFunc);
        if ( count == 0 )
            return 0;
        f.seekg(0, std::ios::end);
        uint64_t fileLen = (uint64_t)f.tellg();
        if ( fileOff >= fileLen )
            return 0;
        size_t avail = (size_t)((fileLen - fileOff) / sizeof(RtFunc));
        if ( count > avail )
            count = avail;
        if ( count > kMaxFuncs )
            count = kMaxFuncs;
        if ( count == 0 )
            return 0;

        std::vector<RtFunc> buf(count);
        f.seekg((std::streamoff)fileOff, std::ios::beg);
        f.read((char *)buf.data(), (std::streamsize)(count * sizeof(RtFunc)));
        size_t got = (size_t)f.gcount() / sizeof(RtFunc);

        uint64_t b = (uint64_t)base;
        out.reserve(got);
        for ( size_t i = 0; i < got; i++ )
        {
            const RtFunc &rf = buf[i];
            if ( rf.Begin == 0 || rf.End <= rf.Begin )
                continue;
            out.emplace_back((ea_t)(b + rf.Begin), (ea_t)(b + rf.End));
        }
        std::sort(out.begin(), out.end());
        return out.size();
    }

    bool load_module_image(const char *path, ModuleImage &out)
    {
        out = ModuleImage{};
        if ( path == nullptr || *path == '\0' )
            return false;

        std::ifstream f;
        if ( !open_recorded_file(path, f, std::ios::binary | std::ios::ate) )
            return false;
        std::streamoff len = f.tellg();
        if ( len <= 0 )
            return false;
        // The path comes from the recording: it can name any local file (a
        // disk image, a dump). Read only what can be a module: a PE header
        // first, and nothing larger than any real DLL.
        const std::streamoff MAX_IMAGE_FILE = std::streamoff(1) << 30;     // 1 GiB
        if ( len > MAX_IMAGE_FILE || len < (std::streamoff)sizeof(IMAGE_DOS_HEADER) )
            return false;
        {
            char mz[2] = { 0, 0 };
            f.seekg(0, std::ios::beg);
            f.read(mz, 2);
            if ( f.gcount() != 2 || mz[0] != 'M' || mz[1] != 'Z' )
                return false;
        }
        out.file.resize((size_t)len);
        f.seekg(0, std::ios::beg);
        f.read((char *)out.file.data(), (std::streamsize)len);
        if ( (size_t)f.gcount() != out.file.size() )
            out.file.resize((size_t)f.gcount());

        const uint8_t *base = out.file.data();
        size_t         fsz  = out.file.size();
        if ( fsz < sizeof(IMAGE_DOS_HEADER) )
            return false;

        const IMAGE_DOS_HEADER *dos = (const IMAGE_DOS_HEADER *)base;
        if ( dos->e_magic != IMAGE_DOS_SIGNATURE )
            return false;

        if ( dos->e_lfanew < 0 )
            return false;
        uint32_t ntoff = (uint32_t)dos->e_lfanew;
        if ( (size_t)ntoff + sizeof(IMAGE_NT_HEADERS32) > fsz )
            return false;
        const IMAGE_NT_HEADERS32 *nt32 = (const IMAGE_NT_HEADERS32 *)(base + ntoff);
        if ( nt32->Signature != IMAGE_NT_SIGNATURE )
            return false;

        uint16_t nsec    = nt32->FileHeader.NumberOfSections;
        uint16_t optsz   = nt32->FileHeader.SizeOfOptionalHeader;
        out.timestamp    = nt32->FileHeader.TimeDateStamp;
        if ( nt32->OptionalHeader.Magic == IMAGE_NT_OPTIONAL_HDR64_MAGIC )
        {
            // IMAGE_NT_HEADERS64 is larger than the 32-bit form checked above;
            // re-check so a truncated PE32+ file is not read past its end.
            if ( (size_t)ntoff + sizeof(IMAGE_NT_HEADERS64) > fsz )
                return false;
            const IMAGE_NT_HEADERS64 *nt64 = (const IMAGE_NT_HEADERS64 *)(base + ntoff);
            out.sizeOfHeaders = nt64->OptionalHeader.SizeOfHeaders;
            out.checksum      = nt64->OptionalHeader.CheckSum;
            out.sizeOfImage   = nt64->OptionalHeader.SizeOfImage;
        }
        else
        {
            out.sizeOfHeaders = nt32->OptionalHeader.SizeOfHeaders;
            out.checksum      = nt32->OptionalHeader.CheckSum;
            out.sizeOfImage   = nt32->OptionalHeader.SizeOfImage;
        }

        size_t secOff = (size_t)ntoff + 4 + sizeof(IMAGE_FILE_HEADER) + optsz;
        if ( secOff + (size_t)nsec * sizeof(IMAGE_SECTION_HEADER) > fsz )
            return false;

        const IMAGE_SECTION_HEADER *secs = (const IMAGE_SECTION_HEADER *)(base + secOff);
        out.sections.reserve(nsec);
        for ( uint16_t i = 0; i < nsec; i++ )
        {
            ModuleImage::Section s{};
            s.va      = secs[i].VirtualAddress;
            s.vsize   = secs[i].Misc.VirtualSize != 0 ? secs[i].Misc.VirtualSize : secs[i].SizeOfRawData;
            s.raw     = secs[i].PointerToRawData;
            s.rawsize = secs[i].SizeOfRawData;
            out.sections.push_back(s);
        }
        out.ok = true;
        return true;
    }

    size_t read_module_image_rva(const ModuleImage &img, uint32_t rva, void *buf, size_t size)
    {
        if ( !img.ok || size == 0 )
            return 0;

        // The PE headers are mapped 1:1 from file offset 0.
        if ( rva < img.sizeOfHeaders )
        {
            size_t avail = img.sizeOfHeaders - rva;
            if ( (size_t)rva >= img.file.size() )
                return 0;
            size_t fileAvail = img.file.size() - rva;
            size_t run = size < avail ? size : avail;
            if ( run > fileAvail )
                run = fileAvail;
            memcpy(buf, img.file.data() + rva, run);
            return run;
        }

        // Otherwise locate the section whose virtual range contains rva.
        for ( const ModuleImage::Section &s : img.sections )
        {
            if ( rva < s.va || rva - s.va >= s.vsize )
                continue;
            uint32_t inSec = rva - s.va;
            if ( inSec >= s.rawsize )
                return 0;                       // zero-fill tail (.bss): leave it 0
            uint64_t fileOff = (uint64_t)s.raw + inSec;
            if ( (size_t)fileOff >= img.file.size() )
                return 0;
            size_t avail     = s.rawsize - inSec;            // contiguous raw bytes
            size_t fileAvail = img.file.size() - fileOff;
            size_t run = size < avail ? size : avail;
            if ( run > fileAvail )
                run = fileAvail;
            memcpy(buf, img.file.data() + fileOff, run);
            return run;
        }
        return 0;
    }

    std::vector<std::pair<ea_t, ea_t>> function_chunks(ea_t ea)
    {
        std::vector<std::pair<ea_t, ea_t>> out;
        func_entry_info_t fi;
        if ( !get_func_entry_info(&fi, ea) || fi.end_ea <= fi.start_ea )
            return out;
        out.push_back({ fi.start_ea, fi.end_ea });
        rangevec_t tails;
        if ( get_func_tails(&tails, fi.start_ea) )
            for ( const range_t &t : tails )
                if ( t.end_ea > t.start_ea )
                    out.push_back({ t.start_ea, t.end_ea });
        return out;
    }
}
