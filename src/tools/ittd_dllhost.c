/*
 * ida-ttd-dllhost: a process for a DLL to run in, so Sogen (which starts a
 * program, not a library) can record one.
 *
 *     ida-ttd-dllhost.exe "<dll>" [Export [text]]
 *
 * Loads the DLL (its DllMain runs with DLL_PROCESS_ATTACH). With an export,
 * calls it with rundll32's signature,
 *
 *     void CALLBACK Export(HWND hwnd, HINSTANCE hinst, LPSTR cmdline, int show)
 *
 * which is how exports meant to be run on their own are written, passing the
 * rest of the command line, as typed, as 'cmdline'. Then ExitProcess, so the
 * DLL's DLL_PROCESS_DETACH runs too and the recording ends where the
 * program does.
 *
 * Only kernel32 and a static CRT: an emulator has nothing else to provide.
 * Exit codes: 0 done, 2 bad command line, 3 LoadLibrary failed, 4 no such
 * export. Failures are said on standard error as well, which the recording
 * window shows.
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>

typedef void (CALLBACK *rundll_fn)(HWND, HINSTANCE, LPSTR, int);

/* The word starting at 's' (after blanks): quoted with double quotes, or up
   to the next blank. Copied to 'out' (at most 'cap' characters with the
   NUL); returns where the next word may start. */
static const wchar_t *next_word(const wchar_t *s, wchar_t *out, size_t cap)
{
    size_t n = 0;
    while ( *s == L' ' || *s == L'\t' )
        s++;
    if ( *s == L'"' )
    {
        s++;
        while ( *s != L'\0' && *s != L'"' )
        {
            if ( n + 1 < cap )
                out[n++] = *s;
            s++;
        }
        if ( *s == L'"' )
            s++;
    }
    else
    {
        while ( *s != L'\0' && *s != L' ' && *s != L'\t' )
        {
            if ( n + 1 < cap )
                out[n++] = *s;
            s++;
        }
    }
    out[n] = L'\0';
    return s;
}

static void say(const char *fmt, const wchar_t *what, DWORD err)
{
    char narrow[MAX_PATH * 2];
    WideCharToMultiByte(CP_UTF8, 0, what, -1, narrow, (int)sizeof(narrow), NULL, NULL);
    fprintf(stderr, fmt, narrow, (unsigned long)err);
    fflush(stderr);
}

int wmain(void)
{
    static wchar_t self[MAX_PATH * 2], dll[MAX_PATH * 2], exp[512];
    const wchar_t *rest = GetCommandLineW();
    rest = next_word(rest, self, sizeof(self) / sizeof(self[0]));
    rest = next_word(rest, dll, sizeof(dll) / sizeof(dll[0]));
    if ( dll[0] == L'\0' )
    {
        fprintf(stderr, "usage: ida-ttd-dllhost.exe \"<dll>\" [Export [text]]\n");
        return 2;
    }
    rest = next_word(rest, exp, sizeof(exp) / sizeof(exp[0]));
    while ( *rest == L' ' || *rest == L'\t' )
        rest++;

    HMODULE mod = LoadLibraryW(dll);
    if ( mod == NULL )
    {
        say("ida-ttd-dllhost: could not load %s (error %lu)\n", dll, GetLastError());
        ExitProcess(3);
    }
    if ( exp[0] != L'\0' )
    {
        /* GetProcAddress takes an ANSI name, or an ordinal as "#N". */
        char name[512];
        FARPROC fn;
        WideCharToMultiByte(CP_ACP, 0, exp, -1, name, (int)sizeof(name), NULL, NULL);
        if ( name[0] == '#' )
            fn = GetProcAddress(mod, MAKEINTRESOURCEA((WORD)strtoul(name + 1, NULL, 10)));
        else
            fn = GetProcAddress(mod, name);
        if ( fn == NULL )
        {
            say("ida-ttd-dllhost: the DLL has no export %s (error %lu)\n", exp, GetLastError());
            ExitProcess(4);
        }
        /* The text after the export, in the ANSI code page, as rundll32
           passes it. */
        int len = WideCharToMultiByte(CP_ACP, 0, rest, -1, NULL, 0, NULL, NULL);
        char *text = (char *)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, len > 0 ? (SIZE_T)len : 1);
        if ( text != NULL && len > 0 )
            WideCharToMultiByte(CP_ACP, 0, rest, -1, text, len, NULL, NULL);
        ((rundll_fn)(void *)fn)(NULL, (HINSTANCE)mod, text != NULL ? text : (LPSTR)"", SW_SHOWNORMAL);
    }
    ExitProcess(0);
}
