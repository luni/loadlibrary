#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>
#include <stdlib.h>
#include <string.h>
#include <search.h>

#include "winnt_types.h"
#include "pe_linker.h"
#include "ntoskernel.h"
#include "log.h"
#include "winexports.h"
#include "util.h"
#include "winstrings.h"

static bool wide_is_space(WCHAR c)
{
    return c == ' ' || c == '\t' || c == '\r' || c == '\n';
}

/* CommandLineToArgvW returns one contiguous allocation. The layout used here
 * is the pointer vector followed by all copied argument strings, so LocalFree
 * can release the result in the same way as on Windows. */
static LPWSTR *WINAPI CommandLineToArgvW(LPCWSTR lpCmdLine, int *pNumArgs)
{
    size_t length;
    size_t max_args;
    size_t allocation_size;
    LPWSTR *argv;
    WCHAR *strings;
    WCHAR *out;
    int argc = 0;
    const WCHAR *p;

    if (!pNumArgs)
        return NULL;
    *pNumArgs = 0;
    if (!lpCmdLine)
        lpCmdLine = L"";

    length = CountWideChars(lpCmdLine);
    max_args = length / 2 + 2;
    allocation_size = (max_args + 1) * sizeof(*argv) +
                      (length + max_args + 1) * sizeof(WCHAR);
    argv = calloc(1, allocation_size);
    if (!argv)
        return NULL;

    strings = (WCHAR *)(argv + max_args + 1);
    out = strings;
    p = lpCmdLine;

    while (*p) {
        bool in_quotes = false;
        bool have_chars = false;

        while (wide_is_space(*p))
            ++p;
        if (!*p)
            break;

        argv[argc++] = out;
        while (*p) {
            unsigned slashes = 0;

            while (*p == '\\') {
                ++slashes;
                ++p;
            }

            if (*p == '"') {
                unsigned copy_slashes = slashes / 2;
                unsigned i;

                for (i = 0; i < copy_slashes; ++i)
                    *out++ = '\\';
                if ((slashes & 1) == 0) {
                    if (in_quotes && p[1] == '"') {
                        *out++ = '"';
                        ++p;
                    } else {
                        in_quotes = !in_quotes;
                    }
                } else {
                    *out++ = '"';
                }
                ++p;
                have_chars = true;
                continue;
            }

            while (slashes--) {
                *out++ = '\\';
                have_chars = true;
            }
            if (!*p || (wide_is_space(*p) && !in_quotes))
                break;
            *out++ = *p++;
            have_chars = true;
        }

        if (!have_chars)
            argv[argc - 1] = out;
        *out++ = 0;
    }

    /* Windows never returns an empty vector: with an empty command line
     * there is still one (empty) argument, since callers unconditionally
     * read argv[0]. */
    if (!argc) {
        argv[argc++] = out;
        *out++ = 0;
    }

    argv[argc] = NULL;
    *pNumArgs = argc;
    return argv;
}

static void copy_wide_path(PWCHAR destination, const WCHAR *source)
{
    size_t length = CountWideChars(source);
    memcpy(destination, source, (length + 1) * sizeof(WCHAR));
}

static LONG WINAPI SHGetFolderPathW(PVOID hwnd,
                                    int nFolder,
                                    HANDLE hToken,
                                    DWORD dwFlags,
                                    PWCHAR pszPath)
{
    const WCHAR *path = L"C:\\";

    (void)hwnd;
    (void)hToken;
    (void)dwFlags;

    switch (nFolder & 0xff) {
    case 0x05: /* CSIDL_PERSONAL */
        path = L"C:\\Users\\Public\\Documents";
        break;
    case 0x1a: /* CSIDL_APPDATA */
        path = L"C:\\Users\\Default\\AppData\\Roaming";
        break;
    case 0x1c: /* CSIDL_LOCAL_APPDATA */
        path = L"C:\\Users\\Default\\AppData\\Local";
        break;
    case 0x23: /* CSIDL_COMMON_APPDATA */
        path = L"C:\\ProgramData";
        break;
    case 0x24: /* CSIDL_WINDOWS */
        path = L"C:\\Windows";
        break;
    case 0x25: /* CSIDL_SYSTEM */
        path = L"C:\\Windows\\System32";
        break;
    case 0x26: /* CSIDL_PROGRAM_FILES */
        path = L"C:\\Program Files";
        break;
    case 0x28: /* CSIDL_PROFILE */
        path = L"C:\\Users\\Default";
        break;
    case 0x2b: /* CSIDL_PROGRAM_FILES_COMMON */
        path = L"C:\\Program Files\\Common Files";
        break;
    case 0x2e: /* CSIDL_COMMON_DOCUMENTS */
        path = L"C:\\Users\\Public\\Documents";
        break;
    }

    DebugLog("folder %#x => %p", nFolder, path);
    copy_wide_path(pszPath, path);
    return 0; /* S_OK */
}

static LONG WINAPI SHGetFolderPathAndSubDirW(PVOID hwnd,
                                             int nFolder,
                                             HANDLE hToken,
                                             DWORD dwFlags,
                                             LPCWSTR pszSubDir,
                                             PWCHAR pszPath)
{
    LONG result = SHGetFolderPathW(hwnd, nFolder, hToken, dwFlags, pszPath);
    size_t length;
    size_t sublength;
    size_t separator;

    if (result != 0 || !pszSubDir || !*pszSubDir)
        return result;

    length = CountWideChars(pszPath);
    sublength = CountWideChars(pszSubDir);
    separator = (length && pszPath[length - 1] != '\\') ? 1 : 0;

    /* pszPath is a MAX_PATH buffer: a combined path that does not fit is
     * an error with an empty result, never a buffer overflow. */
    if (length + separator + sublength + 1 > 260) {
        pszPath[0] = 0;
        return (LONG)0x80070057; /* E_INVALIDARG */
    }

    if (separator)
        pszPath[length++] = '\\';
    memcpy(pszPath + length, pszSubDir, (sublength + 1) * sizeof(WCHAR));
    return result;
}

DECLARE_CRT_EXPORT("CommandLineToArgvW", CommandLineToArgvW);
DECLARE_CRT_EXPORT("SHGetFolderPathW", SHGetFolderPathW);
DECLARE_CRT_EXPORT("SHGetFolderPathAndSubDirW", SHGetFolderPathAndSubDirW);
