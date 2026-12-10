#include <stdint.h>
#include <stddef.h>
#include <string.h>
#include <stdbool.h>
#include <search.h>
#include <assert.h>
#include <stdlib.h>

#include "winnt_types.h"
#include "pe_linker.h"
#include "ntoskernel.h"
#include "log.h"
#include "winexports.h"
#include "util.h"
#include "winstrings.h"

static const char kTempPathA[] = ".\\FAKETEMP\\";
static const WCHAR kTempPathW[] = L".\\FAKETEMP\\";

DWORD WINAPI GetTempPathA(DWORD nBufferLength, LPSTR lpBuffer) {
    size_t length = strlen(kTempPathA);

    DebugLog("%u, %p", nBufferLength, lpBuffer);
    if (!lpBuffer)
        return 0;
    if (nBufferLength < length + 1)
        return length + 1;

    memcpy(lpBuffer, kTempPathA, length + 1);
    return length;
}

DWORD WINAPI GetTempPathW(DWORD nBufferLength, PVOID lpBuffer) {
    size_t length = CountWideChars(kTempPathW);

    DebugLog("%u, %p", nBufferLength, lpBuffer);
    if (!lpBuffer)
        return 0;
    if (nBufferLength < length + 1)
        return length + 1;

    memcpy(lpBuffer, kTempPathW, (length + 1) * sizeof(WCHAR));
    return length;
}

DWORD WINAPI GetLogicalDrives(void) {
    DebugLog("called");

    return 1 << 2;
}

#define DRIVE_FIXED 3

UINT WINAPI GetDriveTypeW(PWCHAR lpRootPathName) {
    char *path = CreateAnsiFromWide(lpRootPathName);
    DebugLog("%p [%s]", lpRootPathName, path);
    free(path);
    return DRIVE_FIXED;
}

DWORD WINAPI GetLongPathNameA(LPCSTR lpszShortPath,
                              LPSTR lpszLongPath,
                              DWORD cchBuffer) {
    // For now we just return the 8.3 format path as the long path
    size_t length = strlen(lpszShortPath);

    /* Undersized buffers must report the required size including the
     * terminator, otherwise the usual query-then-allocate sequence never
     * copies anything. */
    if (cchBuffer < length + 1)
        return length + 1;
    memcpy(lpszLongPath, lpszShortPath, length + 1);
    return length;
}

DWORD WINAPI GetLongPathNameW(LPCWSTR lpszShortPath,
                              LPWSTR lpszLongPath,
                              DWORD cchBuffer) {
    // For now we just return the 8.3 format path as the long path
    size_t length = CountWideChars(lpszShortPath);

    if (cchBuffer < length + 1)
        return length + 1;
    memcpy(lpszLongPath, lpszShortPath, (length + 1) * sizeof(WCHAR));
    return length;
}

DECLARE_CRT_EXPORT("GetTempPathA", GetTempPathA);

DECLARE_CRT_EXPORT("GetTempPathW", GetTempPathW);

DECLARE_CRT_EXPORT("GetLogicalDrives", GetLogicalDrives);

DECLARE_CRT_EXPORT("GetDriveTypeW", GetDriveTypeW);

DECLARE_CRT_EXPORT("GetLongPathNameA", GetLongPathNameA);

DECLARE_CRT_EXPORT("GetLongPathNameW", GetLongPathNameW);
