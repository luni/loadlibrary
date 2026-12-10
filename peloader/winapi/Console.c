#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <search.h>

#include "winnt_types.h"
#include "pe_linker.h"
#include "ntoskernel.h"
#include "log.h"
#include "winexports.h"
#include "util.h"

extern void WINAPI SetLastError(DWORD dwErrCode);

#define ERROR_INVALID_HANDLE 6
#define ERROR_INVALID_PARAMETER 87

static BOOL handle_is_console(HANDLE handle)
{
    uintptr_t value = (uintptr_t)handle;

    return value <= 2 && isatty((int)value);
}

static BOOL WINAPI GetConsoleMode(HANDLE hConsoleHandle, PDWORD lpMode)
{
    if (!lpMode || !handle_is_console(hConsoleHandle)) {
        SetLastError(ERROR_INVALID_HANDLE);
        return FALSE;
    }
    *lpMode = 0x0001 | 0x0002;
    return TRUE;
}

static BOOL WINAPI SetConsoleMode(HANDLE hConsoleHandle, DWORD dwMode)
{
    (void)dwMode;
    if (!handle_is_console(hConsoleHandle)) {
        SetLastError(ERROR_INVALID_HANDLE);
        return FALSE;
    }
    return TRUE;
}

static UINT WINAPI GetConsoleCP(VOID)
{
    return 65001;
}

static UINT WINAPI GetConsoleOutputCP(VOID)
{
    return 65001;
}

static BOOL WINAPI WriteConsoleW(HANDLE hConsoleOutput, PVOID lpBuffer,
                                 DWORD nNumberOfCharsToWrite,
                                 PDWORD lpNumberOfCharsWritten,
                                 PVOID lpReserved)
{
    uint16_t *input = lpBuffer;
    char *output;
    DWORD i;
    ssize_t written;

    (void)lpReserved;
    if (!lpBuffer || ((uintptr_t)hConsoleOutput) > 2) {
        SetLastError(ERROR_INVALID_HANDLE);
        return FALSE;
    }
    output = malloc(nNumberOfCharsToWrite ? nNumberOfCharsToWrite : 1);
    if (!output)
        return FALSE;
    for (i = 0; i < nNumberOfCharsToWrite; ++i) {
        uint16_t ch = input[i];
        output[i] = ch < 0x80 ? (char)ch : '?';
    }
    written = write((int)(uintptr_t)hConsoleOutput, output,
                    nNumberOfCharsToWrite);
    free(output);
    if (written < 0)
        return FALSE;
    if (lpNumberOfCharsWritten)
        *lpNumberOfCharsWritten = written;
    return TRUE;
}

static BOOL WINAPI ReadConsoleW(HANDLE hConsoleInput, PVOID lpBuffer,
                                DWORD nNumberOfCharsToRead,
                                PDWORD lpNumberOfCharsRead,
                                PVOID pInputControl)
{
    (void)hConsoleInput;
    (void)lpBuffer;
    (void)nNumberOfCharsToRead;
    (void)pInputControl;
    if (lpNumberOfCharsRead)
        *lpNumberOfCharsRead = 0;
    return FALSE;
}

static BOOL WINAPI FlushFileBuffers(HANDLE hFile)
{
    uintptr_t value = (uintptr_t)hFile;

    if (value <= 2)
        return TRUE;
    return fflush((FILE *)hFile) == 0;
}

static BOOL WINAPI SetStdHandle(DWORD nStdHandle, HANDLE hHandle)
{
    (void)nStdHandle;
    (void)hHandle;
    return TRUE;
}

static UINT WINAPI SetErrorMode(UINT uMode)
{
    (void)uMode;
    return 0;
}

DECLARE_CRT_EXPORT("GetConsoleMode", GetConsoleMode);
DECLARE_CRT_EXPORT("SetConsoleMode", SetConsoleMode);
DECLARE_CRT_EXPORT("GetConsoleCP", GetConsoleCP);
DECLARE_CRT_EXPORT("GetConsoleOutputCP", GetConsoleOutputCP);
DECLARE_CRT_EXPORT("WriteConsoleW", WriteConsoleW);
DECLARE_CRT_EXPORT("ReadConsoleW", ReadConsoleW);
DECLARE_CRT_EXPORT("FlushFileBuffers", FlushFileBuffers);
DECLARE_CRT_EXPORT("SetStdHandle", SetStdHandle);
DECLARE_CRT_EXPORT("SetErrorMode", SetErrorMode);
