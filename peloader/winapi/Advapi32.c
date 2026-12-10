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

extern void WINAPI SetLastError(DWORD dwErrCode);

#define ERROR_INSUFFICIENT_BUFFER 122

static BOOL WINAPI GetUserNameW(PWCHAR lpBuffer, PDWORD pcbBuffer)
{
    const char *name = getenv("USER");
    size_t length;
    size_t available;
    size_t i;

    if (!name || !*name)
        name = "user";
    length = strlen(name) + 1;

    if (!pcbBuffer)
        return FALSE;
    available = *pcbBuffer;
    *pcbBuffer = length;

    if (!lpBuffer || available < length) {
        SetLastError(ERROR_INSUFFICIENT_BUFFER);
        return FALSE;
    }

    for (i = 0; i < length; ++i)
        lpBuffer[i] = (unsigned char)name[i];
    return TRUE;
}

static BOOL WINAPI GetCurrentHwProfileA(PVOID lpHwProfileInfo)
{
    (void)lpHwProfileInfo;
    return FALSE;
}

DECLARE_CRT_EXPORT("GetUserNameW", GetUserNameW);
DECLARE_CRT_EXPORT("GetCurrentHwProfileA", GetCurrentHwProfileA);
