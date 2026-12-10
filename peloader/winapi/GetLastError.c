#include <stdint.h>
#include <stddef.h>
#include <string.h>
#include <stdbool.h>
#include <search.h>

#include "winnt_types.h"
#include "pe_linker.h"
#include "ntoskernel.h"
#include "threadstate.h"
#include "log.h"
#include "winexports.h"
#include "util.h"

/* The last-error code is per-thread and lives in the TEB, so both this API
 * and guest code accessing the TEB directly share the same storage. */
STATIC DWORD WINAPI GetLastError(void) {
    DWORD value = *win32_last_error_slot();

    DebugLog("GetLastError() => %#x", value);

    return value;
}

VOID WINAPI SetLastError(DWORD dwErrCode) {
    DebugLog("SetLastError(%#x)", dwErrCode);
    *win32_last_error_slot() = dwErrCode;

    return;
}

DECLARE_CRT_EXPORT("GetLastError", GetLastError);

DECLARE_CRT_EXPORT("SetLastError", SetLastError);
