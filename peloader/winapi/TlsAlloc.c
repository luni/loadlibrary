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

#ifndef TLS_OUT_OF_INDEXES
# define TLS_OUT_OF_INDEXES 0xFFFFFFFF
#endif

STATIC DWORD WINAPI TlsAlloc(void) {
    DWORD index = win32_tls_allocate_index();

    if (index == TLS_OUT_OF_INDEXES_WIN32) {
        DebugLog("TlsAlloc() => out of indexes");
        return TLS_OUT_OF_INDEXES;
    }

    return index;
}

STATIC BOOL WINAPI TlsSetValue(DWORD dwTlsIndex, PVOID lpTlsValue) {
    uintptr_t *slots = win32_tls_slots();

    DebugLog("TlsSetValue(%u, %p)", dwTlsIndex, lpTlsValue);

    if (dwTlsIndex < WIN32_TLS_SLOT_COUNT) {
        slots[dwTlsIndex] = (uintptr_t) (lpTlsValue);
        return TRUE;
    }

    DebugLog("dwTlsIndex higher than current maximum");
    return FALSE;
}

STATIC PVOID WINAPI TlsGetValue(DWORD dwTlsIndex) {
    uintptr_t *slots = win32_tls_slots();

    if (dwTlsIndex < WIN32_TLS_SLOT_COUNT) {
        return (PVOID) slots[dwTlsIndex];
    }

    return 0;
}

STATIC BOOL WINAPI TlsFree(DWORD dwTlsIndex) {
    uintptr_t *slots = win32_tls_slots();

    /* Windows fails the call when the index was never allocated, and
     * recycled indexes must become available for the next TlsAlloc. */
    if (!win32_tls_free_index(dwTlsIndex))
        return FALSE;

    slots[dwTlsIndex] = (uintptr_t) NULL;
    return TRUE;
}

static DWORD WINAPI FlsAlloc(PVOID lpCallback) {
    DWORD Result;
    DebugLog("%p", lpCallback);

    // The primary API difference is the availability of callbacks for fibers.
    if ((Result = TlsAlloc()) != TLS_OUT_OF_INDEXES) {
        FlsCallbacks[Result] = lpCallback;
    }

    return Result;
}

static DWORD WINAPI FlsSetValue(DWORD dwFlsIndex, PVOID lpFlsData) {
    DebugLog("%#x, %p", dwFlsIndex, lpFlsData);

    return TlsSetValue(dwFlsIndex, lpFlsData);
}

static PVOID WINAPI FlsGetValue(DWORD dwFlsIndex) {
    uintptr_t *slots = win32_tls_slots();

    DebugLog("%#x", dwFlsIndex);

    if (dwFlsIndex < WIN32_TLS_SLOT_COUNT) {
        return (PVOID) slots[dwFlsIndex];
    }

    return 0;
}

static BOOL WINAPI FlsFree(DWORD dwFlsIndex) {
    DebugLog("%#x", dwFlsIndex);

    /* The index comes straight from the caller; probe the callback table
     * only when it is in range. The callback registration must be dropped
     * as well or a recycled index would inherit it. */
    if (dwFlsIndex < WIN32_TLS_SLOT_COUNT && FlsCallbacks[dwFlsIndex]) {
        FlsCallbacks[dwFlsIndex]((PVOID) (TlsGetValue(dwFlsIndex)));
        FlsCallbacks[dwFlsIndex] = NULL;
    }

    return TlsFree(dwFlsIndex);
}

DECLARE_CRT_EXPORT("TlsFree", TlsFree);

DECLARE_CRT_EXPORT("TlsAlloc", TlsAlloc);

DECLARE_CRT_EXPORT("TlsSetValue", TlsSetValue);

DECLARE_CRT_EXPORT("TlsGetValue", TlsGetValue);

DECLARE_CRT_EXPORT("FlsFree", FlsFree);

DECLARE_CRT_EXPORT("FlsAlloc", FlsAlloc);

DECLARE_CRT_EXPORT("FlsSetValue", FlsSetValue);

DECLARE_CRT_EXPORT("FlsGetValue", FlsGetValue);
