#include <stdint.h>
#include <stddef.h>
#include <string.h>
#include <stdbool.h>
#include <search.h>
#include <stdio.h>
#include <stdlib.h>

#include "winnt_types.h"
#include "pe_linker.h"
#include "ntoskernel.h"
#include "log.h"
#include "winexports.h"
#include "util.h"
#include "winstrings.h"
#include "win32objects.h"

extern void WINAPI SetLastError(DWORD dwErrCode);

static HANDLE WINAPI CreateEventW(PVOID lpEventAttributes, BOOL bManualReset,
                                  BOOL bInitialState, PWCHAR lpName)
{
    (void)lpEventAttributes;
    (void)lpName;
    SetLastError(0);
    return win32_create_event(bManualReset, bInitialState);
}

static HANDLE WINAPI CreateEventA(PVOID lpEventAttributes, BOOL bManualReset,
                                  BOOL bInitialState, LPCSTR lpName)
{
    (void)lpEventAttributes;
    (void)lpName;
    SetLastError(0);
    return win32_create_event(bManualReset, bInitialState);
}

static BOOL WINAPI SetEvent(HANDLE hEvent)
{
    return win32_event_set(hEvent);
}

static BOOL WINAPI ResetEvent(HANDLE hEvent)
{
    return win32_event_reset(hEvent);
}

static BOOL WINAPI PulseEvent(HANDLE hEvent)
{
    /* This is only used on legacy paths. Set/reset is a close approximation. */
    if (!win32_event_set(hEvent))
        return FALSE;
    return win32_event_reset(hEvent);
}

STATIC DWORD WINAPI EventSetInformation(QWORD RegHandle,
                                        EVENT_INFO_CLASS InformationClass,
                                        PVOID EventInformation,
                                        ULONG InformationLength)
{
    DebugLog("called");
    return STATUS_SUCCESS;
}

DECLARE_CRT_EXPORT("CreateEventW", CreateEventW);
DECLARE_CRT_EXPORT("CreateEventA", CreateEventA);
DECLARE_CRT_EXPORT("SetEvent", SetEvent);
DECLARE_CRT_EXPORT("ResetEvent", ResetEvent);
DECLARE_CRT_EXPORT("PulseEvent", PulseEvent);
DECLARE_CRT_EXPORT("EventSetInformation", EventSetInformation);
