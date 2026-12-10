#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>
#include <search.h>
#include <stdlib.h>
#include <time.h>
#include <unistd.h>
#include <limits.h>
#include <sched.h>

#include "winnt_types.h"
#include "pe_linker.h"
#include "ntoskernel.h"
#include "log.h"
#include "winexports.h"
#include "util.h"

static LONG WINAPI InterlockedExchange(PULONG Destination, LONG Value)
{
    return __sync_lock_test_and_set((volatile LONG *)Destination, Value);
}

static LONG WINAPI InterlockedExchangeAdd(PULONG Addend, LONG Value)
{
    return __sync_fetch_and_add((volatile LONG *)Addend, Value);
}

static ULONG_PTR current_processor_mask(void)
{
    long processors = sysconf(_SC_NPROCESSORS_ONLN);

    if (processors < 1)
        processors = 1;
    if (processors >= (long)(sizeof(ULONG_PTR) * CHAR_BIT))
        return ~(ULONG_PTR)0;
    return (((ULONG_PTR)1) << processors) - 1;
}

static BOOL WINAPI GetProcessAffinityMask(HANDLE hProcess,
                                          ULONG_PTR *lpProcessAffinityMask,
                                          ULONG_PTR *lpSystemAffinityMask)
{
    ULONG_PTR mask = current_processor_mask();

    (void)hProcess;
    if (!lpProcessAffinityMask || !lpSystemAffinityMask)
        return FALSE;
    *lpProcessAffinityMask = mask;
    *lpSystemAffinityMask = mask;
    return TRUE;
}

static ULONG_PTR WINAPI SetThreadAffinityMask(HANDLE hThread,
                                              ULONG_PTR dwThreadAffinityMask)
{
    (void)hThread;
    if (!dwThreadAffinityMask)
        return 0;

    /* Affinity changes are not required for correctness here. Report the
     * requested mask as the previous affinity so callers can restore it. */
    return dwThreadAffinityMask;
}

static BOOL WINAPI SwitchToThread(void)
{
    return sched_yield() == 0;
}

static VOID WINAPI Sleep(DWORD dwMilliseconds)
{
    struct timespec ts = {
        .tv_sec = dwMilliseconds / 1000,
        .tv_nsec = (long)(dwMilliseconds % 1000) * 1000000L,
    };
    while (nanosleep(&ts, &ts) != 0)
        ;
}

static DWORD WINAPI SleepEx(DWORD dwMilliseconds, BOOL bAlertable)
{
    (void)bAlertable;
    Sleep(dwMilliseconds);
    return 0;
}

static BOOL WINAPI DisableThreadLibraryCalls(HANDLE hLibModule)
{
    DebugLog("%p", hLibModule);
    return TRUE;
}

static PVOID WINAPI SetUnhandledExceptionFilter(PVOID lpTopLevelExceptionFilter)
{
    DebugLog("%p", lpTopLevelExceptionFilter);
    return NULL;
}

static LONG WINAPI UnhandledExceptionFilter(PVOID ExceptionInfo)
{
    DebugLog("%p", ExceptionInfo);
    return 1; // EXCEPTION_EXECUTE_HANDLER
}

static VOID WINAPI ExitProcess(UINT uExitCode)
{
    DebugLog("%u", uExitCode);
    _exit(uExitCode);
}

static BOOL WINAPI TerminateProcess(HANDLE hProcess, UINT uExitCode)
{
    DebugLog("%p, %u", hProcess, uExitCode);
    if (hProcess == (HANDLE)-1 || hProcess == NULL)
        _exit(uExitCode);
    return TRUE;
}

static VOID WINAPI DebugBreak(VOID)
{
    __asm__ volatile("int3");
}

static VOID WINAPI OutputDebugStringA(LPCSTR lpOutputString)
{
    DebugLog("%s", lpOutputString);
}

static VOID WINAPI OutputDebugStringW(PWCHAR lpOutputString)
{
    DebugLog("%p", lpOutputString);
}

static BOOL WINAPI Beep(DWORD dwFreq, DWORD dwDuration)
{
    DebugLog("%u, %u", dwFreq, dwDuration);
    return TRUE;
}

DECLARE_CRT_EXPORT("InterlockedExchange", InterlockedExchange);
DECLARE_CRT_EXPORT("InterlockedExchangeAdd", InterlockedExchangeAdd);
DECLARE_CRT_EXPORT("GetProcessAffinityMask", GetProcessAffinityMask);
DECLARE_CRT_EXPORT("SetThreadAffinityMask", SetThreadAffinityMask);
DECLARE_CRT_EXPORT("SwitchToThread", SwitchToThread);
DECLARE_CRT_EXPORT("Sleep", Sleep);
DECLARE_CRT_EXPORT("SleepEx", SleepEx);
DECLARE_CRT_EXPORT("DisableThreadLibraryCalls", DisableThreadLibraryCalls);
DECLARE_CRT_EXPORT("SetUnhandledExceptionFilter", SetUnhandledExceptionFilter);
DECLARE_CRT_EXPORT("UnhandledExceptionFilter", UnhandledExceptionFilter);
DECLARE_CRT_EXPORT("ExitProcess", ExitProcess);
DECLARE_CRT_EXPORT("TerminateProcess", TerminateProcess);
DECLARE_CRT_EXPORT("DebugBreak", DebugBreak);
DECLARE_CRT_EXPORT("OutputDebugStringA", OutputDebugStringA);
DECLARE_CRT_EXPORT("OutputDebugStringW", OutputDebugStringW);
DECLARE_CRT_EXPORT("Beep", Beep);
