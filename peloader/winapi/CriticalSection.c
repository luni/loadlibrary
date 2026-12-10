#include <stdint.h>
#include <stddef.h>
#include <string.h>
#include <stdbool.h>
#include <search.h>
#include <pthread.h>

#include "winnt_types.h"
#include "pe_linker.h"
#include "ntoskernel.h"
#include "log.h"
#include "winexports.h"
#include "util.h"

#ifdef __x86_64__
#define WIN32_CRITICAL_SECTION_SIZE 40
#else
#define WIN32_CRITICAL_SECTION_SIZE 24
#endif

_Static_assert(sizeof(pthread_mutex_t) <= WIN32_CRITICAL_SECTION_SIZE,
               "pthread_mutex_t does not fit into a Win32 critical section");

static void initialize_cs(PVOID lpCriticalSection)
{
    pthread_mutexattr_t attr;
    pthread_mutexattr_init(&attr);
    pthread_mutexattr_settype(&attr, PTHREAD_MUTEX_RECURSIVE);
    pthread_mutex_init((pthread_mutex_t *)lpCriticalSection, &attr);
    pthread_mutexattr_destroy(&attr);
}

STATIC VOID WINAPI DeleteCriticalSection(PVOID lpCriticalSection)
{
    pthread_mutex_destroy((pthread_mutex_t *)lpCriticalSection);
}

STATIC VOID WINAPI EnterCriticalSection(PVOID lpCriticalSection)
{
    pthread_mutex_lock((pthread_mutex_t *)lpCriticalSection);
}

STATIC BOOL WINAPI TryEnterCriticalSection(PVOID lpCriticalSection)
{
    return pthread_mutex_trylock((pthread_mutex_t *)lpCriticalSection) == 0;
}

STATIC VOID WINAPI LeaveCriticalSection(PVOID lpCriticalSection)
{
    pthread_mutex_unlock((pthread_mutex_t *)lpCriticalSection);
}

STATIC BOOL WINAPI InitializeCriticalSectionAndSpinCount(PVOID lpCriticalSection,
                                                         DWORD dwSpinCount)
{
    (void)dwSpinCount;
    initialize_cs(lpCriticalSection);
    return TRUE;
}

STATIC BOOL WINAPI InitializeCriticalSectionEx(PVOID lpCriticalSection,
                                               DWORD dwSpinCount,
                                               DWORD Flags)
{
    (void)dwSpinCount;
    (void)Flags;
    initialize_cs(lpCriticalSection);
    return TRUE;
}

STATIC VOID WINAPI InitializeCriticalSection(PVOID lpCriticalSection)
{
    initialize_cs(lpCriticalSection);
}

DECLARE_CRT_EXPORT("DeleteCriticalSection", DeleteCriticalSection);
DECLARE_CRT_EXPORT("LeaveCriticalSection", LeaveCriticalSection);
DECLARE_CRT_EXPORT("EnterCriticalSection", EnterCriticalSection);
DECLARE_CRT_EXPORT("TryEnterCriticalSection", TryEnterCriticalSection);
DECLARE_CRT_EXPORT("InitializeCriticalSectionAndSpinCount", InitializeCriticalSectionAndSpinCount);
DECLARE_CRT_EXPORT("InitializeCriticalSectionEx", InitializeCriticalSectionEx);
DECLARE_CRT_EXPORT("InitializeCriticalSection", InitializeCriticalSection);
