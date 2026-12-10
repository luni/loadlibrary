#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>
#include <search.h>

#include "winnt_types.h"
#include "pe_linker.h"
#include "ntoskernel.h"
#include "log.h"
#include "winexports.h"
#include "util.h"
#include "win32objects.h"

static HANDLE WINAPI CreateSemaphoreW(PVOID lpSemaphoreAttributes,
                                      LONG lInitialCount,
                                      LONG lMaximumCount,
                                      PWCHAR lpName)
{
    (void)lpSemaphoreAttributes;
    (void)lpName;
    return win32_create_semaphore(lInitialCount, lMaximumCount);
}

static HANDLE WINAPI CreateSemaphoreA(PVOID lpSemaphoreAttributes,
                                      LONG lInitialCount,
                                      LONG lMaximumCount,
                                      LPCSTR lpName)
{
    (void)lpSemaphoreAttributes;
    (void)lpName;
    return win32_create_semaphore(lInitialCount, lMaximumCount);
}

static BOOL WINAPI ReleaseSemaphore(HANDLE hSemaphore, LONG lReleaseCount,
                                    LONG *lpPreviousCount)
{
    return win32_semaphore_release(hSemaphore, lReleaseCount, lpPreviousCount);
}

static HANDLE WINAPI CreateMutexW(PVOID lpMutexAttributes, BOOL bInitialOwner,
                                  PWCHAR lpName)
{
    (void)lpMutexAttributes;
    (void)lpName;
    return win32_create_mutex(bInitialOwner);
}

static HANDLE WINAPI CreateMutexA(PVOID lpMutexAttributes, BOOL bInitialOwner,
                                  LPCSTR lpName)
{
    (void)lpMutexAttributes;
    (void)lpName;
    return win32_create_mutex(bInitialOwner);
}

static BOOL WINAPI ReleaseMutex(HANDLE hMutex)
{
    return win32_mutex_release(hMutex);
}

static DWORD WINAPI WaitForSingleObject(HANDLE hHandle, DWORD dwMilliseconds)
{
    return win32_wait_for_object(hHandle, dwMilliseconds);
}

static DWORD WINAPI WaitForSingleObjectEx(HANDLE hHandle, DWORD dwMilliseconds,
                                          BOOL bAlertable)
{
    (void)bAlertable;
    return win32_wait_for_object(hHandle, dwMilliseconds);
}

static DWORD WINAPI WaitForMultipleObjects(DWORD nCount, const HANDLE *lpHandles,
                                           BOOL bWaitAll, DWORD dwMilliseconds)
{
    return win32_wait_for_objects(nCount, lpHandles, bWaitAll, dwMilliseconds);
}

static DWORD WINAPI WaitForMultipleObjectsEx(DWORD nCount, const HANDLE *lpHandles,
                                             BOOL bWaitAll, DWORD dwMilliseconds,
                                             BOOL bAlertable)
{
    (void)bAlertable;
    return win32_wait_for_objects(nCount, lpHandles, bWaitAll, dwMilliseconds);
}

static DWORD WINAPI SignalObjectAndWait(HANDLE hObjectToSignal,
                                        HANDLE hObjectToWaitOn,
                                        DWORD dwMilliseconds,
                                        BOOL bAlertable)
{
    return win32_signal_and_wait(hObjectToSignal, hObjectToWaitOn,
                                 dwMilliseconds, bAlertable);
}

DECLARE_CRT_EXPORT("CreateSemaphoreW", CreateSemaphoreW);
DECLARE_CRT_EXPORT("CreateSemaphoreA", CreateSemaphoreA);
DECLARE_CRT_EXPORT("ReleaseSemaphore", ReleaseSemaphore);
DECLARE_CRT_EXPORT("CreateMutexW", CreateMutexW);
DECLARE_CRT_EXPORT("CreateMutexA", CreateMutexA);
DECLARE_CRT_EXPORT("ReleaseMutex", ReleaseMutex);
DECLARE_CRT_EXPORT("WaitForSingleObject", WaitForSingleObject);
DECLARE_CRT_EXPORT("WaitForSingleObjectEx", WaitForSingleObjectEx);
DECLARE_CRT_EXPORT("WaitForMultipleObjects", WaitForMultipleObjects);
DECLARE_CRT_EXPORT("WaitForMultipleObjectsEx", WaitForMultipleObjectsEx);
DECLARE_CRT_EXPORT("SignalObjectAndWait", SignalObjectAndWait);
