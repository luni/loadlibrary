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

typedef DWORD (WINAPI *PTHREAD_START_ROUTINE)(PVOID lpParameter);

static HANDLE WINAPI CreateThread(PVOID lpThreadAttributes,
                                  SIZE_T dwStackSize,
                                  PTHREAD_START_ROUTINE lpStartAddress,
                                  PVOID lpParameter,
                                  DWORD dwCreationFlags,
                                  PDWORD lpThreadId)
{
    (void)lpThreadAttributes;
    (void)dwStackSize;
    return win32_create_thread(lpStartAddress, lpParameter,
                               dwCreationFlags, lpThreadId);
}

static DWORD WINAPI ResumeThread(HANDLE hThread)
{
    return win32_thread_resume(hThread) ? 1 : (DWORD)-1;
}

static VOID WINAPI ExitThread(DWORD dwExitCode)
{
    win32_thread_exit(dwExitCode);
}

static VOID WINAPI FreeLibraryAndExitThread(HANDLE hLibModule, DWORD dwExitCode)
{
    (void)hLibModule;
    win32_thread_exit(dwExitCode);
}

static BOOL WINAPI GetExitCodeThread(HANDLE hThread, PDWORD lpExitCode)
{
    return win32_thread_get_exit_code(hThread, lpExitCode);
}

static DWORD WINAPI GetCurrentThreadId(VOID)
{
    return win32_current_thread_id();
}

static int WINAPI GetThreadPriority(HANDLE hThread)
{
    (void)hThread;
    return 0; /* THREAD_PRIORITY_NORMAL */
}

static BOOL WINAPI SetThreadPriority(HANDLE hThread, int nPriority)
{
    (void)hThread;
    (void)nPriority;
    return TRUE;
}

static HANDLE WINAPI OpenThread(DWORD dwDesiredAccess, BOOL bInheritHandle,
                                DWORD dwThreadId)
{
    (void)dwDesiredAccess;
    (void)bInheritHandle;
    (void)dwThreadId;
    return NULL;
}

DECLARE_CRT_EXPORT("CreateThread", CreateThread);
DECLARE_CRT_EXPORT("ResumeThread", ResumeThread);
DECLARE_CRT_EXPORT("ExitThread", ExitThread);
DECLARE_CRT_EXPORT("FreeLibraryAndExitThread", FreeLibraryAndExitThread);
DECLARE_CRT_EXPORT("GetExitCodeThread", GetExitCodeThread);
DECLARE_CRT_EXPORT("GetCurrentThreadId", GetCurrentThreadId);
DECLARE_CRT_EXPORT("GetThreadPriority", GetThreadPriority);
DECLARE_CRT_EXPORT("SetThreadPriority", SetThreadPriority);
DECLARE_CRT_EXPORT("OpenThread", OpenThread);
