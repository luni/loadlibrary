#include <stdint.h>
#include <stddef.h>
#include <string.h>
#include <stdbool.h>
#include <search.h>
#include <stdio.h>
#include <assert.h>
#include <stdlib.h>

#include "winnt_types.h"
#include "pe_linker.h"
#include "ntoskernel.h"
#include "log.h"
#include "winexports.h"
#include "util.h"
#include "winstrings.h"
#include "SrwLockImpl.h"

static WINAPI PVOID CreateThreadPoolWait(PVOID pwa) {
    DebugLog("called");
    return (PVOID) 0x41414141;
}

static WINAPI PVOID CreateThreadPool(PVOID reserved) {
    DebugLog("called");
    return (PVOID) 0x41414141;
}

static WINAPI PVOID CreateThreadpoolTimer(PVOID pfnti, PVOID pv, PVOID pcbe) {
    DebugLog("called");
    return (PVOID) 0x41414141;
}

static WINAPI PVOID CreateThreadpoolWork(PVOID pfnwk, PVOID pv, PVOID pcbe) {
    DebugLog("called");
    return (PVOID) 0x41414141;
}

static WINAPI void CloseThreadpoolTimer(PVOID pti) {
    DebugLog("%p", pti);
}

static WINAPI void InitializeConditionVariable(PVOID ConditionVariable) {
    DebugLog("%p", ConditionVariable);
    win32_condition_variable_initialize(ConditionVariable);
}

static WINAPI BOOL SleepConditionVariableCS(PVOID ConditionVariable,
                                            PVOID CriticalSection,
                                            DWORD dwMilliseconds) {
    DebugLog("%p %p %u", ConditionVariable, CriticalSection, dwMilliseconds);
    return win32_condition_variable_sleep_cs(ConditionVariable,
                                             CriticalSection,
                                             dwMilliseconds);
}

static WINAPI void WakeAllConditionVariable(PVOID ConditionVariable) {
    DebugLog("%p", ConditionVariable);
    win32_condition_variable_wake_all(ConditionVariable);
}

static WINAPI void WakeConditionVariable(PVOID ConditionVariable)
{
    DebugLog("%p", ConditionVariable);
    win32_condition_variable_wake(ConditionVariable);
}

#define INFINITE        0xFFFFFFFF
#define ERROR_TIMEOUT   1460

extern void WINAPI SetLastError(DWORD dwErrCode);

static WINAPI BOOL SleepConditionVariableSRW(PVOID ConditionVariable,
                                                PVOID SRWLock,
                                                DWORD dwMilliseconds,
                                                ULONG Flags)
{
    DebugLog("%p %p %u %#x", ConditionVariable, SRWLock, dwMilliseconds, Flags);

    return win32_condition_variable_sleep_srw(ConditionVariable, SRWLock,
                                              dwMilliseconds, Flags);
}


static WINAPI PVOID CreateThreadpoolWait() {
    DebugLog("called");
    return NULL;
}

static WINAPI PVOID SetThreadpoolWait() {
    DebugLog("called");
    return NULL;
}

static WINAPI PVOID SubmitThreadpoolWork() {
    DebugLog("called");
    return NULL;
}

static WINAPI PVOID CancelThreadpoolIo() {
    DebugLog("called");
    return NULL;
}

static WINAPI PVOID CloseThreadpool() {
    DebugLog("called");
    return NULL;
}

static WINAPI PVOID CloseThreadpoolIo() {
    DebugLog("called");
    return NULL;
}

static WINAPI PVOID CloseThreadpoolWait() {
    DebugLog("called");
    return NULL;
}

static WINAPI void CloseThreadpoolWork(PVOID pwk) {
    DebugLog("%p", pwk);
}

static WINAPI PVOID CreateThreadpool() {
    DebugLog("called");
    return NULL;
}

static WINAPI PVOID CreateThreadpoolIo() {
    DebugLog("called");
    return NULL;
}

static WINAPI PVOID SetThreadpoolThreadMaximum() {
    DebugLog("called");
    return NULL;
}

static WINAPI PVOID SetThreadpoolThreadMinimum() {
    DebugLog("called");
    return NULL;
}

static WINAPI PVOID StartThreadpoolIo() {
    DebugLog("called");
    return NULL;
}

static WINAPI PVOID WaitForThreadpoolIoCallbacks() {
    DebugLog("called");
    return NULL;
}

static WINAPI PVOID WaitForThreadpoolWaitCallbacks() {
    DebugLog("called");
    return NULL;
}

static WINAPI void WaitForThreadpoolWorkCallbacks(PVOID pwk, BOOL fCancelPendingCallbacks) {
    DebugLog("%p %d", pwk, fCancelPendingCallbacks);
}

static WINAPI void name() {
    DebugLog("called");
    __debugbreak();
}

static WINAPI HANDLE CreateThread(
  LPVOID   lpThreadAttributes,
  SIZE_T                  dwStackSize,
  LPVOID  lpStartAddress,
  LPVOID lpParameter,
  DWORD                   dwCreationFlags,
  LPDWORD                 lpThreadId
){

DebugLog("called");
return (HANDLE) (uintptr_t) 0x41414141;

}

static WINAPI BOOL GetExitCodeThread(
  HANDLE  hThread,
  LPDWORD lpExitCode
){
    DebugLog("called");
    return 1;
}


DECLARE_CRT_EXPORT("CreateThreadPoolWait", CreateThreadPoolWait);

DECLARE_CRT_EXPORT("CreateThreadPool", CreateThreadPool);

DECLARE_CRT_EXPORT("InitializeConditionVariable", InitializeConditionVariable);

DECLARE_CRT_EXPORT("SleepConditionVariableCS", SleepConditionVariableCS);

DECLARE_CRT_EXPORT("WakeAllConditionVariable", WakeAllConditionVariable);
DECLARE_CRT_EXPORT("WakeConditionVariable", WakeConditionVariable);
DECLARE_CRT_EXPORT("SleepConditionVariableSRW", SleepConditionVariableSRW);

DECLARE_CRT_EXPORT("CreateThreadpoolTimer", CreateThreadpoolTimer);

DECLARE_CRT_EXPORT("CloseThreadpoolTimer", CloseThreadpoolTimer);

DECLARE_CRT_EXPORT("CreateThreadpoolWait", CreateThreadpoolWait);

DECLARE_CRT_EXPORT("SetThreadpoolWait", SetThreadpoolWait);

DECLARE_CRT_EXPORT("CloseThreadpoolWait", CloseThreadpoolWait);

DECLARE_CRT_EXPORT("CreateThreadpoolWork", CreateThreadpoolWork);

DECLARE_CRT_EXPORT("SubmitThreadpoolWork", SubmitThreadpoolWork);

DECLARE_CRT_EXPORT("CancelThreadpoolIo", CancelThreadpoolIo);

DECLARE_CRT_EXPORT("CloseThreadpool", CloseThreadpool);

DECLARE_CRT_EXPORT("CloseThreadpoolIo", CloseThreadpoolIo);

DECLARE_CRT_EXPORT("CloseThreadpoolWork", CloseThreadpoolWork);

DECLARE_CRT_EXPORT("CreateThreadpool", CreateThreadpool);

DECLARE_CRT_EXPORT("CreateThreadpoolIo", CreateThreadpoolIo);

DECLARE_CRT_EXPORT("SetThreadpoolThreadMaximum", SetThreadpoolThreadMaximum);

DECLARE_CRT_EXPORT("SetThreadpoolThreadMinimum", SetThreadpoolThreadMinimum);

DECLARE_CRT_EXPORT("StartThreadpoolIo", StartThreadpoolIo);

DECLARE_CRT_EXPORT("WaitForThreadpoolIoCallbacks", WaitForThreadpoolIoCallbacks);

DECLARE_CRT_EXPORT("WaitForThreadpoolWaitCallbacks", WaitForThreadpoolWaitCallbacks);

DECLARE_CRT_EXPORT("WaitForThreadpoolWorkCallbacks", WaitForThreadpoolWorkCallbacks);

DECLARE_CRT_EXPORT("name", name);
