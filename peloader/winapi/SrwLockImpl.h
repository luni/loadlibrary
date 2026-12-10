#ifndef SRW_LOCK_IMPL_H
#define SRW_LOCK_IMPL_H

#include "winnt_types.h"

void *win32_srwlock_get(PVOID storage);
void win32_srwlock_initialize(PVOID storage);
void win32_srwlock_acquire_exclusive(PVOID storage);
void win32_srwlock_acquire_shared(PVOID storage);
void win32_srwlock_release_exclusive(PVOID storage);
void win32_srwlock_release_shared(PVOID storage);
BOOL win32_srwlock_try_acquire_exclusive(PVOID storage);
BOOL win32_srwlock_try_acquire_shared(PVOID storage);

void *win32_condition_variable_get(PVOID storage);
void win32_condition_variable_initialize(PVOID storage);
void win32_condition_variable_wake(PVOID storage);
void win32_condition_variable_wake_all(PVOID storage);
BOOL win32_condition_variable_sleep_srw(PVOID condition_storage,
                                        PVOID lock_storage,
                                        DWORD milliseconds,
                                        ULONG flags);
BOOL win32_condition_variable_sleep_cs(PVOID condition_storage,
                                       PVOID critical_section,
                                       DWORD milliseconds);

#endif
