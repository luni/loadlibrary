#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>
#include <stdlib.h>
#include <string.h>
#include <pthread.h>
#include <time.h>
#include <errno.h>

#include "winnt_types.h"
#include "SrwLockImpl.h"

#define INFINITE 0xFFFFFFFF
#define ERROR_TIMEOUT 1460
#define CONDITION_VARIABLE_LOCKMODE_SHARED 1

extern void WINAPI SetLastError(DWORD dwErrCode);

struct win32_srwlock_impl {
    pthread_mutex_t mutex;
    pthread_cond_t readers_cond;
    pthread_cond_t writers_cond;
    unsigned readers;
    unsigned waiting_writers;
    bool writer;
};

struct win32_condition_variable_impl {
    pthread_mutex_t mutex;
    pthread_cond_t cond;
};

static pthread_mutex_t win32_sync_init_mutex = PTHREAD_MUTEX_INITIALIZER;

void *win32_srwlock_get(PVOID storage)
{
    struct win32_srwlock_impl *lock;
    volatile PVOID *slot = (volatile PVOID *)storage;

    if (!storage)
        return NULL;
    lock = *(struct win32_srwlock_impl * volatile *)slot;
    if (lock)
        return lock;

    pthread_mutex_lock(&win32_sync_init_mutex);
    lock = *(struct win32_srwlock_impl * volatile *)slot;
    if (!lock) {
        lock = calloc(1, sizeof *lock);
        if (lock) {
            pthread_mutex_init(&lock->mutex, NULL);
            pthread_cond_init(&lock->readers_cond, NULL);
            pthread_cond_init(&lock->writers_cond, NULL);
            *slot = lock;
        }
    }
    pthread_mutex_unlock(&win32_sync_init_mutex);
    return lock;
}

void win32_srwlock_initialize(PVOID storage)
{
    win32_srwlock_get(storage);
}

void win32_srwlock_acquire_exclusive(PVOID storage)
{
    struct win32_srwlock_impl *lock = win32_srwlock_get(storage);
    if (!lock)
        return;

    pthread_mutex_lock(&lock->mutex);
    lock->waiting_writers++;
    while (lock->writer || lock->readers)
        pthread_cond_wait(&lock->writers_cond, &lock->mutex);
    lock->waiting_writers--;
    lock->writer = true;
    pthread_mutex_unlock(&lock->mutex);
}

BOOL win32_srwlock_try_acquire_exclusive(PVOID storage)
{
    struct win32_srwlock_impl *lock = win32_srwlock_get(storage);
    BOOL result = FALSE;

    if (!lock)
        return FALSE;
    pthread_mutex_lock(&lock->mutex);
    if (!lock->writer && !lock->readers) {
        lock->writer = true;
        result = TRUE;
    }
    pthread_mutex_unlock(&lock->mutex);
    return result;
}

void win32_srwlock_release_exclusive(PVOID storage)
{
    struct win32_srwlock_impl *lock = win32_srwlock_get(storage);
    if (!lock)
        return;

    pthread_mutex_lock(&lock->mutex);
    lock->writer = false;
    if (lock->waiting_writers)
        pthread_cond_signal(&lock->writers_cond);
    else
        pthread_cond_broadcast(&lock->readers_cond);
    pthread_mutex_unlock(&lock->mutex);
}

void win32_srwlock_acquire_shared(PVOID storage)
{
    struct win32_srwlock_impl *lock = win32_srwlock_get(storage);
    if (!lock)
        return;

    pthread_mutex_lock(&lock->mutex);
    while (lock->writer || lock->waiting_writers)
        pthread_cond_wait(&lock->readers_cond, &lock->mutex);
    lock->readers++;
    pthread_mutex_unlock(&lock->mutex);
}

BOOL win32_srwlock_try_acquire_shared(PVOID storage)
{
    struct win32_srwlock_impl *lock = win32_srwlock_get(storage);
    BOOL result = FALSE;

    if (!lock)
        return FALSE;
    pthread_mutex_lock(&lock->mutex);
    if (!lock->writer && !lock->waiting_writers) {
        lock->readers++;
        result = TRUE;
    }
    pthread_mutex_unlock(&lock->mutex);
    return result;
}

void win32_srwlock_release_shared(PVOID storage)
{
    struct win32_srwlock_impl *lock = win32_srwlock_get(storage);
    if (!lock)
        return;

    pthread_mutex_lock(&lock->mutex);
    if (lock->readers)
        lock->readers--;
    if (!lock->readers && lock->waiting_writers)
        pthread_cond_signal(&lock->writers_cond);
    pthread_mutex_unlock(&lock->mutex);
}

void *win32_condition_variable_get(PVOID storage)
{
    struct win32_condition_variable_impl *variable;
    volatile PVOID *slot = (volatile PVOID *)storage;

    if (!storage)
        return NULL;
    variable = *(struct win32_condition_variable_impl * volatile *)slot;
    if (variable)
        return variable;

    pthread_mutex_lock(&win32_sync_init_mutex);
    variable = *(struct win32_condition_variable_impl * volatile *)slot;
    if (!variable) {
        variable = calloc(1, sizeof *variable);
        if (variable) {
            pthread_mutex_init(&variable->mutex, NULL);
            pthread_cond_init(&variable->cond, NULL);
            *slot = variable;
        }
    }
    pthread_mutex_unlock(&win32_sync_init_mutex);
    return variable;
}

void win32_condition_variable_initialize(PVOID storage)
{
    win32_condition_variable_get(storage);
}

void win32_condition_variable_wake(PVOID storage)
{
    struct win32_condition_variable_impl *variable =
        win32_condition_variable_get(storage);
    if (variable) {
        pthread_mutex_lock(&variable->mutex);
        pthread_cond_signal(&variable->cond);
        pthread_mutex_unlock(&variable->mutex);
    }
}

void win32_condition_variable_wake_all(PVOID storage)
{
    struct win32_condition_variable_impl *variable =
        win32_condition_variable_get(storage);
    if (variable) {
        pthread_mutex_lock(&variable->mutex);
        pthread_cond_broadcast(&variable->cond);
        pthread_mutex_unlock(&variable->mutex);
    }
}

static void make_wait_deadline(struct timespec *deadline, DWORD milliseconds)
{
    clock_gettime(CLOCK_REALTIME, deadline);
    deadline->tv_sec += milliseconds / 1000;
    deadline->tv_nsec += (long)(milliseconds % 1000) * 1000000L;
    if (deadline->tv_nsec >= 1000000000L) {
        deadline->tv_sec++;
        deadline->tv_nsec -= 1000000000L;
    }
}

BOOL win32_condition_variable_sleep_srw(PVOID condition_storage,
                                        PVOID lock_storage,
                                        DWORD milliseconds,
                                        ULONG flags)
{
    struct win32_condition_variable_impl *variable =
        win32_condition_variable_get(condition_storage);
    struct win32_srwlock_impl *lock = win32_srwlock_get(lock_storage);
    struct timespec deadline;
    BOOL shared = (flags & CONDITION_VARIABLE_LOCKMODE_SHARED) != 0;
    int rc = 0;

    if (!variable || !lock)
        return FALSE;

    /* The wait uses the mutex of the condition variable itself, and the wake
     * operations hold the same mutex while signaling. Once the sleeper holds
     * it here, a wake cannot slip into the window between releasing the SRW
     * lock state and registering as a waiter, so no wakeup is lost. */
    pthread_mutex_lock(&variable->mutex);

    pthread_mutex_lock(&lock->mutex);
    if (shared) {
        if (lock->readers)
            lock->readers--;
        if (!lock->readers && lock->waiting_writers)
            pthread_cond_signal(&lock->writers_cond);
    } else {
        lock->writer = false;
        if (lock->waiting_writers)
            pthread_cond_signal(&lock->writers_cond);
        else
            pthread_cond_broadcast(&lock->readers_cond);
    }
    pthread_mutex_unlock(&lock->mutex);

    if (milliseconds == INFINITE) {
        pthread_cond_wait(&variable->cond, &variable->mutex);
    } else {
        make_wait_deadline(&deadline, milliseconds);
        rc = pthread_cond_timedwait(&variable->cond, &variable->mutex, &deadline);
    }
    pthread_mutex_unlock(&variable->mutex);

    /* Reacquire the SRW lock in the original mode before returning, even on
     * timeout, as required by SleepConditionVariableSRW. */
    pthread_mutex_lock(&lock->mutex);
    if (shared) {
        while (lock->writer || lock->waiting_writers)
            pthread_cond_wait(&lock->readers_cond, &lock->mutex);
        lock->readers++;
    } else {
        lock->waiting_writers++;
        while (lock->writer || lock->readers)
            pthread_cond_wait(&lock->writers_cond, &lock->mutex);
        lock->waiting_writers--;
        lock->writer = true;
    }
    pthread_mutex_unlock(&lock->mutex);

    if (rc == ETIMEDOUT) {
        SetLastError(ERROR_TIMEOUT);
        return FALSE;
    }
    return TRUE;
}

BOOL win32_condition_variable_sleep_cs(PVOID condition_storage,
                                       PVOID critical_section,
                                       DWORD milliseconds)
{
    struct win32_condition_variable_impl *variable =
        win32_condition_variable_get(condition_storage);
    pthread_mutex_t *mutex = (pthread_mutex_t *)critical_section;
    struct timespec deadline;
    int rc = 0;

    if (!variable || !critical_section)
        return FALSE;

    if (milliseconds == INFINITE) {
        pthread_cond_wait(&variable->cond, mutex);
    } else {
        make_wait_deadline(&deadline, milliseconds);
        rc = pthread_cond_timedwait(&variable->cond, mutex, &deadline);
    }

    if (rc == ETIMEDOUT) {
        SetLastError(ERROR_TIMEOUT);
        return FALSE;
    }
    return TRUE;
}
