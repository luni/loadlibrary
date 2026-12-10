// Host-side tests for the pthread-backed Win32 objects, the per-thread
// thread state and the SRW lock/condition variable implementation.
//
// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License as published by
// the Free Software Foundation; either version 2 of the License, or
// (at your option) any later version.

#include <stdio.h>
#include <stdint.h>
#include <stdbool.h>
#include <pthread.h>

#include "winnt_types.h"
#include "pe_linker.h"
#include "ntoskernel.h"
#include "threadstate.h"
#include "win32objects.h"
#include "SrwLockImpl.h"

#define WAIT_OBJECT_0 0
#define WAIT_TIMEOUT 258
#define INFINITE 0xFFFFFFFF

#define CHECK(x) do {                                               \
        if (!(x)) {                                                 \
                printf("FAIL %d: %s\n", __LINE__, #x);              \
                fails++;                                            \
        }                                                           \
} while (0)

static int fails;
static DWORD tls_index = TLS_OUT_OF_INDEXES_WIN32;
static volatile int thread_tls_ok[2];

static DWORD WINAPI tls_worker(PVOID param)
{
    int id = (int)(uintptr_t)param;
    uintptr_t mine = 0x1000 + id;
    uintptr_t *slots = win32_tls_slots();
    void *tls_ptr = NULL, *self = NULL;
    DWORD last_error_probe = 0xFFFFFFFF;

    /* Each thread starts with empty TLS slots. */
    if (slots[tls_index] != 0)
        return 10;
    slots[tls_index] = mine;
    for (volatile int i = 0; i < 100000; i++)
        ;
    if (slots[tls_index] != mine)
        return 11;

    /* The TEB in the segment register must belong to this thread. */
#ifdef __x86_64__
    asm volatile("mov %%gs:0x58, %0" : "=r"(tls_ptr));
    asm volatile("mov %%gs:0x30, %0" : "=r"(self));
    asm volatile("mov %%gs:0x68, %0" : "=r"(last_error_probe));
#else
    asm volatile("mov %%fs:0x2c, %0" : "=r"(tls_ptr));
    asm volatile("mov %%fs:0x18, %0" : "=r"(self));
    asm volatile("mov %%fs:0x34, %0" : "=r"(last_error_probe));
#endif
    if (!tls_ptr || !self)
        return 12;
    if (tls_ptr != slots)
        return 13;
    if (last_error_probe != 0)
        return 14;

    *win32_last_error_slot() = 1000 + id;
    thread_tls_ok[id] = 1;
    return 0;
}

static void test_thread_tls(void)
{
    void *tls_ptr = NULL;
    HANDLE threads[2];
    DWORD ids[2] = {0, 0};
    DWORD ec = 0xdead;

#ifdef __x86_64__
    asm volatile("mov %%gs:0x58, %0" : "=r"(tls_ptr));
#else
    asm volatile("mov %%fs:0x2c, %0" : "=r"(tls_ptr));
#endif
    CHECK(tls_ptr == win32_tls_slots());

    tls_index = win32_tls_allocate_index();
    CHECK(tls_index != TLS_OUT_OF_INDEXES_WIN32);

    threads[0] = win32_create_thread(tls_worker, (PVOID)0, 0, &ids[0]);
    threads[1] = win32_create_thread(tls_worker, (PVOID)1, 0, &ids[1]);
    CHECK(threads[0] && threads[1]);
    CHECK(ids[0] != ids[1]);
    CHECK(win32_wait_for_object(threads[0], INFINITE) == WAIT_OBJECT_0);
    CHECK(win32_wait_for_object(threads[1], INFINITE) == WAIT_OBJECT_0);
    CHECK(thread_tls_ok[0] && thread_tls_ok[1]);

    CHECK(win32_thread_get_exit_code(threads[0], &ec) && ec == 0);
    win32_object_close_handle(threads[0]);
    win32_object_close_handle(threads[1]);

    /* The main thread must be isolated in both directions. */
    CHECK(win32_tls_slots()[tls_index] == 0);
    CHECK(*win32_last_error_slot() == 0);
}

static void test_semaphore(void)
{
    HANDLE sem = win32_create_semaphore(1, 1);
    LONG prev = -1;

    CHECK(sem != NULL);
    /* Releasing beyond the maximum fails without changing the count. */
    CHECK(win32_semaphore_release(sem, 1, &prev) == FALSE);
    CHECK(win32_wait_for_object(sem, 0) == WAIT_OBJECT_0);
    CHECK(win32_semaphore_release(sem, 1, &prev) == TRUE && prev == 0);
    win32_object_close_handle(sem);

    /* Invalid parameters are rejected. */
    CHECK(win32_create_semaphore(2, 1) == NULL);
    CHECK(win32_create_semaphore(0, 0) == NULL);
}

static void test_events(void)
{
    HANDLE ev = win32_create_event(FALSE, FALSE);

    CHECK(ev != NULL);
    CHECK(win32_wait_for_object(ev, 0) == WAIT_TIMEOUT);
    CHECK(win32_event_set(ev) == TRUE);
    CHECK(win32_wait_for_object(ev, 0) == WAIT_OBJECT_0);
    /* Auto-reset events are consumed by a successful wait. */
    CHECK(win32_wait_for_object(ev, 0) == WAIT_TIMEOUT);
    win32_object_close_handle(ev);

    ev = win32_create_event(TRUE, FALSE);
    CHECK(ev != NULL);
    CHECK(win32_event_set(ev) == TRUE);
    /* Manual-reset events stay signaled. */
    CHECK(win32_wait_for_object(ev, 0) == WAIT_OBJECT_0);
    CHECK(win32_wait_for_object(ev, 0) == WAIT_OBJECT_0);
    CHECK(win32_event_reset(ev) == TRUE);
    CHECK(win32_wait_for_object(ev, 0) == WAIT_TIMEOUT);
    win32_object_close_handle(ev);
}

static void test_wait_multiple(void)
{
    HANDLE ev1 = win32_create_event(FALSE, FALSE);
    HANDLE ev2 = win32_create_event(FALSE, FALSE);
    HANDLE both[2] = { ev1, ev2 };
    HANDLE invalid[2] = { ev1, (HANDLE)0xdeadbeef };

    CHECK(ev1 && ev2);
    /* An invalid handle fails the whole operation. */
    CHECK(win32_wait_for_objects(2, invalid, FALSE, 0) == (DWORD)-1);

    /* wait-any returns the index of the signaled object */
    CHECK(win32_event_set(ev2) == TRUE);
    CHECK(win32_wait_for_objects(2, both, FALSE, 0) == WAIT_OBJECT_0 + 1);

    /* wait-all only completes once both are signaled, and consuming the
     * first object must not swallow its signal while the second is pending */
    CHECK(win32_event_set(ev1) == TRUE);
    CHECK(win32_event_set(ev2) == TRUE);
    CHECK(win32_wait_for_objects(2, both, TRUE, 0) == WAIT_OBJECT_0);

    win32_object_close_handle(ev1);
    win32_object_close_handle(ev2);
}

/* Producer/consumer bounded buffer over SRW lock + condition variable. A
 * wake landing between the SRW release and the wait registration used to be
 * lost and hang the sleeper forever. */
#define CV_ITEMS 2000

static PVOID srw_storage;
static PVOID cv_storage;
static volatile int buffer;
static volatile bool producer_done;
static volatile int consumed_count;

static void *cv_producer(void *opaque)
{
    int i;

    (void)opaque;
    for (i = 1; i <= CV_ITEMS; i++) {
        win32_srwlock_acquire_exclusive(&srw_storage);
        while (buffer) {
            if (!win32_condition_variable_sleep_srw(&cv_storage, &srw_storage, 5000, 0)) {
                win32_srwlock_release_exclusive(&srw_storage);
                return (void *)1;
            }
        }
        buffer = i;
        win32_condition_variable_wake_all(&cv_storage);
        win32_srwlock_release_exclusive(&srw_storage);
    }
    win32_srwlock_acquire_exclusive(&srw_storage);
    producer_done = true;
    win32_condition_variable_wake_all(&cv_storage);
    win32_srwlock_release_exclusive(&srw_storage);
    return NULL;
}

static void *cv_consumer(void *opaque)
{
    int last = 0;

    (void)opaque;
    for (;;) {
        bool fin;

        win32_srwlock_acquire_exclusive(&srw_storage);
        while (!buffer && !producer_done) {
            if (!win32_condition_variable_sleep_srw(&cv_storage, &srw_storage, 5000, 0)) {
                win32_srwlock_release_exclusive(&srw_storage);
                return (void *)1;
            }
        }
        if (buffer) {
            last = buffer;
            buffer = 0;
            consumed_count++;
        }
        fin = producer_done && !buffer;
        win32_condition_variable_wake_all(&cv_storage);
        win32_srwlock_release_exclusive(&srw_storage);
        if (fin)
            break;
    }
    return (consumed_count == CV_ITEMS && last == CV_ITEMS) ? NULL : (void *)1;
}

static volatile int timeout_reacquired;
static void *cv_timeout_waiter(void *opaque)
{
    (void)opaque;
    win32_srwlock_acquire_exclusive(&srw_storage);
    /* Nobody wakes this waiter; the SRW lock must still be held again after
     * the timeout. */
    if (!win32_condition_variable_sleep_srw(&cv_storage, &srw_storage, 100, 0))
        timeout_reacquired = 1;
    win32_srwlock_release_exclusive(&srw_storage);
    return NULL;
}

static void test_srwlock_condition_variable(void)
{
    pthread_t prod, cons, tw;
    void *pres, *cres;

    pthread_create(&cons, NULL, cv_consumer, NULL);
    pthread_create(&prod, NULL, cv_producer, NULL);
    pthread_join(prod, &pres);
    pthread_join(cons, &cres);
    CHECK(pres == NULL && cres == NULL);

    pthread_create(&tw, NULL, cv_timeout_waiter, NULL);
    pthread_join(tw, NULL);
    CHECK(timeout_reacquired);
}

int main(void)
{
    if (!setup_nt_threadinfo(NULL)) {
        printf("FAIL: setup_nt_threadinfo\n");
        return 1;
    }

    test_thread_tls();
    test_semaphore();
    test_events();
    test_wait_multiple();
    test_srwlock_condition_variable();

    if (!fails)
        printf("win32 synchronization checks passed\n");
    return fails ? 1 : 0;
}
