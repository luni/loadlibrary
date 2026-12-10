#ifndef QAAC_WIN32OBJECTS_H
#define QAAC_WIN32OBJECTS_H

#include <stdint.h>
#include <stdbool.h>
#include <pthread.h>

#include "winnt_types.h"

#define WIN32_OBJECT_MAGIC 0x574f4a42u /* 'WOJB' */

enum win32_object_type {
    WIN32_OBJECT_EVENT = 1,
    WIN32_OBJECT_SEMAPHORE,
    WIN32_OBJECT_MUTEX,
    WIN32_OBJECT_THREAD,
};

struct win32_object {
    uint32_t magic;
    uint32_t type;
    volatile LONG refs;
    struct win32_object *registry_next;
};

struct win32_event {
    struct win32_object object;
    pthread_mutex_t mutex;
    pthread_cond_t cond;
    BOOL manual_reset;
    BOOL signaled;
};

struct win32_semaphore {
    struct win32_object object;
    pthread_mutex_t mutex;
    pthread_cond_t cond;
    LONG count;
    LONG maximum;
};

struct win32_mutex {
    struct win32_object object;
    pthread_mutex_t mutex;
};

struct win32_thread {
    struct win32_object object;
    pthread_t thread;
    pthread_mutex_t mutex;
    pthread_cond_t cond;
    BOOL start_gate_open;
    BOOL finished;
    DWORD exit_code;
    DWORD thread_id;
    DWORD (WINAPI *start_routine)(PVOID parameter);
    PVOID parameter;
};

void win32_object_init(struct win32_object *object, uint32_t type);
void win32_object_ref(struct win32_object *object);
void win32_object_unref(struct win32_object *object);
BOOL win32_object_close_handle(HANDLE handle);

HANDLE win32_create_event(BOOL manual_reset, BOOL initial_state);
HANDLE win32_create_semaphore(LONG initial_count, LONG maximum_count);
HANDLE win32_create_mutex(BOOL initial_owner);
HANDLE win32_create_thread(DWORD (WINAPI *start_routine)(PVOID),
                           PVOID parameter,
                           DWORD creation_flags,
                           DWORD *thread_id);

BOOL win32_event_set(HANDLE handle);
BOOL win32_event_reset(HANDLE handle);
BOOL win32_semaphore_release(HANDLE handle, LONG count, LONG *previous);
BOOL win32_mutex_release(HANDLE handle);
DWORD win32_current_thread_id(void);
BOOL win32_thread_resume(HANDLE handle);
BOOL win32_thread_get_exit_code(HANDLE handle, DWORD *exit_code);
VOID win32_thread_exit(DWORD exit_code);

DWORD win32_wait_for_object(HANDLE handle, DWORD milliseconds);
DWORD win32_wait_for_objects(DWORD count, const HANDLE *handles,
                             BOOL wait_all, DWORD milliseconds);
DWORD win32_signal_and_wait(HANDLE signal, HANDLE wait, DWORD milliseconds,
                            BOOL alertable);

#endif
