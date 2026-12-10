#include "win32objects.h"

#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <errno.h>
#include <unistd.h>

#include "winexports.h"
#include "threadstate.h"
#include "log.h"

#define WAIT_OBJECT_0 0
#define WAIT_TIMEOUT 258
#define WAIT_FAILED ((DWORD)-1)
#define STILL_ACTIVE 259
#define CREATE_SUSPENDED 0x00000004
#define INFINITE 0xFFFFFFFF

static DWORD next_thread_id = 1000;
static __thread struct win32_thread *current_thread_object;

/* Handles are raw pointers to the object structures, so dereferencing one
 * to check whether it is valid can crash. All live objects are kept in a
 * registry instead; membership proves the handle is valid without touching
 * the memory it points to. Lookups take a temporary reference under the
 * registry lock, which also keeps the object alive while another thread
 * closes the handle concurrently. */
static pthread_mutex_t registry_mutex = PTHREAD_MUTEX_INITIALIZER;
static struct win32_object *registry_head;

void win32_object_init(struct win32_object *object, uint32_t type)
{
    object->magic = WIN32_OBJECT_MAGIC;
    object->type = type;
    object->refs = 1;

    pthread_mutex_lock(&registry_mutex);
    object->registry_next = registry_head;
    registry_head = object;
    pthread_mutex_unlock(&registry_mutex);
}

void win32_object_ref(struct win32_object *object)
{
    if (object)
        __sync_add_and_fetch(&object->refs, 1);
}

/* Caller must hold registry_mutex. */
static void registry_remove(struct win32_object *object)
{
    struct win32_object **link = &registry_head;

    while (*link) {
        if (*link == object) {
            *link = object->registry_next;
            object->registry_next = NULL;
            return;
        }
        link = &(*link)->registry_next;
    }
}

static void win32_object_destroy(struct win32_object *object)
{
    switch (object->type) {
    case WIN32_OBJECT_EVENT: {
        struct win32_event *event = (struct win32_event *)object;
        pthread_mutex_destroy(&event->mutex);
        pthread_cond_destroy(&event->cond);
        break;
    }
    case WIN32_OBJECT_SEMAPHORE: {
        struct win32_semaphore *semaphore = (struct win32_semaphore *)object;
        pthread_mutex_destroy(&semaphore->mutex);
        pthread_cond_destroy(&semaphore->cond);
        break;
    }
    case WIN32_OBJECT_MUTEX: {
        struct win32_mutex *mutex = (struct win32_mutex *)object;
        pthread_mutex_destroy(&mutex->mutex);
        break;
    }
    case WIN32_OBJECT_THREAD: {
        struct win32_thread *thread = (struct win32_thread *)object;
        pthread_mutex_destroy(&thread->mutex);
        pthread_cond_destroy(&thread->cond);
        break;
    }
    }

    pthread_mutex_lock(&registry_mutex);
    registry_remove(object);
    pthread_mutex_unlock(&registry_mutex);

    object->magic = 0;
    free(object);
}

void win32_object_unref(struct win32_object *object)
{
    if (!object)
        return;
    if (__sync_sub_and_fetch(&object->refs, 1) == 0)
        win32_object_destroy(object);
}

/* Look up a handle in the registry and take a temporary reference. The
 * caller must win32_object_unref() the object when done. Returns NULL for
 * invalid or closed handles, without ever dereferencing them. */
static struct win32_object *win32_object_acquire(HANDLE handle)
{
    struct win32_object *object;

    if (!handle || handle == (HANDLE)-1 || (uintptr_t)handle < 0x10000)
        return NULL;

    pthread_mutex_lock(&registry_mutex);
    for (object = registry_head; object; object = object->registry_next) {
        if ((HANDLE)object == handle) {
            __sync_add_and_fetch(&object->refs, 1);
            break;
        }
    }
    pthread_mutex_unlock(&registry_mutex);
    return object;
}

BOOL win32_object_close_handle(HANDLE handle)
{
    struct win32_object *object;

    if (!handle || handle == (HANDLE)-1 || (uintptr_t)handle < 0x10000)
        return FALSE;

    pthread_mutex_lock(&registry_mutex);
    for (object = registry_head; object; object = object->registry_next) {
        if ((HANDLE)object == handle)
            break;
    }
    /* Removing the handle from the registry before dropping the reference
     * keeps a concurrent lookup from resurrecting a nearly dead object. */
    if (object)
        registry_remove(object);
    pthread_mutex_unlock(&registry_mutex);

    if (!object)
        return FALSE;
    win32_object_unref(object);
    return TRUE;
}

HANDLE win32_create_event(BOOL manual_reset, BOOL initial_state)
{
    struct win32_event *event = calloc(1, sizeof *event);
    if (!event)
        return NULL;
    win32_object_init(&event->object, WIN32_OBJECT_EVENT);
    pthread_mutex_init(&event->mutex, NULL);
    pthread_cond_init(&event->cond, NULL);
    event->manual_reset = manual_reset;
    event->signaled = initial_state;
    return (HANDLE)event;
}

HANDLE win32_create_semaphore(LONG initial_count, LONG maximum_count)
{
    struct win32_semaphore *semaphore;

    /* Windows rejects invalid parameters instead of clamping them. */
    if (maximum_count <= 0 || initial_count < 0 || initial_count > maximum_count)
        return NULL;

    semaphore = calloc(1, sizeof *semaphore);
    if (!semaphore)
        return NULL;

    win32_object_init(&semaphore->object, WIN32_OBJECT_SEMAPHORE);
    pthread_mutex_init(&semaphore->mutex, NULL);
    pthread_cond_init(&semaphore->cond, NULL);
    semaphore->count = initial_count;
    semaphore->maximum = maximum_count;
    return (HANDLE)semaphore;
}

HANDLE win32_create_mutex(BOOL initial_owner)
{
    struct win32_mutex *mutex = calloc(1, sizeof *mutex);
    pthread_mutexattr_t attr;

    if (!mutex)
        return NULL;
    win32_object_init(&mutex->object, WIN32_OBJECT_MUTEX);
    pthread_mutexattr_init(&attr);
    pthread_mutexattr_settype(&attr, PTHREAD_MUTEX_RECURSIVE);
    pthread_mutex_init(&mutex->mutex, &attr);
    pthread_mutexattr_destroy(&attr);

    if (initial_owner)
        pthread_mutex_lock(&mutex->mutex);
    return (HANDLE)mutex;
}

BOOL win32_event_set(HANDLE handle)
{
    struct win32_event *event = (struct win32_event *)win32_object_acquire(handle);
    if (!event || event->object.type != WIN32_OBJECT_EVENT) {
        win32_object_unref(&event->object);
        return FALSE;
    }

    pthread_mutex_lock(&event->mutex);
    event->signaled = TRUE;
    if (event->manual_reset)
        pthread_cond_broadcast(&event->cond);
    else
        pthread_cond_signal(&event->cond);
    pthread_mutex_unlock(&event->mutex);
    win32_object_unref(&event->object);
    return TRUE;
}

BOOL win32_event_reset(HANDLE handle)
{
    struct win32_event *event = (struct win32_event *)win32_object_acquire(handle);
    if (!event || event->object.type != WIN32_OBJECT_EVENT) {
        win32_object_unref(&event->object);
        return FALSE;
    }

    pthread_mutex_lock(&event->mutex);
    event->signaled = FALSE;
    pthread_mutex_unlock(&event->mutex);
    win32_object_unref(&event->object);
    return TRUE;
}

BOOL win32_semaphore_release(HANDLE handle, LONG count, LONG *previous)
{
    struct win32_semaphore *semaphore =
        (struct win32_semaphore *)win32_object_acquire(handle);

    if (!semaphore)
        return FALSE;
    if (semaphore->object.type != WIN32_OBJECT_SEMAPHORE || count <= 0) {
        win32_object_unref(&semaphore->object);
        return FALSE;
    }

    pthread_mutex_lock(&semaphore->mutex);
    /* Releasing beyond the maximum count fails without changing the count. */
    if (count > semaphore->maximum - semaphore->count) {
        pthread_mutex_unlock(&semaphore->mutex);
        win32_object_unref(&semaphore->object);
        return FALSE;
    }
    if (previous)
        *previous = semaphore->count;
    semaphore->count += count;
    pthread_cond_broadcast(&semaphore->cond);
    pthread_mutex_unlock(&semaphore->mutex);
    win32_object_unref(&semaphore->object);
    return TRUE;
}

BOOL win32_mutex_release(HANDLE handle)
{
    struct win32_mutex *mutex = (struct win32_mutex *)win32_object_acquire(handle);
    BOOL result;

    if (!mutex)
        return FALSE;
    if (mutex->object.type != WIN32_OBJECT_MUTEX) {
        win32_object_unref(&mutex->object);
        return FALSE;
    }
    result = pthread_mutex_unlock(&mutex->mutex) == 0;
    win32_object_unref(&mutex->object);
    return result;
}

static void make_deadline(struct timespec *deadline, DWORD milliseconds)
{
    clock_gettime(CLOCK_REALTIME, deadline);
    deadline->tv_sec += milliseconds / 1000;
    deadline->tv_nsec += (long)(milliseconds % 1000) * 1000000L;
    if (deadline->tv_nsec >= 1000000000L) {
        deadline->tv_sec++;
        deadline->tv_nsec -= 1000000000L;
    }
}

static int event_trywait(struct win32_event *event)
{
    int result = 0;
    pthread_mutex_lock(&event->mutex);
    if (event->signaled) {
        if (!event->manual_reset)
            event->signaled = FALSE;
        result = 1;
    }
    pthread_mutex_unlock(&event->mutex);
    return result;
}

static int thread_trywait(struct win32_thread *thread)
{
    int result;
    pthread_mutex_lock(&thread->mutex);
    result = thread->finished;
    pthread_mutex_unlock(&thread->mutex);
    return result;
}

static int object_trywait(struct win32_object *object)
{
    switch (object->type) {
    case WIN32_OBJECT_EVENT:
        return event_trywait((struct win32_event *)object);
    case WIN32_OBJECT_SEMAPHORE: {
        struct win32_semaphore *semaphore = (struct win32_semaphore *)object;
        int result = 0;
        pthread_mutex_lock(&semaphore->mutex);
        if (semaphore->count > 0) {
            semaphore->count--;
            result = 1;
        }
        pthread_mutex_unlock(&semaphore->mutex);
        return result;
    }
    case WIN32_OBJECT_MUTEX:
        return pthread_mutex_trylock(&((struct win32_mutex *)object)->mutex) == 0;
    case WIN32_OBJECT_THREAD:
        return thread_trywait((struct win32_thread *)object);
    default:
        return 0;
    }
}

static void object_unwait(struct win32_object *object)
{
    switch (object->type) {
    case WIN32_OBJECT_EVENT: {
        struct win32_event *event = (struct win32_event *)object;
        pthread_mutex_lock(&event->mutex);
        event->signaled = TRUE;
        if (event->manual_reset)
            pthread_cond_broadcast(&event->cond);
        else
            pthread_cond_signal(&event->cond);
        pthread_mutex_unlock(&event->mutex);
        break;
    }
    case WIN32_OBJECT_SEMAPHORE: {
        struct win32_semaphore *semaphore = (struct win32_semaphore *)object;
        pthread_mutex_lock(&semaphore->mutex);
        if (semaphore->count < semaphore->maximum)
            semaphore->count++;
        pthread_cond_signal(&semaphore->cond);
        pthread_mutex_unlock(&semaphore->mutex);
        break;
    }
    case WIN32_OBJECT_MUTEX:
        pthread_mutex_unlock(&((struct win32_mutex *)object)->mutex);
        break;
    case WIN32_OBJECT_THREAD:
        break;
    }
}

static DWORD wait_event_single(struct win32_event *event, DWORD milliseconds)
{
    struct timespec deadline;
    int rc = 0;

    pthread_mutex_lock(&event->mutex);
    if (milliseconds == INFINITE) {
        while (!event->signaled)
            pthread_cond_wait(&event->cond, &event->mutex);
    } else {
        make_deadline(&deadline, milliseconds);
        while (!event->signaled) {
            rc = pthread_cond_timedwait(&event->cond, &event->mutex, &deadline);
            if (rc == ETIMEDOUT)
                break;
        }
    }

    if (!event->signaled) {
        pthread_mutex_unlock(&event->mutex);
        return WAIT_TIMEOUT;
    }
    if (!event->manual_reset)
        event->signaled = FALSE;
    pthread_mutex_unlock(&event->mutex);
    return WAIT_OBJECT_0;
}

static DWORD wait_thread_single(struct win32_thread *thread, DWORD milliseconds)
{
    struct timespec deadline;
    int rc = 0;

    pthread_mutex_lock(&thread->mutex);
    if (milliseconds == INFINITE) {
        while (!thread->finished)
            pthread_cond_wait(&thread->cond, &thread->mutex);
    } else {
        make_deadline(&deadline, milliseconds);
        while (!thread->finished) {
            rc = pthread_cond_timedwait(&thread->cond, &thread->mutex, &deadline);
            if (rc == ETIMEDOUT)
                break;
        }
    }
    BOOL finished = thread->finished;
    pthread_mutex_unlock(&thread->mutex);
    return finished ? WAIT_OBJECT_0 : WAIT_TIMEOUT;
}

static DWORD wait_semaphore_single(struct win32_semaphore *semaphore, DWORD milliseconds)
{
    struct timespec deadline;
    int rc = 0;

    pthread_mutex_lock(&semaphore->mutex);
    if (milliseconds == INFINITE) {
        while (!semaphore->count)
            pthread_cond_wait(&semaphore->cond, &semaphore->mutex);
    } else {
        make_deadline(&deadline, milliseconds);
        while (!semaphore->count) {
            rc = pthread_cond_timedwait(&semaphore->cond, &semaphore->mutex, &deadline);
            if (rc == ETIMEDOUT)
                break;
        }
    }

    if (!semaphore->count) {
        pthread_mutex_unlock(&semaphore->mutex);
        return WAIT_TIMEOUT;
    }
    semaphore->count--;
    pthread_mutex_unlock(&semaphore->mutex);
    return WAIT_OBJECT_0;
}

static DWORD wait_single_object(struct win32_object *object, DWORD milliseconds)
{
    if (milliseconds == 0)
        return object_trywait(object) ? WAIT_OBJECT_0 : WAIT_TIMEOUT;

    switch (object->type) {
    case WIN32_OBJECT_EVENT:
        return wait_event_single((struct win32_event *)object, milliseconds);
    case WIN32_OBJECT_SEMAPHORE:
        return wait_semaphore_single((struct win32_semaphore *)object, milliseconds);
    case WIN32_OBJECT_MUTEX: {
        struct win32_mutex *mutex = (struct win32_mutex *)object;
        if (milliseconds == INFINITE)
            return pthread_mutex_lock(&mutex->mutex) == 0 ? WAIT_OBJECT_0 : WAIT_FAILED;
        struct timespec deadline;
        make_deadline(&deadline, milliseconds);
        int rc = pthread_mutex_timedlock(&mutex->mutex, &deadline);
        if (rc == 0)
            return WAIT_OBJECT_0;
        return rc == ETIMEDOUT ? WAIT_TIMEOUT : WAIT_FAILED;
    }
    case WIN32_OBJECT_THREAD:
        return wait_thread_single((struct win32_thread *)object, milliseconds);
    default:
        return WAIT_FAILED;
    }
}

DWORD win32_wait_for_object(HANDLE handle, DWORD milliseconds)
{
    struct win32_object *object = win32_object_acquire(handle);
    DWORD result;

    if (!object)
        return WAIT_FAILED;
    result = wait_single_object(object, milliseconds);
    win32_object_unref(object);
    return result;
}

/* Non-destructive signaled-state check used by wait-all operations. Mutexes
 * cannot be peeked with pthreads, so they are probed and released; this does
 * not consume or lose any state. */
static int object_peek(struct win32_object *object)
{
    switch (object->type) {
    case WIN32_OBJECT_EVENT: {
        struct win32_event *event = (struct win32_event *)object;
        int result;
        pthread_mutex_lock(&event->mutex);
        result = event->signaled;
        pthread_mutex_unlock(&event->mutex);
        return result;
    }
    case WIN32_OBJECT_SEMAPHORE: {
        struct win32_semaphore *semaphore = (struct win32_semaphore *)object;
        int result;
        pthread_mutex_lock(&semaphore->mutex);
        result = semaphore->count > 0;
        pthread_mutex_unlock(&semaphore->mutex);
        return result;
    }
    case WIN32_OBJECT_MUTEX:
        if (pthread_mutex_trylock(&((struct win32_mutex *)object)->mutex) == 0) {
            pthread_mutex_unlock(&((struct win32_mutex *)object)->mutex);
            return 1;
        }
        return 0;
    case WIN32_OBJECT_THREAD:
        return thread_trywait((struct win32_thread *)object);
    default:
        return 0;
    }
}

#define WIN32_MAX_WAIT_OBJECTS 64

DWORD win32_wait_for_objects(DWORD count, const HANDLE *handles,
                             BOOL wait_all, DWORD milliseconds)
{
    struct timespec start, now;
    struct win32_object *objects[WIN32_MAX_WAIT_OBJECTS];
    DWORD result;
    DWORD i;

    if (!handles || !count || count > WIN32_MAX_WAIT_OBJECTS)
        return WAIT_FAILED;

    /* Windows fails the whole operation if any handle is invalid. Acquiring
     * a reference also keeps every object alive for the whole wait, even if
     * another thread closes a handle concurrently. */
    for (i = 0; i < count; ++i) {
        objects[i] = win32_object_acquire(handles[i]);
        if (!objects[i]) {
            while (i)
                win32_object_unref(objects[--i]);
            return WAIT_FAILED;
        }
    }

    clock_gettime(CLOCK_MONOTONIC, &start);
    for (;;) {
        if (!wait_all) {
            for (i = 0; i < count; ++i) {
                if (object_trywait(objects[i])) {
                    result = WAIT_OBJECT_0 + i;
                    goto finish;
                }
            }
        } else {
            /* First check all objects without consuming anything, so no
             * signal is swallowed while waiting for the remaining objects.
             * Only when every object appears signaled do a consuming pass. */
            DWORD signaled = 0;

            for (i = 0; i < count; ++i) {
                if (object_peek(objects[i]))
                    signaled++;
            }

            if (signaled == count) {
                DWORD acquired_count = 0;

                for (i = 0; i < count; ++i) {
                    if (!object_trywait(objects[i]))
                        break;
                    acquired_count++;
                }

                if (acquired_count == count) {
                    result = WAIT_OBJECT_0;
                    goto finish;
                }

                /* Another waiter raced us; restore what was consumed. The
                 * restore paths wake waiters so nothing is lost. */
                DWORD j;
                for (j = 0; j < acquired_count; ++j)
                    object_unwait(objects[j]);
            }
        }

        if (milliseconds == 0) {
            result = WAIT_TIMEOUT;
            goto finish;
        }

        if (milliseconds != INFINITE) {
            clock_gettime(CLOCK_MONOTONIC, &now);
            DWORD elapsed = (DWORD)((now.tv_sec - start.tv_sec) * 1000 +
                                    (now.tv_nsec - start.tv_nsec) / 1000000);
            if (elapsed >= milliseconds) {
                result = WAIT_TIMEOUT;
                goto finish;
            }
        }

        struct timespec pause_time = { 0, 1000000 };
        nanosleep(&pause_time, NULL);
    }

finish:
    for (i = 0; i < count; ++i)
        win32_object_unref(objects[i]);
    return result;
}

DWORD win32_signal_and_wait(HANDLE signal, HANDLE wait, DWORD milliseconds,
                            BOOL alertable)
{
    struct win32_object *object = win32_object_acquire(signal);
    BOOL signaled = FALSE;
    (void)alertable;

    if (!object)
        return WAIT_FAILED;

    switch (object->type) {
    case WIN32_OBJECT_EVENT:
        signaled = win32_event_set(signal);
        break;
    case WIN32_OBJECT_SEMAPHORE:
        signaled = win32_semaphore_release(signal, 1, NULL);
        break;
    case WIN32_OBJECT_MUTEX:
        signaled = win32_mutex_release(signal);
        break;
    default:
        break;
    }
    win32_object_unref(object);

    if (!signaled)
        return WAIT_FAILED;
    /* Note: the signal and the wait are not atomic here, unlike on Windows. */
    return win32_wait_for_object(wait, milliseconds);
}

static void thread_cleanup(void *opaque)
{
    struct win32_thread *thread = opaque;

    pthread_mutex_lock(&thread->mutex);
    thread->finished = TRUE;
    pthread_cond_broadcast(&thread->cond);
    pthread_mutex_unlock(&thread->mutex);

    current_thread_object = NULL;
    win32_object_unref(&thread->object);
}

static void threadstate_cleanup(void *opaque)
{
    (void)opaque;
    win32_threadstate_detach();
}

#if defined(__i386__)
static void initialize_windows_thread_fpu(void)
{
    unsigned short control = 0x027f;

    __asm__ volatile("fldcw %0" :: "m"(control));
}
#endif

static void *thread_trampoline(void *opaque)
{
    struct win32_thread *thread = opaque;
    DWORD exit_code = 0;

#if defined(__i386__)
    initialize_windows_thread_fpu();
#endif

    pthread_detach(pthread_self());
    current_thread_object = thread;

    /* The cleanup handlers run in reverse order: the thread state teardown
     * runs first so that TLS detach and FLS callbacks can still use the TEB,
     * the object cleanup marks the thread finished afterwards. If the attach
     * fails, the detach is a no-op. */
    pthread_cleanup_push(thread_cleanup, thread);
    pthread_cleanup_push(threadstate_cleanup, NULL);

    if (win32_threadstate_attach()) {
        pthread_mutex_lock(&thread->mutex);
        while (!thread->start_gate_open)
            pthread_cond_wait(&thread->cond, &thread->mutex);
        pthread_mutex_unlock(&thread->mutex);

        exit_code = thread->start_routine(thread->parameter);
    } else {
        exit_code = (DWORD)-1;
    }
    thread->exit_code = exit_code;

    pthread_cleanup_pop(1);
    pthread_cleanup_pop(1);
    return NULL;
}

HANDLE win32_create_thread(DWORD (WINAPI *start_routine)(PVOID),
                           PVOID parameter,
                           DWORD creation_flags,
                           DWORD *thread_id)
{
    struct win32_thread *thread = calloc(1, sizeof *thread);
    if (!thread)
        return NULL;

    win32_object_init(&thread->object, WIN32_OBJECT_THREAD);
    thread->object.refs = 2; /* one reference for the handle, one for the runner */
    pthread_mutex_init(&thread->mutex, NULL);
    pthread_cond_init(&thread->cond, NULL);
    thread->start_routine = start_routine;
    thread->parameter = parameter;
    thread->exit_code = STILL_ACTIVE;
    thread->thread_id = __sync_add_and_fetch(&next_thread_id, 1);
    thread->start_gate_open = (creation_flags & CREATE_SUSPENDED) ? FALSE : TRUE;

    if (pthread_create(&thread->thread, NULL, thread_trampoline, thread) != 0) {
        win32_object_unref(&thread->object);
        win32_object_unref(&thread->object);
        return NULL;
    }

    if (thread_id)
        *thread_id = thread->thread_id;
    return (HANDLE)thread;
}

BOOL win32_thread_resume(HANDLE handle)
{
    struct win32_thread *thread = (struct win32_thread *)win32_object_acquire(handle);
    if (!thread)
        return FALSE;
    if (thread->object.type != WIN32_OBJECT_THREAD) {
        win32_object_unref(&thread->object);
        return FALSE;
    }

    pthread_mutex_lock(&thread->mutex);
    thread->start_gate_open = TRUE;
    pthread_cond_broadcast(&thread->cond);
    pthread_mutex_unlock(&thread->mutex);
    win32_object_unref(&thread->object);
    return TRUE;
}

DWORD win32_current_thread_id(void)
{
    struct win32_thread *thread = current_thread_object;
    if (thread)
        return thread->thread_id;
    return (DWORD)getpid();
}

BOOL win32_thread_get_exit_code(HANDLE handle, DWORD *exit_code)
{
    struct win32_thread *thread = (struct win32_thread *)win32_object_acquire(handle);
    if (!thread)
        return FALSE;
    if (thread->object.type != WIN32_OBJECT_THREAD || !exit_code) {
        win32_object_unref(&thread->object);
        return FALSE;
    }

    pthread_mutex_lock(&thread->mutex);
    *exit_code = thread->finished ? thread->exit_code : STILL_ACTIVE;
    pthread_mutex_unlock(&thread->mutex);
    win32_object_unref(&thread->object);
    return TRUE;
}

VOID win32_thread_exit(DWORD exit_code)
{
    struct win32_thread *thread = current_thread_object;
    if (!thread) {
        /* ExitThread() on the main thread terminates only that thread; the
         * process stays alive while other threads are running. */
        pthread_exit(NULL);
    }
    thread->exit_code = exit_code;
    pthread_exit(NULL);
}
